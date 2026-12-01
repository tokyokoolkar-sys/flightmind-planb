//! Writes a large classic pcap of synthetic CAT021 traffic for the round-trip checks (ADR-001
//! delta N1).
//!
//! Usage: `gen_big --out <path> --target-bytes <u64> --seed <u64>`
//!
//! The file has a microsecond-magic classic header with Ethernet linktype. Frame `i` has the
//! timestamp `EPOCH_NS + i` milliseconds. Frames come in cycles of 1,000. In each group of 200
//! frames, slots 0 to 197 are valid CAT021 frames (990 per cycle), slot 198 is a fault frame (5 per
//! cycle, cycling through five fault classes), and slot 199 is a CAT048 frame (5 per cycle).
//! Frames are written until the byte count reaches `--target-bytes`, so the file may be a little
//! larger. Prints one JSON line with the byte and frame counts.
//!
//! The byte patterns are copied from `tests/support/fixtures.rs` and `tests/fault_classes.rs`.
//! `--seed` shifts which fault class comes first and which record count comes first. Counts
//! depend on the seed, but a given seed always gives the same file.
//!
//! The five fault classes, by the order of `fault_payload`, and the code each one gives in
//! `summary.json` `faults_by_code` (checked by a direct run with seed 0 on 1 MiB):
//! - class 0: LEN 0, below the three-byte header: `ERR_LEN_TOO_SMALL`.
//! - class 1: LEN 64 with 33 bytes left in the payload, and no block after it: `ERR_LEN_OVERRUN`.
//! - class 2: FX set on every FSPEC octet: `ERR_FSPEC_UNTERMINATED`.
//! - class 3: an FSPEC of eight octets: `ERR_FSPEC_TOO_LONG`.
//! - class 4: FRN 43 set: `ERR_FSPEC_UNDEFINED_FRN`.
//!
//! Each fault frame also holds good CAT021 blocks, except for class 1 (see `fault_payload`).
//! CAT048 frames give `INFO_SKIPPED_CATEGORY`.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::env;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::PathBuf;

use etherparse::PacketBuilder;
use serde_json::json;

/// Writer buffer size.
const BUFFER_BYTES: usize = 1 << 20;
const GLOBAL_HEADER_BYTES: u64 = 24;
const RECORD_HEADER_BYTES: u64 = 16;
const MAGIC_MICROSECOND: u32 = 0xa1b2_c3d4;
const LINKTYPE_ETHERNET: u32 = 1;
const SNAPLEN: u32 = 65_535;
/// Timestamp of frame 0, in nanoseconds. A multiple of 1,000, so microsecond precision keeps it.
const EPOCH_NS: u64 = 1_796_058_000_000_000_000;
const FRAME_STEP_NS: u64 = 1_000_000;
const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_MICRO: u64 = 1_000;
/// Frames per group. Each group holds one fault frame and one CAT048 frame.
const GROUP_FRAMES: u64 = 200;
const FAULT_SLOT: u64 = 198;
const CAT048_SLOT: u64 = 199;
/// Fault classes, one per fault frame in a cycle of 1,000 frames.
const FAULT_CLASSES: u64 = 5;

/// A 30-byte CAT021 record. Copied from `tests/support/fixtures.rs`.
const GOOD_RECORD: [u8; 30] = [
    0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
    0x35, 0x0C, // I010
    0x0B, 0x8C, // I040
    0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
    0x48, 0x40, 0xD6, // I080
    0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
    0x04, 0x80, 0x08, 0x54, // RE
];

/// Body of the CAT048 blocks. The pipeline skips the category, so the bytes only need to be
/// present.
const CAT048_BODY: [u8; 8] = [0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Cat021,
    Fault,
    Cat048,
}

#[derive(Debug, Default)]
struct Counts {
    frames: u64,
    cat021_ok_frames: u64,
    non_cat021_frames: u64,
    fault_frames: u64,
}

impl Counts {
    fn add(&mut self, kind: Kind) {
        self.frames = self.frames.saturating_add(1);
        let counter = match kind {
            Kind::Cat021 => &mut self.cat021_ok_frames,
            Kind::Cat048 => &mut self.non_cat021_frames,
            Kind::Fault => &mut self.fault_frames,
        };
        *counter = counter.saturating_add(1);
    }
}

struct Options {
    out: PathBuf,
    target_bytes: u64,
    seed: u64,
}

fn main() -> Result<(), Box<dyn Error>> {
    let opts = parse_args(env::args().skip(1))?;
    let (bytes, counts) = generate(&opts)?;
    println!(
        "{}",
        json!({
            "bytes": bytes,
            "frames": counts.frames,
            "cat021_ok_frames": counts.cat021_ok_frames,
            "non_cat021_frames": counts.non_cat021_frames,
            "fault_frames": counts.fault_frames,
        })
    );
    Ok(())
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, Box<dyn Error>> {
    let mut args = args;
    let mut out = None;
    let mut target_bytes = None;
    let mut seed = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--out" => out = Some(PathBuf::from(value)),
            "--target-bytes" => target_bytes = Some(value.parse::<u64>()?),
            "--seed" => seed = Some(value.parse::<u64>()?),
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    Ok(Options {
        out: out.ok_or("--out is required")?,
        target_bytes: target_bytes.ok_or("--target-bytes is required")?,
        seed: seed.ok_or("--seed is required")?,
    })
}

/// Writes the file and returns its size in bytes and the counts of the frames in it. The file is
/// created new, so an existing file is an error.
fn generate(opts: &Options) -> Result<(u64, Counts), Box<dyn Error>> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&opts.out)?;
    let mut out = BufWriter::with_capacity(BUFFER_BYTES, file);
    write_global_header(&mut out)?;
    let mut bytes = GLOBAL_HEADER_BYTES;
    let mut counts = Counts::default();
    let mut index: u64 = 0;
    while bytes < opts.target_bytes {
        let (data, kind) = frame_for(index, opts.seed)?;
        let written = write_record(&mut out, index, &data)?;
        bytes = bytes.checked_add(written).ok_or("byte count overflow")?;
        counts.add(kind);
        index = index.checked_add(1).ok_or("frame count overflow")?;
    }
    out.flush()?;
    Ok((bytes, counts))
}

fn write_global_header(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    out.write_all(&MAGIC_MICROSECOND.to_le_bytes())?;
    out.write_all(&2_u16.to_le_bytes())?;
    out.write_all(&4_u16.to_le_bytes())?;
    out.write_all(&0_i32.to_le_bytes())?;
    out.write_all(&0_u32.to_le_bytes())?;
    out.write_all(&SNAPLEN.to_le_bytes())?;
    out.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
    Ok(())
}

/// Writes one record and returns the number of bytes it takes, header included.
fn write_record(out: &mut impl Write, index: u64, data: &[u8]) -> Result<u64, Box<dyn Error>> {
    let offset_ns = index
        .checked_mul(FRAME_STEP_NS)
        .ok_or("timestamp overflow")?;
    let ts_ns = EPOCH_NS
        .checked_add(offset_ns)
        .ok_or("timestamp overflow")?;
    let ts_sec = u32::try_from(div(ts_ns, NANOS_PER_SEC))?;
    let ts_usec = u32::try_from(div(rem(ts_ns, NANOS_PER_SEC), NANOS_PER_MICRO))?;
    let len = u32::try_from(data.len())?;
    out.write_all(&ts_sec.to_le_bytes())?;
    out.write_all(&ts_usec.to_le_bytes())?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(data)?;
    let data_len = u64::try_from(data.len())?;
    RECORD_HEADER_BYTES
        .checked_add(data_len)
        .ok_or_else(|| "record size overflow".into())
}

/// The Ethernet frame for frame `index`, and its kind.
fn frame_for(index: u64, seed: u64) -> Result<(Vec<u8>, Kind), Box<dyn Error>> {
    let slot = rem(index, GROUP_FRAMES);
    let (payload, kind) = if slot == FAULT_SLOT {
        let group = rem(div(index, GROUP_FRAMES), FAULT_CLASSES);
        let class = rem(
            group.saturating_add(rem(seed, FAULT_CLASSES)),
            FAULT_CLASSES,
        );
        (fault_payload(class)?, Kind::Fault)
    } else if slot == CAT048_SLOT {
        (raw_block(48, &CAT048_BODY)?, Kind::Cat048)
    } else {
        let records = usize::try_from(rem(index.saturating_add(seed), 4))?.saturating_add(1);
        let refs: Vec<&[u8]> = vec![GOOD_RECORD.as_slice(); records];
        (block_of(&refs)?, Kind::Cat021)
    };
    Ok((udp_bytes(&payload)?, kind))
}

/// A UDP payload with one good CAT021 block, one bad block of fault class `class`, and one good
/// block. Class 1 is the exception: its bad block ends the payload, so no good block follows it.
/// The bad classes are the fault classes F3 to F7 of `tests/fault_classes.rs`.
fn fault_payload(class: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let good = block_of(&[GOOD_RECORD.as_slice()])?;
    let bad = match class {
        // F3: LEN 0, below the three-byte header.
        0 => vec![21, 0, 0, 7, 8],
        // F4: LEN 64 declared, but the payload holds only the header and one record, 33 bytes.
        1 => {
            let mut bytes: Vec<u8> = vec![21, 0, 64];
            bytes.extend_from_slice(GOOD_RECORD.as_slice());
            return Ok(join(&[good.as_slice(), bytes.as_slice()]));
        }
        // F5: FX set on every FSPEC octet.
        2 => raw_block(21, &[0x81; 4])?,
        // F6: FSPEC of eight octets.
        3 => raw_block(21, &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00])?,
        // F7: FRN 43 set, a spare slot in the UAP.
        4 => raw_block(21, &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x80])?,
        _ => return Err(format!("no fault class {class}").into()),
    };
    Ok(join(&[good.as_slice(), bad.as_slice(), good.as_slice()]))
}

/// Divides, returning 0 for a zero divisor. Every divisor here is a nonzero constant.
fn div(value: u64, divisor: u64) -> u64 {
    value.checked_div(divisor).unwrap_or(0)
}

/// The remainder of `value` by `divisor`, or 0 for a zero divisor.
fn rem(value: u64, divisor: u64) -> u64 {
    value.checked_rem(divisor).unwrap_or(0)
}

/// One CAT021 block around `records`: CAT, a 16-bit LEN that counts the header, then the records.
/// Copied from `tests/support/fixtures.rs`.
fn block_of(records: &[&[u8]]) -> Result<Vec<u8>, Box<dyn Error>> {
    let body: Vec<u8> = records
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    raw_block(21, &body)
}

/// A block of category `cat` whose LEN is the header plus `body`. Copied from
/// `tests/support/fixtures.rs`.
fn raw_block(cat: u8, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let len = u16::try_from(body.len().saturating_add(3))?;
    let mut bytes = vec![cat];
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes)
}

/// The concatenation of `parts`. Copied from `tests/support/fixtures.rs`.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| part.iter().copied()).collect()
}

/// An Ethernet / IPv4 / UDP frame to port 21 carrying `payload`. Copied from
/// `tests/support/fixtures.rs`.
fn udp_bytes(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
        .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
        .udp(21, 1234);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flightmind_core::clean::{run_clean, CleanOptions};

    #[test]
    fn one_mib_file_gives_len_overrun_in_faults_by_code() -> Result<(), Box<dyn Error>> {
        let dir = env::temp_dir().join(format!("fm-gen-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let input = dir.join("big.pcap");
        let opts = Options {
            out: input.clone(),
            target_bytes: 1 << 20,
            seed: 0,
        };
        generate(&opts)?;

        let summary = run_clean(&input, &dir.join("out"), &CleanOptions::default());
        let _ = std::fs::remove_dir_all(&dir);
        let summary = summary?;

        let overruns = summary.faults_by_code.get("ERR_LEN_OVERRUN").copied();
        assert!(
            overruns.unwrap_or(0) > 0,
            "no ERR_LEN_OVERRUN in faults_by_code: {:?}",
            summary.faults_by_code
        );
        Ok(())
    }
}

//! Writes a classic pcap whose frames each hold one CAT021 block that fails at its tail. Used to
//! measure envelope output for a block with many records and a bad last record.
//!
//! Usage: `gen_tail_failed --out <path> --frames <u32>`
//!
//! The file has a microsecond-magic classic header with Ethernet linktype. Frame `i` has the
//! timestamp `EPOCH_NS + i` milliseconds, and every frame has the same bytes. Each frame is one
//! UDP datagram holding one CAT021 block of 65492 bytes: 32744 records of `40 00`, then one
//! record of `40`. The block's LEN is 65492, so the last record is cut short. `--frames 0` writes
//! a header-only file. Prints one JSON line with the byte and frame counts.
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

/// One two-byte record: FSPEC 0x40 (FRN 2 only), then one data byte.
const PAIR: [u8; 2] = [0x40, 0x00];
/// Number of two-byte records in the block body.
const PAIR_COUNT: usize = 32_744;
/// The record after the pairs: a single octet, so the block ends one byte short of a record.
const TAIL: u8 = 0x40;
/// The category of the block.
const CAT021: u8 = 21;

struct Options {
    out: PathBuf,
    frames: u32,
}

fn main() -> Result<(), Box<dyn Error>> {
    let opts = parse_args(env::args().skip(1))?;
    let bytes = generate(&opts)?;
    println!(
        "{}",
        json!({
            "bytes": bytes,
            "frames": opts.frames,
        })
    );
    Ok(())
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, Box<dyn Error>> {
    let mut args = args;
    let mut out = None;
    let mut frames = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--out" => out = Some(PathBuf::from(value)),
            "--frames" => frames = Some(value.parse::<u32>()?),
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    Ok(Options {
        out: out.ok_or("--out is required")?,
        frames: frames.ok_or("--frames is required")?,
    })
}

/// Writes the file and returns its size in bytes. The file is created new, so an existing file is
/// an error.
fn generate(opts: &Options) -> Result<u64, Box<dyn Error>> {
    let data = udp_bytes(&block_payload()?)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&opts.out)?;
    let mut out = BufWriter::with_capacity(BUFFER_BYTES, file);
    write_global_header(&mut out)?;
    let mut bytes = GLOBAL_HEADER_BYTES;
    for index in 0..u64::from(opts.frames) {
        let written = write_record(&mut out, index, &data)?;
        bytes = bytes.checked_add(written).ok_or("byte count overflow")?;
    }
    out.flush()?;
    Ok(bytes)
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

/// The UDP payload: one CAT021 block. Its LEN is 65492, the three header bytes plus the body.
fn block_payload() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body: Vec<u8> = Vec::with_capacity(PAIR_COUNT.saturating_mul(2).saturating_add(1));
    for _ in 0..PAIR_COUNT {
        body.extend_from_slice(&PAIR);
    }
    body.push(TAIL);
    let len = u16::try_from(body.len().checked_add(3).ok_or("block length overflow")?)?;
    let mut block = vec![CAT021];
    block.extend_from_slice(&len.to_be_bytes());
    block.extend_from_slice(&body);
    Ok(block)
}

/// Divides, returning 0 for a zero divisor. Every divisor here is a nonzero constant.
fn div(value: u64, divisor: u64) -> u64 {
    value.checked_div(divisor).unwrap_or(0)
}

/// The remainder of `value` by `divisor`, or 0 for a zero divisor.
fn rem(value: u64, divisor: u64) -> u64 {
    value.checked_rem(divisor).unwrap_or(0)
}

/// An Ethernet / IPv4 / UDP frame to port 21 carrying `payload`. Copied from
/// `examples/gen_big.rs`.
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
    fn two_frames_stream_small_lines() -> Result<(), Box<dyn Error>> {
        let dir = env::temp_dir().join(format!(
            "fm-gen-tail-failed-{}-two_frames_stream_small_lines",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let result = check_two_frames(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    fn check_two_frames(dir: &std::path::Path) -> Result<(), Box<dyn Error>> {
        let input = dir.join("two.pcap");
        generate(&Options {
            out: input.clone(),
            frames: 2,
        })?;
        let envelopes = dir.join("envelopes.ndjson");
        let out_dir = dir.join("out");
        let opts = CleanOptions {
            envelopes: Some(envelopes.clone()),
            ..CleanOptions::default()
        };
        let summary = run_clean(&input, &out_dir, &opts)?;

        assert_eq!(summary.frames_in, 2);
        assert_eq!(summary.frames_quarantined, 2);
        assert_eq!(summary.records_by_status.ok, 0);
        assert_eq!(summary.records_by_status.recovered, 65488);
        assert_eq!(summary.records_by_status.quarantined, 2);
        assert_eq!(
            summary
                .faults_by_code
                .get("WARN_BLOCK_TAIL_FAILED")
                .copied(),
            Some(65488)
        );

        let faults_path = out_dir.join("faults.jsonl");
        let faults = std::fs::read_to_string(&faults_path)?;
        let lines: Vec<&str> = faults.lines().collect();
        assert_eq!(lines.len(), 65490);
        for line in &lines {
            assert!(line.len() <= 4096, "line longer than 4096 bytes");
            assert!(
                !line.contains(concat!("raw_block", "_hex")),
                "old field name in output"
            );
            let value: serde_json::Value = serde_json::from_str(line)?;
            let record_index = value
                .get("provenance")
                .and_then(|provenance| provenance.get("record_index_in_block"))
                .and_then(|index| index.as_u64())
                .ok_or("envelope has no record_index_in_block")?;
            let raw_hex = value
                .get("raw_hex")
                .and_then(|raw| raw.as_str())
                .ok_or("envelope has no raw_hex")?;
            let expected = if record_index < 32744 { "4000" } else { "40" };
            assert_eq!(raw_hex, expected, "raw_hex of record {record_index}");
        }

        let faults_len = std::fs::metadata(&faults_path)?.len();
        let envelopes_len = std::fs::metadata(&envelopes)?.len();
        assert_eq!(envelopes_len, faults_len);
        Ok(())
    }
}

//! Fault-injection fixtures (ADR-001 plan step 16). Each test writes a small classic pcap with one
//! fault row from the fault table (ADR-001 core codec, rows F1 to F14, plus F15 and F16 from
//! addenda 3), runs `run_clean` on it, and checks the codes, the offsets, the partition of frames,
//! the neighbour envelopes, and the byte sizes.
//!
//! F16 is a pcapng file, so it checks frame counts instead of the classic byte-size equation.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[path = "support/fixtures.rs"]
mod fixtures;

use std::error::Error;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use flightmind_core::block::{decode_block, split_datagram, BlockOutcome, SplitItem};
use flightmind_core::clean::{load_registry, run_clean, CleanOptions, RunSummary};
use flightmind_core::envelope::{BlockCtx, Envelope, FrameCtx};
use flightmind_core::frame::{udp_of, Frame, FrameOutcome};
use flightmind_core::spec::SpecRegistry;
use serde_json::Value as Json;

use fixtures::{
    block_of, frame_of, ipv4_fragment, join, raw_block, raw_ip_bytes, read_frames, snapped,
    two_interface_pcapng, udp_bytes, udp_frame, write_pcap, TestResult, GOOD_RECORD,
    PAYLOAD_OFFSET, RE_UNDERFLOW_RECORD,
};

/// The file name the input gets. The envelopes name their source by it.
const SOURCE: &str = "input.pcap";

/// A scratch directory under the system temp dir, removed on creation and again on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("fm-fault-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One `run_clean` call on a fixture, with what the asserts read.
struct Run {
    _scratch: Scratch,
    out: PathBuf,
    summary: RunSummary,
    input_frames: Vec<Frame>,
    envelopes: Vec<Json>,
    registry: SpecRegistry,
}

/// Writes `frames` as the input, runs `run_clean` with the envelopes file on, and checks the size
/// equation `size(clean) + size(quarantine) == size(input) + 24`.
fn run(name: &str, frames: &[Frame]) -> Result<Run, Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join(SOURCE);
    write_pcap(&input, frames)?;
    run_on(scratch, &input, true)
}

/// Writes `bytes` as the input file (a pcapng file in the tests that use this), runs
/// `run_clean` on it, and checks the frame counts. The classic byte-size equation does not apply.
fn run_pcapng(name: &str, bytes: &[u8]) -> Result<Run, Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join(SOURCE);
    fs::write(&input, bytes)?;
    run_on(scratch, &input, false)
}

/// Runs `run_clean` on `input`. When `classic` is true, also checks the size equation.
fn run_on(scratch: Scratch, input: &Path, classic: bool) -> Result<Run, Box<dyn Error>> {
    let out = scratch.0.join("out");
    let envelopes_path = scratch.0.join("envelopes.ndjson");
    let options = CleanOptions {
        envelopes: Some(envelopes_path.clone()),
        ..CleanOptions::default()
    };
    let summary = run_clean(input, &out, &options)?;
    if !summary.complete {
        return Err(format!("run stopped early: {:?}", summary.stop_fault).into());
    }
    if classic {
        let input_len = fs::metadata(input)?.len();
        let clean_len = fs::metadata(out.join("clean.pcap"))?.len();
        let quarantine_len = fs::metadata(out.join("quarantine.pcap"))?.len();
        assert_eq!(
            clean_len.saturating_add(quarantine_len),
            input_len.saturating_add(24),
            "size(clean) + size(quarantine) must equal size(input) + 24"
        );
    }
    Ok(Run {
        _scratch: scratch,
        out,
        summary,
        input_frames: read_frames(input)?,
        envelopes: read_envelopes(&envelopes_path)?,
        registry: load_registry(None)?,
    })
}

fn read_envelopes(path: &Path) -> Result<Vec<Json>, Box<dyn Error>> {
    let reader = BufReader::new(File::open(path)?);
    let mut envelopes = Vec::new();
    for line in reader.lines() {
        envelopes.push(serde_json::from_str::<Json>(&line?)?);
    }
    Ok(envelopes)
}

fn frame_index_of(envelope: &Json) -> Option<u64> {
    envelope.pointer("/provenance/frame_index")?.as_u64()
}

fn block_index_of(envelope: &Json) -> Option<u64> {
    envelope
        .pointer("/provenance/block_index_in_frame")?
        .as_u64()
}

fn record_index_of(envelope: &Json) -> Option<u64> {
    envelope
        .pointer("/provenance/record_index_in_block")?
        .as_u64()
}

fn faults_in(envelope: &Json) -> &[Json] {
    envelope
        .pointer("/health/faults")
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Every fault of every envelope of `frame`, in envelope order.
fn faults_of_frame(run: &Run, frame: u64) -> Vec<Json> {
    run.envelopes
        .iter()
        .filter(|envelope| frame_index_of(envelope) == Some(frame))
        .flat_map(|envelope| faults_in(envelope).iter().cloned())
        .collect()
}

/// The codes of every fault of `frame`, in order.
fn codes_of_frame(run: &Run, frame: u64) -> Vec<String> {
    faults_of_frame(run, frame)
        .iter()
        .filter_map(|fault| fault.get("code")?.as_str().map(str::to_string))
        .collect()
}

/// The one fault of `frame`. An error if the frame has no fault or more than one.
fn only_fault(run: &Run, frame: u64) -> Result<Json, Box<dyn Error>> {
    let mut faults = faults_of_frame(run, frame);
    if faults.len() != 1 {
        return Err(format!("frame {frame}: expected one fault, got {faults:?}").into());
    }
    faults.pop().ok_or_else(|| "frame has no fault".into())
}

/// The envelope of record `record` of block `block` in `frame`.
fn record_envelope(
    run: &Run,
    frame: u64,
    block: u64,
    record: u64,
) -> Result<&Json, Box<dyn Error>> {
    run.envelopes
        .iter()
        .find(|envelope| {
            frame_index_of(envelope) == Some(frame)
                && block_index_of(envelope) == Some(block)
                && record_index_of(envelope) == Some(record)
        })
        .ok_or_else(|| {
            format!("no envelope for frame {frame} block {block} record {record}").into()
        })
}

fn health_of(envelope: &Json) -> Option<&str> {
    envelope.pointer("/health/status")?.as_str()
}

/// The record envelopes of block `block` of `frame` (not block or frame envelopes).
fn record_envelopes(run: &Run, frame: u64, block: u64) -> Vec<Json> {
    run.envelopes
        .iter()
        .filter(|envelope| {
            frame_index_of(envelope) == Some(frame)
                && block_index_of(envelope) == Some(block)
                && record_index_of(envelope).is_some()
        })
        .cloned()
        .collect()
}

/// The record envelopes of block `block` of `frame`, built from the input bytes the way a
/// standalone decode gives them: `udp_of`, then `split_datagram`, then `decode_block` on the
/// block's own bytes. Follows `envelopes_of` in `tests/envelope_schema.rs`.
fn standalone_records(
    registry: &SpecRegistry,
    frame: &Frame,
    block: usize,
) -> Result<Vec<Json>, Box<dyn Error>> {
    let datagram = match udp_of(frame, 1) {
        FrameOutcome::Udp(datagram) => datagram,
        other => return Err(format!("frame {} is not UDP: {other:?}", frame.index).into()),
    };
    let item = split_datagram(datagram.payload, datagram.payload_offset)
        .into_iter()
        .nth(block)
        .ok_or("block index out of range")?;
    let SplitItem::Block { offset, cat, bytes } = item else {
        return Err(format!("item {block} of frame {} is not a block", frame.index).into());
    };
    let ctx = BlockCtx {
        frame: FrameCtx {
            source_file: SOURCE,
            frame,
        },
        udp: &datagram,
        block_index: u32::try_from(block)?,
        offset,
        bytes,
    };
    let BlockOutcome::Decoded { records, .. } = decode_block(registry, cat, bytes) else {
        return Err(format!("block {block} of frame {} was skipped", frame.index).into());
    };
    let spec = registry.get(cat).ok_or("the block category has no spec")?;
    let mut envelopes = Vec::new();
    for (index, outcome) in records.iter().enumerate() {
        let envelope = Envelope::from_record(&ctx, spec, u32::try_from(index)?, outcome);
        envelopes.push(serde_json::to_value(&envelope)?);
    }
    Ok(envelopes)
}

/// Asserts that the record envelopes of one block in the output equal that block decoded on its
/// own.
fn assert_block_matches_standalone(run: &Run, frame: u64, block: usize) -> TestResult {
    let input = run
        .input_frames
        .iter()
        .find(|candidate| candidate.index == frame)
        .ok_or("no such input frame")?;
    let want = standalone_records(&run.registry, input, block)?;
    assert!(
        !want.is_empty(),
        "frame {frame} block {block} has no records"
    );
    let got = record_envelopes(run, frame, u64::try_from(block)?);
    assert_eq!(
        got, want,
        "frame {frame} block {block}: output envelopes differ from the standalone decode"
    );
    Ok(())
}

/// Asserts the frame partition: the quarantine file holds exactly the input frames in
/// `quarantined`, in order, and the clean file holds the rest. The counters agree with both.
fn assert_partition(run: &Run, quarantined: &[u64], passthrough: u64) -> TestResult {
    let total = u64::try_from(run.input_frames.len())?;
    assert_eq!(run.summary.frames_in, total, "frames_in");
    assert_eq!(
        run.summary.frames_quarantined,
        u64::try_from(quarantined.len())?,
        "frames_quarantined"
    );
    assert_eq!(
        run.summary.frames_passthrough, passthrough,
        "frames_passthrough"
    );
    let clean_cat021 = total
        .saturating_sub(u64::try_from(quarantined.len())?)
        .saturating_sub(passthrough);
    assert_eq!(
        run.summary.frames_clean_cat021, clean_cat021,
        "frames_clean_cat021"
    );

    let mut want_quarantine = Vec::new();
    let mut want_clean = Vec::new();
    for frame in &run.input_frames {
        if quarantined.contains(&frame.index) {
            want_quarantine.push(frame.data.clone());
        } else {
            want_clean.push(frame.data.clone());
        }
    }
    let quarantine: Vec<Vec<u8>> = read_frames(&run.out.join("quarantine.pcap"))?
        .into_iter()
        .map(|frame| frame.data)
        .collect();
    let clean: Vec<Vec<u8>> = read_frames(&run.out.join("clean.pcap"))?
        .into_iter()
        .map(|frame| frame.data)
        .collect();
    assert_eq!(
        quarantine, want_quarantine,
        "quarantine.pcap holds the wrong frames"
    );
    assert_eq!(clean, want_clean, "clean.pcap holds the wrong frames");
    Ok(())
}

/// The good CAT021 block used as a neighbour in most fixtures.
fn good_block() -> Result<Vec<u8>, Box<dyn Error>> {
    block_of(&[GOOD_RECORD.as_slice()])
}

#[test]
fn f1_snaplen_cuts_the_udp_payload() -> TestResult {
    let good = good_block()?;
    // 50 captured bytes: 42 bytes of headers and 8 of a 33-byte payload. The original length is
    // the full frame.
    let cut = snapped(udp_frame(0, &good)?, 50);
    let run = run("f1", &[cut, udp_frame(1, &good)?])?;

    let fault = only_fault(&run, 0)?;
    assert_eq!(fault.get("code"), Some(&Json::from("ERR_UDP_TRUNCATED")));
    assert_eq!(fault.get("frame_offset"), Some(&Json::from(14)));
    assert_eq!(fault.get("file_offset"), Some(&Json::from(24)));
    assert_eq!(
        codes_of_frame(&run, 1),
        Vec::<String>::new(),
        "next frame has a fault"
    );
    assert_eq!(health_of(record_envelope(&run, 1, 0, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f2_stray_bytes_after_a_good_block() -> TestResult {
    let good = good_block()?;
    let stray: [u8; 2] = [0x15, 0x01];
    let run = run(
        "f2",
        &[
            udp_frame(0, &join(&[good.as_slice(), stray.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_BLOCK_HEADER_TRUNCATED"]);
    let fault = only_fault(&run, 0)?;
    // The good block is 33 bytes, so the stray bytes start at payload offset 33.
    let stray_at = PAYLOAD_OFFSET.saturating_add(33);
    assert_eq!(fault.get("frame_offset"), Some(&Json::from(stray_at)));
    assert_eq!(fault.get("remaining_bytes"), Some(&Json::from(2)));
    assert_eq!(health_of(record_envelope(&run, 0, 0, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 0)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f3_len_0_1_and_2_give_len_too_small() -> TestResult {
    let good = good_block()?;
    let bad_0: [u8; 5] = [21, 0, 0, 7, 8];
    let bad_1: [u8; 5] = [21, 0, 1, 7, 8];
    let bad_2: [u8; 5] = [21, 0, 2, 7, 8];
    let run = run(
        "f3",
        &[
            udp_frame(0, &bad_0)?,
            udp_frame(1, &good)?,
            udp_frame(2, &bad_1)?,
            udp_frame(3, &good)?,
            udp_frame(4, &bad_2)?,
            udp_frame(5, &good)?,
        ],
    )?;

    for (frame, declared) in [(0_u64, 0_u32), (2, 1), (4, 2)] {
        assert_eq!(
            codes_of_frame(&run, frame),
            ["ERR_LEN_TOO_SMALL"],
            "frame {frame}"
        );
        let fault = only_fault(&run, frame)?;
        assert_eq!(fault.get("frame_offset"), Some(&Json::from(PAYLOAD_OFFSET)));
        assert_eq!(fault.get("declared_len"), Some(&Json::from(declared)));
        assert_eq!(fault.get("remaining_bytes"), Some(&Json::from(5)));
        assert_block_matches_standalone(&run, frame.saturating_add(1), 0)?;
    }
    assert_partition(&run, &[0, 2, 4], 0)
}

#[test]
fn f4_len_greater_than_the_remaining_bytes_gives_len_overrun() -> TestResult {
    let good = good_block()?;
    // LEN 64 declared, 33 bytes present (3 header bytes and one 30-byte record).
    let mut payload: Vec<u8> = vec![21, 0, 64];
    payload.extend_from_slice(GOOD_RECORD.as_slice());
    let run = run("f4", &[udp_frame(0, &payload)?, udp_frame(1, &good)?])?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_LEN_OVERRUN"]);
    let fault = only_fault(&run, 0)?;
    assert_eq!(fault.get("frame_offset"), Some(&Json::from(PAYLOAD_OFFSET)));
    assert_eq!(fault.get("declared_len"), Some(&Json::from(64)));
    assert_eq!(fault.get("remaining_bytes"), Some(&Json::from(33)));
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f5_fx_on_every_byte_gives_fspec_unterminated_and_the_next_block_is_ok() -> TestResult {
    let good = good_block()?;
    let bad = raw_block(21, &[0x81; 4])?;
    let run = run(
        "f5",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_FSPEC_UNTERMINATED"]);
    assert_eq!(
        health_of(record_envelope(&run, 0, 0, 0)?),
        Some("QUARANTINED")
    );
    assert_eq!(health_of(record_envelope(&run, 0, 1, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f6_eight_byte_fspec_gives_fspec_too_long() -> TestResult {
    let good = good_block()?;
    // Seven octets with FX set, then an eighth octet.
    let bad = raw_block(21, &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00])?;
    let run = run(
        "f6",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_FSPEC_TOO_LONG"]);
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f7_frn_43_set_gives_fspec_undefined_frn() -> TestResult {
    let good = good_block()?;
    // FRN 43 is the top bit of the seventh octet. The UAP has it as a spare slot.
    let bad = raw_block(21, &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x80])?;
    let run = run(
        "f7",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_FSPEC_UNDEFINED_FRN"]);
    let detail = only_fault(&run, 0)?
        .get("detail")
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_string();
    assert!(detail.contains("43"), "detail is {detail:?}");
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f8_item_130_cut_to_three_bytes_gives_item_truncated() -> TestResult {
    let good = good_block()?;
    // FSPEC with FRN 6 (I021/130) only. Its 6 bytes are cut to the first 3.
    let bad = raw_block(21, &[0x04, 0x10, 0x00, 0x00])?;
    let run = run(
        "f8",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_ITEM_TRUNCATED"]);
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f9_extended_item_with_fx_on_last_group_gives_too_long_and_unterminated_gives_unterminated(
) -> TestResult {
    let good = good_block()?;
    // I021/040 has three groups. FSPEC with FRN 2 only, then all three groups with FX set.
    let too_long = raw_block(21, &[0x40, 0x01, 0x01, 0x01])?;
    // The same, but the block ends after the first group with FX set.
    let unterminated = raw_block(21, &[0x40, 0x01])?;
    let run = run(
        "f9",
        &[
            udp_frame(0, &join(&[too_long.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
            udp_frame(2, &join(&[unterminated.as_slice(), good.as_slice()]))?,
            udp_frame(3, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_EXTENDED_TOO_LONG"]);
    assert_eq!(codes_of_frame(&run, 2), ["ERR_EXTENDED_UNTERMINATED"]);
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_block_matches_standalone(&run, 2, 1)?;
    assert_block_matches_standalone(&run, 3, 0)?;
    assert_partition(&run, &[0, 2], 0)
}

#[test]
fn f10_repetitive_count_200_with_one_element_gives_rep_overrun() -> TestResult {
    let good = good_block()?;
    // FSPEC with FRN 39 (I021/250) only. REP is 200, and one 8-byte element follows.
    let mut body: Vec<u8> = vec![0x01, 0x01, 0x01, 0x01, 0x01, 0x10, 200];
    body.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0]);
    let bad = raw_block(21, &body)?;
    let run = run(
        "f10",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_REP_OVERRUN"]);
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f11_re_with_len_zero_or_len_past_the_end_gives_explicit_faults() -> TestResult {
    let good = good_block()?;
    // FSPEC with FRN 48 (RE) only, then the RE item.
    let len_zero = raw_block(21, &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x00])?;
    let overrun = raw_block(
        21,
        &[0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x06, 0x80, 0x08],
    )?;
    let run = run(
        "f11",
        &[
            udp_frame(0, &join(&[len_zero.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
            udp_frame(2, &join(&[overrun.as_slice(), good.as_slice()]))?,
            udp_frame(3, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_EXPLICIT_LEN_ZERO"]);
    assert_eq!(codes_of_frame(&run, 2), ["ERR_EXPLICIT_OVERRUN"]);
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_block_matches_standalone(&run, 2, 1)?;
    assert_block_matches_standalone(&run, 3, 0)?;
    assert_partition(&run, &[0, 2], 0)
}

#[test]
fn f12_re_underflow_is_recovered_and_the_next_record_and_block_are_ok() -> TestResult {
    let good = good_block()?;
    let bad = block_of(&[RE_UNDERFLOW_RECORD.as_slice(), GOOD_RECORD.as_slice()])?;
    let run = run(
        "f12",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    let re_record = record_envelope(&run, 0, 0, 0)?;
    assert_eq!(health_of(re_record), Some("RECOVERED"));
    assert_eq!(
        re_record.pointer("/asterix/items/RE/decoded"),
        Some(&Json::Null)
    );
    let re_error = re_record
        .pointer("/asterix/items/RE/decode_error")
        .and_then(Json::as_str)
        .unwrap_or_default();
    assert!(
        re_error.starts_with("ERR_EXPLICIT_UNDERFLOW"),
        "decode_error is {re_error:?}"
    );
    assert_eq!(health_of(record_envelope(&run, 0, 0, 1)?), Some("OK"));
    assert_eq!(health_of(record_envelope(&run, 0, 1, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 0)?;
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f12_re_inner_overrun_is_recovered_with_re_kept_raw() -> TestResult {
    let good = good_block()?;
    // FSPEC with FRN 48 (RE) only. The RE has L = 4: its content is FSPEC 0xC0 (BPS and SH
    // flagged) and BPS 08 54. SH needs more bytes than L allows, so the inner decode overruns.
    let re_overrun: [u8; 11] = [
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x04, 0xC0, 0x08, 0x54,
    ];
    let bad = block_of(&[re_overrun.as_slice(), GOOD_RECORD.as_slice()])?;
    let run = run(
        "f12_inner",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    let re_record = record_envelope(&run, 0, 0, 0)?;
    assert_eq!(health_of(re_record), Some("RECOVERED"));
    assert_eq!(
        re_record.pointer("/asterix/items/RE/decoded"),
        Some(&Json::Null)
    );
    let re_error = re_record
        .pointer("/asterix/items/RE/decode_error")
        .and_then(Json::as_str)
        .unwrap_or_default();
    assert!(
        re_error.starts_with("ERR_EXPLICIT_CONTENT_INVALID: ERR_ITEM_TRUNCATED at RE/SH"),
        "decode_error is {re_error:?}"
    );
    assert_eq!(health_of(record_envelope(&run, 0, 0, 1)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 0)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}
#[test]
fn f13_good_record_then_bad_record_recovers_the_first_and_quarantines_the_tail() -> TestResult {
    let good = good_block()?;
    // Record 1 is one FSPEC octet with FX set and nothing after it.
    let fspec_only: [u8; 1] = [0x81];
    let bad = block_of(&[GOOD_RECORD.as_slice(), fspec_only.as_slice()])?;
    let run = run(
        "f13",
        &[
            udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?,
            udp_frame(1, &good)?,
        ],
    )?;

    let first = record_envelope(&run, 0, 0, 0)?;
    assert_eq!(health_of(first), Some("RECOVERED"));
    assert_eq!(fault_codes_of(first), ["WARN_BLOCK_TAIL_FAILED"]);
    let tail = record_envelope(&run, 0, 0, 1)?;
    assert_eq!(health_of(tail), Some("QUARANTINED"));
    assert_eq!(fault_codes_of(tail), ["ERR_FSPEC_UNTERMINATED"]);
    assert_eq!(health_of(record_envelope(&run, 0, 1, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 1)?;
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f13_recovered_record_is_written_to_faults_jsonl() -> TestResult {
    let good = good_block()?;
    // The same fixture as the F13 test above: record 0 recovers, record 1 quarantines the tail.
    let fspec_only: [u8; 1] = [0x81];
    let bad = block_of(&[GOOD_RECORD.as_slice(), fspec_only.as_slice()])?;
    let run = run(
        "f13_faults_jsonl",
        &[udp_frame(0, &join(&[bad.as_slice(), good.as_slice()]))?],
    )?;
    let written = read_envelopes(&run.out.join("faults.jsonl"))?;
    let [recovered, quarantined] = written.as_slice() else {
        return Err(format!("expected 2 lines in faults.jsonl, got {}", written.len()).into());
    };
    assert_eq!(frame_index_of(recovered), Some(0));
    assert_eq!(block_index_of(recovered), Some(0));
    assert_eq!(record_index_of(recovered), Some(0));
    assert_eq!(health_of(recovered), Some("RECOVERED"));
    assert_eq!(fault_codes_of(recovered), ["WARN_BLOCK_TAIL_FAILED"]);
    assert_eq!(record_index_of(quarantined), Some(1));
    assert_eq!(health_of(quarantined), Some("QUARANTINED"));
    Ok(())
}
/// The codes of the faults in one envelope.
fn fault_codes_of(envelope: &Json) -> Vec<String> {
    faults_in(envelope)
        .iter()
        .filter_map(|fault| fault.get("code")?.as_str().map(str::to_string))
        .collect()
}

#[test]
fn f14_trailing_zeros_cat023_block_and_ip_fragment() -> TestResult {
    let good = good_block()?;
    let cat023 = raw_block(23, &[0x07])?;
    let zeros: [u8; 2] = [0, 0];
    let run = run(
        "f14",
        &[
            // Trailing zero bytes after a good block: padding, not an error.
            udp_frame(0, &join(&[good.as_slice(), zeros.as_slice()]))?,
            // A CAT023 block between two CAT021 blocks: skipped, and both CAT021 blocks are OK.
            udp_frame(
                1,
                &join(&[good.as_slice(), cat023.as_slice(), good.as_slice()]),
            )?,
            // An IPv4 fragment: quarantined, not reassembled.
            ipv4_fragment(2, &good)?,
            udp_frame(3, &good)?,
        ],
    )?;

    assert_eq!(codes_of_frame(&run, 0), Vec::<String>::new());
    assert_block_matches_standalone(&run, 0, 0)?;
    assert_eq!(codes_of_frame(&run, 1), Vec::<String>::new());
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_block_matches_standalone(&run, 1, 2)?;
    assert_eq!(codes_of_frame(&run, 2), ["ERR_IP_FRAGMENTED"]);
    let fault = only_fault(&run, 2)?;
    assert_eq!(fault.get("frame_offset"), Some(&Json::from(14)));
    // Frame 0 is 77 bytes and frame 1 is 112 bytes, after the 24-byte file header and each 16-byte
    // record header: 24 + (16 + 77) + (16 + 112) = 245.
    assert_eq!(fault.get("file_offset"), Some(&Json::from(245)));
    assert_block_matches_standalone(&run, 3, 0)?;
    assert_eq!(
        run.summary.faults_by_code.get("WARN_TRAILING_PADDING"),
        Some(&1)
    );
    assert_eq!(
        run.summary.faults_by_code.get("INFO_SKIPPED_CATEGORY"),
        Some(&1)
    );
    assert_eq!(
        run.summary.faults_by_code.get("ERR_IP_FRAGMENTED"),
        Some(&1)
    );
    assert_partition(&run, &[2], 0)
}

#[test]
fn f15_ipv4_ihl_4_gives_frame_malformed_and_the_next_frame_is_ok() -> TestResult {
    let good = good_block()?;
    // The IPv4 header length becomes 4 words (16 bytes), below the 20-byte minimum. The first
    // IPv4 byte is 0x45 (version 4, IHL 5) and becomes 0x44.
    let mut bad = udp_bytes(&good)?;
    *bad.get_mut(14).ok_or("frame shorter than 15 bytes")? = 0x44;
    let run = run("f15", &[frame_of(0, bad)?, udp_frame(1, &good)?])?;

    assert_eq!(codes_of_frame(&run, 0), ["ERR_FRAME_MALFORMED"]);
    assert_eq!(
        codes_of_frame(&run, 1),
        Vec::<String>::new(),
        "next frame has a fault"
    );
    assert_eq!(health_of(record_envelope(&run, 1, 0, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 1, 0)?;
    assert_partition(&run, &[0], 0)
}

#[test]
fn f16_mixed_linktypes_give_linktype_mixed_and_the_interface_0_packets_stay_ok() -> TestResult {
    let good = good_block()?;
    // Interface 0 is Ethernet and interface 1 is raw IP. The raw IP packet is the middle one.
    let bytes = two_interface_pcapng(&[
        (0, udp_bytes(&good)?),
        (1, raw_ip_bytes(&good)?),
        (0, udp_bytes(&good)?),
    ])?;
    let run = run_pcapng("f16", &bytes)?;

    assert_eq!(
        codes_of_frame(&run, 0),
        Vec::<String>::new(),
        "frame 0 has a fault"
    );
    assert_eq!(codes_of_frame(&run, 1), ["ERR_LINKTYPE_MIXED"]);
    assert_eq!(
        codes_of_frame(&run, 2),
        Vec::<String>::new(),
        "frame 2 has a fault"
    );
    assert_eq!(health_of(record_envelope(&run, 0, 0, 0)?), Some("OK"));
    assert_eq!(health_of(record_envelope(&run, 2, 0, 0)?), Some("OK"));
    assert_block_matches_standalone(&run, 0, 0)?;
    assert_block_matches_standalone(&run, 2, 0)?;
    // Every input frame lands in exactly one output file.
    let clean_frames = read_frames(&run.out.join("clean.pcap"))?.len();
    let quarantine_frames = read_frames(&run.out.join("quarantine.pcap"))?.len();
    assert_eq!(
        clean_frames.saturating_add(quarantine_frames),
        run.input_frames.len(),
        "frame counts of clean and quarantine must add up to the input"
    );
    assert_partition(&run, &[1], 0)
}

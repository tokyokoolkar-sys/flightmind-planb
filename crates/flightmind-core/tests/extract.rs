//! End-to-end tests of the extract mode (`run_extract`, and `flightmind extract` in the CLI). Each
//! test writes a small recording, extracts a frame region from it, and compares the result with a
//! whole-file run (`run_clean`) on the same recording. Extract output for a region must match the
//! whole-file output for the same frames.
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
#[cfg(feature = "cli")]
use std::process::Command;

use etherparse::PacketBuilder;
use flightmind_core::clean::{
    run_clean, run_extract, CleanOptions, FrameRange, PipelineError, RegionEnd, Tail,
};
use flightmind_core::fault::FaultCode;
use flightmind_core::frame::{FileHeader, Frame, FrameReader};
use flightmind_core::sink::pcap_out::PcapOut;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn Error>>;

/// A 30-byte CAT021 record: FSPEC, I010, I040, I130, I080, I170 and RE (BPS). Hand-worked in
/// `codec::decode`.
const GOOD_RECORD: [u8; 30] = [
    0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
    0x35, 0x0C, // I010
    0x0B, 0x8C, // I040
    0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
    0x48, 0x40, 0xD6, // I080
    0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
    0x04, 0x80, 0x08, 0x54, // RE
];

const TS: u64 = 1_796_058_000_123_456_789;

/// File offset of frame 1 in the 3-frame input: 24 bytes of file header, then frame 0's 91-byte
/// record (16-byte record header and 75-byte frame).
const FRAME1_OFFSET: u64 = 115;

/// File offset of frame 2 in the 3-frame input: frame 1's record is 93 bytes (16 + 77).
const FRAME2_OFFSET: u64 = 208;

/// The 3-frame input cut inside its third record: 24 bytes of frame 2's record are left.
const TRUNCATED_BYTES: u64 = 232;

/// Length of the unframed tail that `TRUNCATED_BYTES` leaves after frame 1.
const TAIL_LENGTH: u64 = 24;

/// One CAT021 block: CAT, a 16-bit LEN that counts the header, then the records.
fn block_of(records: &[&[u8]]) -> Result<Vec<u8>, Box<dyn Error>> {
    let body: Vec<u8> = records
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    let len = u16::try_from(body.len() + 3)?;
    let mut bytes = vec![21];
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}

/// An Ethernet / IPv4 / UDP frame to port 21 carrying `payload`.
fn udp_frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
        .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
        .udp(21, 1234);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

/// An Ethernet / IPv4 / TCP frame carrying `payload`. The pipeline passes it through.
fn tcp_frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
        .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
        .tcp(21, 1234, 0, 4096);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

fn frame_of(index: u64, data: Vec<u8>, ts_ns: u64) -> Result<Frame, Box<dyn Error>> {
    let (ts_sec, ts_frac) =
        flightmind_core::frame::split_ns(ts_ns).ok_or("timestamp does not fit")?;
    Ok(Frame {
        index,
        file_offset: 0,
        ts_ns,
        ts_sec,
        ts_frac,
        linktype: 1,
        origlen: u32::try_from(data.len())?,
        data,
    })
}

fn header() -> FileHeader {
    FileHeader {
        big_endian: false,
        nanosecond: true,
        version_major: 2,
        version_minor: 4,
        thiszone: 0,
        sigfigs: 0,
        snaplen: 65_535,
        linktype: 1,
    }
}

/// Frame 0: one clean CAT021 block. Frame 1: the same block, then a 2-byte block header that
/// cannot be read (ERR_BLOCK_HEADER_TRUNCATED). Frame 2: TCP, which passes through.
fn three_frames() -> Result<Vec<Frame>, Box<dyn Error>> {
    let clean = block_of(&[GOOD_RECORD.as_slice()])?;
    let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
    broken.extend_from_slice(&[0x15, 0x01]);
    Ok(vec![
        frame_of(0, udp_frame(&clean)?, TS)?,
        frame_of(1, udp_frame(&broken)?, TS + 1_000_000)?,
        frame_of(2, tcp_frame(&[0xAA; 10])?, TS + 2_000_000)?,
    ])
}

/// Frames 0 to 4: clean, broken, clean, broken, clean. Frames 1 and 3 each carry one fault.
fn five_frames() -> Result<Vec<Frame>, Box<dyn Error>> {
    let clean = block_of(&[GOOD_RECORD.as_slice()])?;
    let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
    broken.extend_from_slice(&[0x15, 0x01]);
    Ok(vec![
        frame_of(0, udp_frame(&clean)?, TS)?,
        frame_of(1, udp_frame(&broken)?, TS + 1_000_000)?,
        frame_of(2, udp_frame(&clean)?, TS + 2_000_000)?,
        frame_of(3, udp_frame(&broken)?, TS + 3_000_000)?,
        frame_of(4, udp_frame(&clean)?, TS + 4_000_000)?,
    ])
}

/// Frames 0 to 4. Each frame is one clean CAT021 block followed by the 2-byte block header that
/// cannot be read, so every frame carries one fault. Frame `index` has timestamp
/// `TS + index * 1_000_000`.
fn five_broken_frames() -> Result<Vec<Frame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    for index in 0..5_u64 {
        let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
        broken.extend_from_slice(&[0x15, 0x01]);
        frames.push(frame_of(
            index,
            udp_frame(&broken)?,
            TS + index * 1_000_000,
        )?);
    }
    Ok(frames)
}

/// Writes `frames` to `path` as a classic pcap. The parent directory must exist.
fn write_frames(path: &Path, frames: &[Frame]) -> Result<(), Box<dyn Error>> {
    let mut out = PcapOut::create(path, &header())?;
    for frame in frames {
        out.write_frame(frame)?;
    }
    out.finish()?;
    Ok(())
}

fn truncate_to(path: &Path, len: u64) -> Result<(), Box<dyn Error>> {
    OpenOptions::new().write(true).open(path)?.set_len(len)?;
    Ok(())
}

fn read_frames(path: &Path) -> Result<Vec<Frame>, Box<dyn Error>> {
    let reader = FrameReader::new(File::open(path)?).map_err(|fault| format!("{fault:?}"))?;
    let frames = reader
        .collect::<Result<Vec<Frame>, _>>()
        .map_err(|fault| format!("{fault:?}"))?;
    Ok(frames)
}

fn sha256_hex(path: &Path) -> Result<String, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn partial_files(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.ends_with(".partial") {
            found.push(name);
        }
    }
    Ok(found)
}

/// A scratch directory under the system temp dir, removed on creation and again on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("fm-extract-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes `frames` into a fresh scratch directory as `input.pcap`. Returns (scratch, input path).
fn input_of(name: &str, frames: &[Frame]) -> Result<(Scratch, PathBuf), Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    write_frames(&input, frames)?;
    Ok((scratch, input))
}

/// The `frame_index` of one envelope line of faults.jsonl or envelopes.ndjson.
fn frame_index_of(line: &str) -> Result<u64, Box<dyn Error>> {
    let json: Json = serde_json::from_str(line)?;
    let index = json
        .pointer("/provenance/frame_index")
        .and_then(Json::as_u64)
        .ok_or("line has no provenance.frame_index")?;
    Ok(index)
}

/// The lines of `text` whose frame index is in `first..=last`, each with its newline, in order.
fn lines_in_frames(text: &str, first: u64, last: u64) -> Result<String, Box<dyn Error>> {
    let mut kept = String::new();
    for line in text.lines() {
        let index = frame_index_of(line)?;
        if (first..=last).contains(&index) {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    Ok(kept)
}

/// The first `count` lines of `text`, each with its newline.
fn first_lines(text: &str, count: usize) -> String {
    text.split_inclusive('\n').take(count).collect()
}

const PCAPNG_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_IDB: u32 = 1;
const PCAPNG_EPB: u32 = 6;

/// Timestamp of the first packet in a pcapng file, in the default units (microseconds).
const PCAPNG_TS_BASE: u64 = 1_796_058_000_000_000;

/// Pads `bytes` with zeros to a multiple of four bytes.
fn pad4(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(bytes.len().next_multiple_of(4), 0);
    out
}

/// One pcapng block: type, total length, body, total length. Little-endian.
fn pcapng_block(block_type: u32, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let total = u32::try_from(body.len().checked_add(12).ok_or("block too long")?)?;
    let mut out = Vec::new();
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_le_bytes());
    Ok(out)
}

/// Section Header Block, version 1.0, unknown section length.
fn pcapng_shb() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x1A2B_3C4D_u32.to_le_bytes());
    body.extend_from_slice(&1_u16.to_le_bytes());
    body.extend_from_slice(&0_u16.to_le_bytes());
    body.extend_from_slice(&[0xff; 8]);
    pcapng_block(PCAPNG_SHB, &body)
}

/// Interface Description Block with no options.
fn pcapng_idb(linktype: u16, snaplen: u32) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = Vec::new();
    body.extend_from_slice(&linktype.to_le_bytes());
    body.extend_from_slice(&0_u16.to_le_bytes());
    body.extend_from_slice(&snaplen.to_le_bytes());
    pcapng_block(PCAPNG_IDB, &body)
}

/// Enhanced Packet Block on interface `if_id`. `units` is the timestamp in microseconds.
fn pcapng_epb(if_id: u32, units: u64, data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let ts_high = u32::try_from(units.checked_shr(32).ok_or("shift")?)?;
    let ts_low = u32::try_from(units & 0xffff_ffff)?;
    // Captured length and original length are both the packet length: no snaplen cut.
    let len = u32::try_from(data.len())?;
    let mut body = Vec::new();
    body.extend_from_slice(&if_id.to_le_bytes());
    body.extend_from_slice(&ts_high.to_le_bytes());
    body.extend_from_slice(&ts_low.to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&pad4(data));
    pcapng_block(PCAPNG_EPB, &body)
}

/// A little-endian pcapng file with one Ethernet interface (id 0) and one enhanced packet block
/// per entry of `packets`, in order.
fn pcapng_ethernet(packets: &[Vec<u8>]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut parts = vec![pcapng_shb()?, pcapng_idb(1, 65_535)?];
    for (index, data) in packets.iter().enumerate() {
        let units = PCAPNG_TS_BASE.saturating_add(u64::try_from(index)?);
        parts.push(pcapng_epb(0, units, data)?);
    }
    Ok(parts.concat())
}

#[test]
fn extract_middle_frame_matches_whole_file() -> TestResult {
    let (scratch, input) = input_of("extract_middle_frame_matches_whole_file", &three_frames()?)?;
    let whole_out = scratch.0.join("whole");
    let whole = run_clean(&input, &whole_out, &CleanOptions::default())?;
    assert_eq!(whole.frames_in, 3);
    let out = scratch.0.join("extract");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 1,
            last: Some(1),
        },
    )?;

    assert_eq!(summary.frames_in, 1);
    assert_eq!(summary.frames_quarantined, 1);
    assert_eq!(summary.frames_clean_cat021, 0);
    assert_eq!(summary.frames_passthrough, 0);
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.frames_skipped, 1);
    assert_eq!(region.first_frame, Some(1));
    assert_eq!(region.last_frame, Some(1));
    assert_eq!(region.start_offset, Some(FRAME1_OFFSET));
    assert_eq!(region.end_offset, Some(FRAME2_OFFSET));
    assert_eq!(region.ended_at, RegionEnd::LastFrame);

    // The reader's own file offset of frame 1 must agree with the region's start.
    let input_frames = read_frames(&input)?;
    assert_eq!(input_frames[1].file_offset, FRAME1_OFFSET);

    let whole_faults = fs::read_to_string(whole_out.join("faults.jsonl"))?;
    let expected = lines_in_frames(&whole_faults, 1, 1)?;
    assert_eq!(expected.lines().count(), 1, "frame 1 has one fault line");
    assert_eq!(fs::read_to_string(out.join("faults.jsonl"))?, expected);
    Ok(())
}

#[test]
fn extract_region_at_start() -> TestResult {
    let frames = three_frames()?;
    let (scratch, input) = input_of("extract_region_at_start", &frames)?;
    let out = scratch.0.join("out");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 0,
            last: Some(0),
        },
    )?;

    assert_eq!(summary.frames_in, 1);
    assert_eq!(summary.frames_clean_cat021, 1);
    assert_eq!(summary.frames_quarantined, 0);
    let [frame0, ..] = frames.as_slice() else {
        return Err("three_frames did not return frames".into());
    };
    let clean = read_frames(&out.join("clean.pcap"))?;
    let clean_data: Vec<&Vec<u8>> = clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(clean_data, [&frame0.data]);
    assert!(read_frames(&out.join("quarantine.pcap"))?.is_empty());
    assert!(partial_files(&out)?.is_empty());
    Ok(())
}

#[test]
fn extract_open_end_reads_to_eof() -> TestResult {
    let frames = three_frames()?;
    let (scratch, input) = input_of("extract_open_end_reads_to_eof", &frames)?;
    let out = scratch.0.join("out");
    let input_len = fs::metadata(&input)?.len();

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 2,
            last: None,
        },
    )?;

    assert_eq!(summary.frames_in, 1);
    assert_eq!(summary.frames_passthrough, 1);
    assert!(summary.complete);
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.ended_at, RegionEnd::Eof);
    assert_eq!(region.end_offset, Some(input_len));
    assert_eq!(region.last_frame, Some(2));
    let [_, _, frame2] = frames.as_slice() else {
        return Err("three_frames did not return frames".into());
    };
    let clean = read_frames(&out.join("clean.pcap"))?;
    let clean_data: Vec<&Vec<u8>> = clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(clean_data, [&frame2.data]);
    Ok(())
}

#[test]
fn extract_last_past_eof_stops_at_last_frame() -> TestResult {
    let (scratch, input) = input_of(
        "extract_last_past_eof_stops_at_last_frame",
        &three_frames()?,
    )?;
    let out = scratch.0.join("out");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 1,
            last: Some(99),
        },
    )?;

    assert_eq!(summary.frames_in, 2);
    assert_eq!(summary.frames_quarantined, 1);
    assert_eq!(summary.frames_passthrough, 1);
    assert!(summary.complete);
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.last_frame, Some(2));
    assert_eq!(region.ended_at, RegionEnd::Eof);
    Ok(())
}

#[test]
fn extract_first_past_eof_is_usage_error() -> TestResult {
    let (scratch, input) = input_of("extract_first_past_eof_is_usage_error", &three_frames()?)?;
    let out = scratch.0.join("out");

    let result = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 3,
            last: None,
        },
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("run_extract accepted a first frame past the end".into()),
    };
    assert!(matches!(
        err,
        PipelineError::RegionOutOfRange {
            first: 3,
            frames_in_file: 3
        }
    ));
    assert_eq!(err.exit_code(), 2);
    assert!(!out.join("run.json").exists());
    assert!(
        partial_files(&out)?.is_empty(),
        "a usage error left .partial files"
    );
    Ok(())
}

#[test]
fn extract_first_after_last_touches_nothing() -> TestResult {
    let (scratch, input) = input_of("extract_first_after_last_touches_nothing", &three_frames()?)?;
    let out = scratch.0.join("out");

    let result = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 2,
            last: Some(1),
        },
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("run_extract accepted a region with last before first".into()),
    };
    assert!(matches!(
        err,
        PipelineError::RegionInvalid { first: 2, last: 1 }
    ));
    assert_eq!(err.exit_code(), 2);
    assert!(!out.exists());
    Ok(())
}

#[test]
fn extract_truncated_tail_inside_region() -> TestResult {
    let (scratch, input) = input_of("extract_truncated_tail_inside_region", &three_frames()?)?;
    truncate_to(&input, TRUNCATED_BYTES)?;
    let whole = run_clean(&input, &scratch.0.join("whole"), &CleanOptions::default())?;
    let out = scratch.0.join("extract");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 1,
            last: None,
        },
    )?;

    assert!(!summary.complete);
    assert_eq!(summary.frames_in, 1);
    let stop = summary.stop_fault.as_ref().ok_or("no stop_fault")?;
    assert_eq!(stop.code, FaultCode::ErrUnframedTail);
    assert_eq!(stop.file_offset, Some(FRAME2_OFFSET));
    let whole_stop = whole
        .stop_fault
        .as_ref()
        .ok_or("whole-file run has no stop_fault")?;
    assert_eq!(whole_stop.code, stop.code);
    assert_eq!(summary.unframed_tail, whole.unframed_tail);
    assert_eq!(
        summary.unframed_tail,
        Some(Tail {
            offset: FRAME2_OFFSET,
            length: TAIL_LENGTH,
        })
    );
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.ended_at, RegionEnd::StopFault);
    let run: Json = serde_json::from_slice(&fs::read(out.join("run.json"))?)?;
    assert_eq!(run.get("complete"), Some(&Json::Bool(false)));
    Ok(())
}

#[test]
fn extract_truncated_tail_after_region_is_not_read() -> TestResult {
    let (scratch, input) = input_of(
        "extract_truncated_tail_after_region_is_not_read",
        &three_frames()?,
    )?;
    truncate_to(&input, TRUNCATED_BYTES)?;
    let out = scratch.0.join("out");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 0,
            last: Some(1),
        },
    )?;

    assert!(summary.complete);
    assert!(summary.stop_fault.is_none());
    assert!(summary.unframed_tail.is_none());
    assert_eq!(summary.frames_in, 2);
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.ended_at, RegionEnd::LastFrame);
    assert_eq!(region.end_offset, Some(FRAME2_OFFSET));
    Ok(())
}

#[test]
fn extract_two_faults_match_filtered_whole_file() -> TestResult {
    let frames = five_frames()?;
    let (scratch, input) = input_of("extract_two_faults_match_filtered_whole_file", &frames)?;
    let [frame0, frame1, frame2, frame3, frame4] = frames.as_slice() else {
        return Err("five_frames did not return 5 frames".into());
    };
    let whole_dir = scratch.0.join("whole");
    let whole_envelopes = scratch.0.join("whole.ndjson");
    let whole_options = CleanOptions {
        envelopes: Some(whole_envelopes.clone()),
        ..CleanOptions::default()
    };
    let whole = run_clean(&input, &whole_dir, &whole_options)?;
    assert_eq!(whole.frames_in, 5);

    let out = scratch.0.join("extract");
    let extract_envelopes = scratch.0.join("extract.ndjson");
    let extract_options = CleanOptions {
        envelopes: Some(extract_envelopes.clone()),
        ..CleanOptions::default()
    };
    let summary = run_extract(
        &input,
        &out,
        &extract_options,
        FrameRange {
            first: 1,
            last: Some(3),
        },
    )?;
    assert_eq!(summary.frames_in, 3);

    // faults.jsonl: frames 1 and 3 each have one fault line.
    let whole_faults = fs::read_to_string(whole_dir.join("faults.jsonl"))?;
    let expected_faults = lines_in_frames(&whole_faults, 1, 3)?;
    assert_eq!(expected_faults.lines().count(), 2);
    assert_eq!(
        fs::read_to_string(out.join("faults.jsonl"))?,
        expected_faults
    );

    // envelopes.ndjson: every envelope of frames 1 to 3, in order.
    let whole_envelopes_text = fs::read_to_string(&whole_envelopes)?;
    let expected_envelopes = lines_in_frames(&whole_envelopes_text, 1, 3)?;
    let extract_envelopes_text = fs::read_to_string(&extract_envelopes)?;
    assert_eq!(extract_envelopes_text, expected_envelopes);
    let mut seen: Vec<u64> = extract_envelopes_text
        .lines()
        .map(frame_index_of)
        .collect::<Result<_, _>>()?;
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen, [1, 2, 3]);

    // clean.pcap and quarantine.pcap: the whole-file routing of frames 1 to 3.
    let whole_clean = read_frames(&whole_dir.join("clean.pcap"))?;
    let whole_clean_data: Vec<&Vec<u8>> = whole_clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(whole_clean_data, [&frame0.data, &frame2.data, &frame4.data]);
    let whole_quarantine = read_frames(&whole_dir.join("quarantine.pcap"))?;
    let whole_quarantine_data: Vec<&Vec<u8>> =
        whole_quarantine.iter().map(|frame| &frame.data).collect();
    assert_eq!(whole_quarantine_data, [&frame1.data, &frame3.data]);

    let clean = read_frames(&out.join("clean.pcap"))?;
    let clean_data: Vec<&Vec<u8>> = clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(clean_data, [&frame2.data]);
    let quarantine = read_frames(&out.join("quarantine.pcap"))?;
    let quarantine_data: Vec<&Vec<u8>> = quarantine.iter().map(|frame| &frame.data).collect();
    assert_eq!(quarantine_data, [&frame1.data, &frame3.data]);
    Ok(())
}

#[test]
fn extract_twice() -> TestResult {
    let (scratch, input) = input_of("extract_twice", &three_frames()?)?;
    let out = scratch.0.join("out");
    let envelopes = scratch.0.join("envelopes.ndjson");
    let options = CleanOptions {
        envelopes: Some(envelopes.clone()),
        ..CleanOptions::default()
    };
    let range = FrameRange {
        first: 0,
        last: Some(2),
    };
    let first = run_extract(&input, &out, &options, range)?;
    assert_eq!(first.frames_in, 3);
    let paths = [
        out.join("clean.pcap"),
        out.join("quarantine.pcap"),
        out.join("faults.jsonl"),
        envelopes.clone(),
    ];
    let before: Vec<String> = paths
        .iter()
        .map(|path| sha256_hex(path))
        .collect::<Result<_, _>>()?;

    let second = run_extract(&input, &out, &options, range);

    let err = match second {
        Err(err) => err,
        Ok(_) => return Err("second extract without force was accepted".into()),
    };
    assert!(matches!(err, PipelineError::OutputExists { .. }));
    assert_eq!(err.exit_code(), 2);
    let forced = CleanOptions {
        force: true,
        envelopes: Some(envelopes.clone()),
        ..CleanOptions::default()
    };
    let third = run_extract(&input, &out, &forced, range)?;
    assert_eq!(third.frames_in, 3);
    let after: Vec<String> = paths
        .iter()
        .map(|path| sha256_hex(path))
        .collect::<Result<_, _>>()?;
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn extract_zero_fault_budget() -> TestResult {
    let (scratch, input) = input_of("extract_zero_fault_budget", &three_frames()?)?;
    let out = scratch.0.join("out");
    let options = CleanOptions {
        max_fault_bytes: Some(0),
        ..CleanOptions::default()
    };

    let summary = run_extract(
        &input,
        &out,
        &options,
        FrameRange {
            first: 1,
            last: Some(1),
        },
    )?;

    let faults = &summary.faults_output;
    assert!(faults.budget_reached);
    assert_eq!(faults.budget_reached_at_frame, Some(1));
    assert_eq!(faults.suppressed_by_budget, 1);
    assert_eq!(faults.envelopes_written, 0);
    assert!(fs::read(out.join("faults.jsonl"))?.is_empty());
    Ok(())
}

#[test]
fn extract_io_error_writes_no_run_json() -> TestResult {
    let (scratch, input) = input_of("extract_io_error_writes_no_run_json", &three_frames()?)?;
    let out = scratch.0.join("out");
    let options = CleanOptions {
        envelopes: Some(scratch.0.join("missing").join("envelopes.ndjson")),
        ..CleanOptions::default()
    };

    let result = run_extract(
        &input,
        &out,
        &options,
        FrameRange {
            first: 0,
            last: None,
        },
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("extract accepted an envelopes path in a missing folder".into()),
    };
    assert!(matches!(err, PipelineError::Io { .. }), "got {err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(!out.join("run.json").exists());
    Ok(())
}

#[test]
fn extract_pcapng_region() -> TestResult {
    let scratch = Scratch::new("extract_pcapng_region");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcapng");
    let clean = block_of(&[GOOD_RECORD.as_slice()])?;
    let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
    broken.extend_from_slice(&[0x15, 0x01]);
    // Both packets are on the Ethernet interface. Packet 0 is broken and packet 1 is clean.
    fs::write(
        &input,
        pcapng_ethernet(&[udp_frame(&broken)?, udp_frame(&clean)?])?,
    )?;
    let out = scratch.0.join("out");

    let summary = run_extract(
        &input,
        &out,
        &CleanOptions::default(),
        FrameRange {
            first: 1,
            last: Some(1),
        },
    )?;

    assert_eq!(summary.frames_in, 1);
    assert_eq!(summary.frames_clean_cat021, 1);
    assert_eq!(summary.frames_quarantined, 0);
    let region = summary.region.as_ref().ok_or("extract run has no region")?;
    assert_eq!(region.first_frame, Some(1));
    assert_eq!(region.frames_skipped, 1);
    let clean_bytes = fs::read(out.join("clean.pcap"))?;
    // Global header link type (bytes 20..24) is Ethernet, 1.
    assert_eq!(
        clean_bytes.get(20..24),
        Some(1_u32.to_le_bytes().as_slice())
    );
    let frames = read_frames(&out.join("clean.pcap"))?;
    let [only] = frames.as_slice() else {
        return Err("clean.pcap does not hold exactly one frame".into());
    };
    assert_eq!(only.data, udp_frame(&clean)?);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_extract_exit_codes() -> TestResult {
    let (scratch, input) = input_of("cli_extract_exit_codes", &three_frames()?)?;
    let truncated = scratch.0.join("truncated.pcap");
    write_frames(&truncated, &three_frames()?)?;
    truncate_to(&truncated, TRUNCATED_BYTES)?;

    let region_zero = extract_exit(
        &input,
        &scratch.0.join("a"),
        &["--first-frame", "0", "--last-frame", "0"],
    )?;
    assert_eq!(region_zero, Some(0));

    let inverted = extract_exit(
        &input,
        &scratch.0.join("b"),
        &["--first-frame", "2", "--last-frame", "1"],
    )?;
    assert_eq!(inverted, Some(2));

    let truncated_run = extract_exit(&truncated, &scratch.0.join("c"), &["--first-frame", "1"])?;
    assert_eq!(truncated_run, Some(3));

    let budget = extract_exit(
        &input,
        &scratch.0.join("d"),
        &[
            "--first-frame",
            "0",
            "--last-frame",
            "1",
            "--max-fault-bytes",
            "0",
        ],
    )?;
    assert_eq!(budget, Some(4));
    Ok(())
}

/// Runs `flightmind extract` on `input` into `out` with `extra` arguments, and returns its exit code.
#[cfg(feature = "cli")]
fn extract_exit(input: &Path, out: &Path, extra: &[&str]) -> Result<Option<i32>, Box<dyn Error>> {
    let run = Command::new(env!("CARGO_BIN_EXE_flightmind"))
        .arg("extract")
        .arg(input)
        .arg("--out")
        .arg(out)
        .args(extra)
        .output()?;
    Ok(run.status.code())
}

/// Size of a classic pcap global header.
const GLOBAL_HEADER_BYTES: usize = 24;

/// Size of a classic pcap record header.
const RECORD_HEADER_BYTES: usize = 16;

/// The bytes of a classic pcap holding only the records of `path` whose timestamp is in
/// `first_ts..=last_ts`: the global header of `path`, then each kept record (header and data) as it
/// is in `path`. Frames are picked by timestamp because the reader numbers the frames of an output
/// file from 0, not by their index in the input.
fn records_in_ts(path: &Path, first_ts: u64, last_ts: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let mut kept = bytes
        .get(..GLOBAL_HEADER_BYTES)
        .ok_or("file is shorter than a global header")?
        .to_vec();
    for frame in read_frames(path)? {
        if !(first_ts..=last_ts).contains(&frame.ts_ns) {
            continue;
        }
        let start = usize::try_from(frame.file_offset)?;
        let end = start + RECORD_HEADER_BYTES + frame.data.len();
        kept.extend_from_slice(
            bytes
                .get(start..end)
                .ok_or("record runs past the end of the file")?,
        );
    }
    Ok(kept)
}

fn sha256_of(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn extract_pcaps_equal_whole_file_records_byte_for_byte() -> TestResult {
    let (scratch, input) = input_of(
        "extract_pcaps_equal_whole_file_records_byte_for_byte",
        &five_frames()?,
    )?;
    let whole_dir = scratch.0.join("whole");
    run_clean(&input, &whole_dir, &CleanOptions::default())?;
    // (first, last, records in clean.pcap, records in quarantine.pcap). Frames 1 and 3 are broken.
    let cases: [(u64, Option<u64>, usize, usize); 4] = [
        (0, Some(0), 1, 0),
        (1, Some(3), 1, 2),
        (2, None, 2, 1),
        (4, Some(4), 1, 0),
    ];
    for (first, last, clean_records, quarantine_records) in cases {
        let out = scratch.0.join(format!("extract-{first}"));
        run_extract(
            &input,
            &out,
            &CleanOptions::default(),
            FrameRange { first, last },
        )?;
        let first_ts = TS + first * 1_000_000;
        let last_ts = last.map_or(u64::MAX, |last| TS + last * 1_000_000);
        for (name, records) in [
            ("clean.pcap", clean_records),
            ("quarantine.pcap", quarantine_records),
        ] {
            let expected = records_in_ts(&whole_dir.join(name), first_ts, last_ts)?;
            assert_eq!(
                read_frames(&out.join(name))?.len(),
                records,
                "{name} of region {first}..{last:?}"
            );
            assert_eq!(
                fs::read(out.join(name))?,
                expected,
                "{name} of region {first}..{last:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn extract_run_json_has_region_hash_and_no_input() -> TestResult {
    let (scratch, input) = input_of(
        "extract_run_json_has_region_hash_and_no_input",
        &three_frames()?,
    )?;
    let input_bytes = fs::read(&input)?;
    let input_len = u64::try_from(input_bytes.len())?;
    let whole_dir = scratch.0.join("whole");
    run_clean(&input, &whole_dir, &CleanOptions::default())?;
    let whole_run: Json = serde_json::from_slice(&fs::read(whole_dir.join("run.json"))?)?;
    assert!(
        whole_run.get("region").is_none(),
        "clean run.json has a region"
    );
    assert_eq!(
        whole_run.pointer("/input/sha256").and_then(Json::as_str),
        Some(sha256_of(&input_bytes).as_str())
    );

    // (first, last, start_offset, end_offset, ended_at)
    let cases: [(u64, Option<u64>, u64, u64, &str); 2] = [
        (1, Some(1), FRAME1_OFFSET, FRAME2_OFFSET, "last_frame"),
        (2, None, FRAME2_OFFSET, input_len, "eof"),
    ];
    for (first, last, start, end, ended_at) in cases {
        let out = scratch.0.join(format!("extract-{first}"));
        run_extract(
            &input,
            &out,
            &CleanOptions::default(),
            FrameRange { first, last },
        )?;
        let run: Json = serde_json::from_slice(&fs::read(out.join("run.json"))?)?;
        assert!(
            run.get("input").is_none(),
            "extract run.json has an input key"
        );
        let region = run.get("region").ok_or("extract run.json has no region")?;
        let span = input_bytes
            .get(usize::try_from(start)?..usize::try_from(end)?)
            .ok_or("region runs past the input")?;
        assert_eq!(
            region.get("sha256").and_then(Json::as_str),
            Some(sha256_of(span).as_str())
        );
        assert_eq!(
            region.get("start_offset").and_then(Json::as_u64),
            Some(start)
        );
        assert_eq!(region.get("end_offset").and_then(Json::as_u64), Some(end));
        assert_eq!(
            region.get("input_bytes").and_then(Json::as_u64),
            Some(input_len)
        );
        assert_eq!(
            region.get("ended_at").and_then(Json::as_str),
            Some(ended_at)
        );
        assert_eq!(
            region.get("first_frame_requested").and_then(Json::as_u64),
            Some(first)
        );
        assert_eq!(
            region.get("last_frame_requested").and_then(Json::as_u64),
            last
        );
        let first_ts = (TS + first * 1_000_000).to_string();
        assert_eq!(
            region.get("first_ts_ns").and_then(Json::as_str),
            Some(first_ts.as_str())
        );
        let outputs = run
            .get("outputs")
            .and_then(Json::as_object)
            .ok_or("run.json has no outputs")?;
        let names = [
            "clean.pcap",
            "quarantine.pcap",
            "faults.jsonl",
            "summary.json",
        ];
        assert_eq!(outputs.len(), names.len());
        for name in names {
            let recorded = outputs
                .get(name)
                .and_then(|entry| entry.get("sha256"))
                .and_then(Json::as_str)
                .ok_or("missing sha256")?;
            assert_eq!(recorded, sha256_hex(&out.join(name))?, "hash of {name}");
        }
    }
    Ok(())
}

/// With `force`, a first frame past the end is a usage error. It must leave the earlier run's
/// outputs as they were: the same bytes, and no `.partial` files in the output or envelopes folder.
#[test]
fn extract_force_first_past_eof_keeps_old_outputs() -> TestResult {
    let (scratch, input) = input_of(
        "extract_force_first_past_eof_keeps_old_outputs",
        &three_frames()?,
    )?;
    let out = scratch.0.join("out");
    let envelopes = scratch.0.join("envelopes.ndjson");
    let options = CleanOptions {
        force: true,
        envelopes: Some(envelopes.clone()),
        ..CleanOptions::default()
    };
    run_extract(
        &input,
        &out,
        &options,
        FrameRange {
            first: 0,
            last: Some(2),
        },
    )?;
    let paths = [
        out.join("clean.pcap"),
        out.join("quarantine.pcap"),
        out.join("faults.jsonl"),
        out.join("summary.json"),
        out.join("run.json"),
        envelopes,
    ];
    let before: Vec<String> = paths
        .iter()
        .map(|path| sha256_hex(path))
        .collect::<Result<_, _>>()?;

    let result = run_extract(
        &input,
        &out,
        &options,
        FrameRange {
            first: 3,
            last: None,
        },
    );

    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("run_extract accepted a first frame past the end".into()),
    };
    assert!(matches!(
        err,
        PipelineError::RegionOutOfRange {
            first: 3,
            frames_in_file: 3
        }
    ));
    assert_eq!(err.exit_code(), 2);
    assert!(
        partial_files(&out)?.is_empty(),
        "a usage error left .partial files in the output folder"
    );
    assert!(
        partial_files(&scratch.0)?.is_empty(),
        "a usage error left .partial files in the envelopes folder"
    );
    for path in &paths {
        assert!(path.exists(), "a usage error removed {}", path.display());
    }
    let after: Vec<String> = paths
        .iter()
        .map(|path| sha256_hex(path))
        .collect::<Result<_, _>>()?;
    assert_eq!(before, after, "a usage error changed an earlier output");
    Ok(())
}

/// A fault budget that runs out inside a region keeps, in faults.jsonl, the whole-file lines of
/// that region up to the first refused line. The counters and the refused frame are reported with
/// original frame indexes.
#[test]
fn extract_fault_budget_keeps_region_prefix_of_whole_file() -> TestResult {
    let (scratch, input) = input_of(
        "extract_fault_budget_keeps_region_prefix_of_whole_file",
        &five_broken_frames()?,
    )?;
    let whole = scratch.0.join("whole");
    run_clean(&input, &whole, &CleanOptions::default())?;
    let text = fs::read_to_string(whole.join("faults.jsonl"))?;

    let before = lines_in_frames(&text, 0, 1)?;
    assert_eq!(
        before.lines().count(),
        2,
        "frames 0 and 1 have one fault line each"
    );
    let region = lines_in_frames(&text, 2, 4)?;
    assert_eq!(
        region.lines().count(),
        3,
        "frames 2 to 4 have one fault line each"
    );
    let kept = first_lines(&region, 2);
    let kept_bytes = u64::try_from(kept.len())?;
    let refused = region.lines().nth(2).ok_or("region has no third line")?;
    let refused_len = u64::try_from(refused.len())?;

    for budget in [kept_bytes, kept_bytes + refused_len - 1] {
        let out = scratch.0.join(format!("extract-{budget}"));
        let options = CleanOptions {
            max_fault_bytes: Some(budget),
            ..CleanOptions::default()
        };
        let summary = run_extract(
            &input,
            &out,
            &options,
            FrameRange {
                first: 2,
                last: None,
            },
        )?;

        assert_eq!(
            fs::read_to_string(out.join("faults.jsonl"))?,
            kept,
            "faults.jsonl at budget {budget}"
        );
        let faults = &summary.faults_output;
        assert_eq!(faults.max_bytes, budget, "max_bytes at budget {budget}");
        assert_eq!(faults.envelopes, 3, "envelopes at budget {budget}");
        assert_eq!(
            faults.envelopes_written, 2,
            "envelopes_written at budget {budget}"
        );
        assert_eq!(
            faults.suppressed_by_budget, 1,
            "suppressed_by_budget at budget {budget}"
        );
        assert_eq!(
            faults.suppressed_by_frame_cap, 0,
            "suppressed_by_frame_cap at budget {budget}"
        );
        assert_eq!(
            faults.cap_lines_written, 0,
            "cap_lines_written at budget {budget}"
        );
        assert_eq!(
            faults.cap_lines_suppressed, 0,
            "cap_lines_suppressed at budget {budget}"
        );
        assert_eq!(faults.lines_written, 2, "lines_written at budget {budget}");
        assert_eq!(
            faults.bytes_written, kept_bytes,
            "bytes_written at budget {budget}"
        );
        assert!(faults.budget_reached, "budget_reached at budget {budget}");
        // Original index, not the place in the region: the refused line is from frame 4.
        assert_eq!(
            faults.budget_reached_at_frame,
            Some(4),
            "budget_reached_at_frame at budget {budget}"
        );
    }

    let shifted = scratch.0.join("whole-shifted");
    let shifted_options = CleanOptions {
        max_fault_bytes: Some(u64::try_from(before.len())? + kept_bytes),
        ..CleanOptions::default()
    };
    let shifted_summary = run_clean(&input, &shifted, &shifted_options)?;
    assert_eq!(
        fs::read_to_string(shifted.join("faults.jsonl"))?,
        format!("{before}{kept}")
    );
    assert_eq!(
        shifted_summary.faults_output.budget_reached_at_frame,
        Some(4)
    );
    assert_eq!(shifted_summary.faults_output.suppressed_by_budget, 1);
    assert_eq!(shifted_summary.faults_output.envelopes_written, 4);
    Ok(())
}

/// An envelope budget that runs out inside a region keeps, in envelopes.ndjson, the whole-file
/// lines of that region up to the first refused line. The refused line belongs to frame 3, and
/// the counters report that original frame index.
#[test]
fn extract_envelope_budget_keeps_region_prefix_of_whole_file() -> TestResult {
    let (scratch, input) = input_of(
        "extract_envelope_budget_keeps_region_prefix_of_whole_file",
        &five_broken_frames()?,
    )?;
    let whole_envelopes = scratch.0.join("whole.ndjson");
    let whole_options = CleanOptions {
        envelopes: Some(whole_envelopes.clone()),
        ..CleanOptions::default()
    };
    run_clean(&input, &scratch.0.join("whole"), &whole_options)?;
    let text = fs::read_to_string(&whole_envelopes)?;

    let before = lines_in_frames(&text, 0, 1)?;
    let region = lines_in_frames(&text, 2, 4)?;
    assert_eq!(
        region.lines().count(),
        6,
        "frames 2 to 4 have six envelope lines"
    );
    let kept = first_lines(&region, 3);
    let kept_bytes = u64::try_from(kept.len())?;
    let refused = region.lines().nth(3).ok_or("region has no fourth line")?;
    assert_eq!(frame_index_of(refused)?, 3, "the cut falls inside frame 3");
    let refused_len = u64::try_from(refused.len())?;

    for budget in [kept_bytes, kept_bytes + refused_len - 1] {
        let out = scratch.0.join(format!("extract-{budget}"));
        let envelopes = scratch.0.join(format!("extract-{budget}.ndjson"));
        let options = CleanOptions {
            envelopes: Some(envelopes.clone()),
            max_envelope_bytes: Some(budget),
            ..CleanOptions::default()
        };
        let summary = run_extract(
            &input,
            &out,
            &options,
            FrameRange {
                first: 2,
                last: None,
            },
        )?;

        assert_eq!(
            fs::read_to_string(&envelopes)?,
            kept,
            "envelopes.ndjson at budget {budget}"
        );
        let output = summary
            .envelopes_output
            .as_ref()
            .ok_or("extract run has no envelopes output")?;
        assert_eq!(output.max_bytes, budget, "max_bytes at budget {budget}");
        assert_eq!(output.envelopes, 6, "envelopes at budget {budget}");
        assert_eq!(
            output.envelopes_written, 3,
            "envelopes_written at budget {budget}"
        );
        assert_eq!(
            output.suppressed_by_budget, 3,
            "suppressed_by_budget at budget {budget}"
        );
        assert_eq!(
            output.bytes_written, kept_bytes,
            "bytes_written at budget {budget}"
        );
        assert!(output.budget_reached, "budget_reached at budget {budget}");
        assert_eq!(
            output.budget_reached_at_frame,
            Some(3),
            "budget_reached_at_frame at budget {budget}"
        );
        assert!(
            !summary.faults_output.budget_reached,
            "faults budget was not set, at budget {budget}"
        );
    }

    let shifted = scratch.0.join("shifted.ndjson");
    let shifted_options = CleanOptions {
        envelopes: Some(shifted.clone()),
        max_envelope_bytes: Some(u64::try_from(before.len())? + kept_bytes),
        ..CleanOptions::default()
    };
    let shifted_summary = run_clean(&input, &scratch.0.join("whole-shifted"), &shifted_options)?;
    assert_eq!(fs::read_to_string(&shifted)?, format!("{before}{kept}"));
    let shifted_output = shifted_summary
        .envelopes_output
        .as_ref()
        .ok_or("whole-file run has no envelopes output")?;
    assert_eq!(shifted_output.budget_reached_at_frame, Some(3));
    assert_eq!(shifted_output.suppressed_by_budget, 3);
    Ok(())
}

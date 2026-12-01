//! End-to-end tests of the clean pipeline (ADR-001 plan step 15, delta D2). Each test writes a
//! small recording with `PcapOut`, runs `run_clean` or the CLI on it, and checks the outputs.
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
#[cfg(feature = "cli")]
use std::process::Command;

use etherparse::PacketBuilder;
use flightmind_core::clean::{run_clean, CleanOptions, PipelineError, RunSummary, Tail};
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

/// Size of the 3-frame input cut inside its third record: frame 2's record header starts at 208,
/// and the cut leaves a 24-byte tail.
const TRUNCATED_BYTES: u64 = 232;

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

/// Writes the 3-frame recording to `path`, whose parent directory must exist.
fn write_three_frames(path: &Path) -> Result<(), Box<dyn Error>> {
    let mut out = PcapOut::create(path, &header())?;
    for frame in three_frames()? {
        out.write_frame(&frame)?;
    }
    out.finish()?;
    Ok(())
}

/// The 3-frame recording cut to `TRUNCATED_BYTES`.
fn write_truncated(path: &Path) -> Result<(), Box<dyn Error>> {
    write_three_frames(path)?;
    OpenOptions::new()
        .write(true)
        .open(path)?
        .set_len(TRUNCATED_BYTES)?;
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
        let path = std::env::temp_dir().join(format!("fm-clean-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes the 3-frame input into a fresh scratch directory and returns (scratch, input path).
fn three_frame_input(name: &str) -> Result<(Scratch, PathBuf), Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    write_three_frames(&input)?;
    Ok((scratch, input))
}

#[test]
fn clean_three_frames_counts_and_partition() -> TestResult {
    let (scratch, input) = three_frame_input("clean_three_frames_counts_and_partition")?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert_eq!(summary.frames_in, 3);
    assert_eq!(summary.frames_clean_cat021, 1);
    assert_eq!(summary.frames_passthrough, 1);
    assert_eq!(summary.frames_quarantined, 1);
    assert_eq!(summary.records_by_status.ok, 2);
    assert_eq!(summary.records_by_status.recovered, 0);
    assert_eq!(summary.records_by_status.quarantined, 0);
    assert_eq!(
        summary.faults_by_code.get("ERR_BLOCK_HEADER_TRUNCATED"),
        Some(&1)
    );
    let error_codes: Vec<&str> = summary
        .faults_by_code
        .keys()
        .filter(|key| key.starts_with("ERR_"))
        .map(String::as_str)
        .collect();
    assert_eq!(error_codes, ["ERR_BLOCK_HEADER_TRUNCATED"]);

    let faults = fs::read_to_string(out.join("faults.jsonl"))?;
    assert_eq!(faults.lines().count(), 1);

    let clean = read_frames(&out.join("clean.pcap"))?;
    let quarantine = read_frames(&out.join("quarantine.pcap"))?;
    let expected = three_frames()?;
    let [frame0, frame1, frame2] = expected.as_slice() else {
        return Err("three_frames did not return 3 frames".into());
    };
    let clean_data: Vec<&Vec<u8>> = clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(clean_data, [&frame0.data, &frame2.data]);
    let quarantine_data: Vec<&Vec<u8>> = quarantine.iter().map(|frame| &frame.data).collect();
    assert_eq!(quarantine_data, [&frame1.data]);

    let input_len = fs::metadata(&input)?.len();
    let clean_len = fs::metadata(out.join("clean.pcap"))?.len();
    let quarantine_len = fs::metadata(out.join("quarantine.pcap"))?.len();
    assert_eq!(clean_len + quarantine_len, input_len + 24);
    Ok(())
}

#[test]
fn clean_complete_run_writes_run_json_last_and_leaves_no_partial_files() -> TestResult {
    let (scratch, input) =
        three_frame_input("clean_complete_run_writes_run_json_last_and_leaves_no_partial_files")?;
    let out = scratch.0.join("out");
    run_clean(&input, &out, &CleanOptions::default())?;

    assert!(partial_files(&out)?.is_empty());
    let run: Json = serde_json::from_slice(&fs::read(out.join("run.json"))?)?;
    assert_eq!(run.get("complete"), Some(&Json::Bool(true)));
    assert_eq!(run.get("unframed_tail"), Some(&Json::Null));
    assert_eq!(run.get("stop_fault"), Some(&Json::Null));

    let outputs = run
        .get("outputs")
        .ok_or("run.json has no outputs")?
        .as_object()
        .ok_or("outputs is not an object")?;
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

    let run_mtime = fs::metadata(out.join("run.json"))?.modified()?;
    for name in names {
        let mtime = fs::metadata(out.join(name))?.modified()?;
        assert!(run_mtime >= mtime, "run.json is older than {name}");
    }
    Ok(())
}

#[test]
fn clean_refuses_existing_output_without_force() -> TestResult {
    let (scratch, input) = three_frame_input("clean_refuses_existing_output_without_force")?;
    let out = scratch.0.join("out");
    run_clean(&input, &out, &CleanOptions::default())?;
    let names = [
        "clean.pcap",
        "quarantine.pcap",
        "faults.jsonl",
        "summary.json",
        "run.json",
    ];
    let before: Vec<String> = names
        .iter()
        .map(|name| sha256_hex(&out.join(name)))
        .collect::<Result<_, _>>()?;

    let second = run_clean(&input, &out, &CleanOptions::default());

    assert!(matches!(second, Err(PipelineError::OutputExists { .. })));
    let after: Vec<String> = names
        .iter()
        .map(|name| sha256_hex(&out.join(name)))
        .collect::<Result<_, _>>()?;
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn clean_force_replaces_existing_output() -> TestResult {
    let (scratch, input) = three_frame_input("clean_force_replaces_existing_output")?;
    let out = scratch.0.join("out");
    run_clean(&input, &out, &CleanOptions::default())?;
    let clean_hash = sha256_hex(&out.join("clean.pcap"))?;
    // Damage two outputs so the forced run has something to replace.
    fs::write(out.join("run.json"), b"not json")?;
    fs::write(out.join("clean.pcap"), b"junk")?;

    let forced = CleanOptions {
        force: true,
        ..CleanOptions::default()
    };
    let summary: RunSummary = run_clean(&input, &out, &forced)?;

    assert_eq!(summary.frames_in, 3);
    let run: Json = serde_json::from_slice(&fs::read(out.join("run.json"))?)?;
    assert_eq!(run.get("complete"), Some(&Json::Bool(true)));
    assert_eq!(sha256_hex(&out.join("clean.pcap"))?, clean_hash);
    assert!(partial_files(&out)?.is_empty());
    Ok(())
}

#[test]
fn clean_refuses_output_equal_to_input() -> TestResult {
    let scratch = Scratch::new("clean_refuses_output_equal_to_input");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("clean.pcap");
    write_three_frames(&input)?;
    let input_hash = sha256_hex(&input)?;

    let plain = run_clean(&input, &scratch.0, &CleanOptions::default());
    let forced = run_clean(
        &input,
        &scratch.0,
        &CleanOptions {
            force: true,
            ..CleanOptions::default()
        },
    );

    assert!(matches!(plain, Err(PipelineError::OutputIsInput { .. })));
    assert!(matches!(forced, Err(PipelineError::OutputIsInput { .. })));
    assert_eq!(sha256_hex(&input)?, input_hash);
    assert!(partial_files(&scratch.0)?.is_empty());
    assert!(!scratch.0.join("run.json").exists());
    Ok(())
}

#[test]
fn clean_refuses_input_named_as_a_partial_output() -> TestResult {
    let scratch = Scratch::new("clean_refuses_input_named_as_a_partial_output");
    let out = scratch.0.join("out");
    fs::create_dir_all(&out)?;
    let input = out.join("clean.pcap.partial");
    write_three_frames(&input)?;
    let input_hash = sha256_hex(&input)?;

    let err = match run_clean(&input, &out, &CleanOptions::default()) {
        Err(err) => err,
        Ok(_) => return Err("run_clean accepted the input as an output".into()),
    };

    assert!(matches!(err, PipelineError::OutputIsInput { .. }));
    assert_eq!(err.exit_code(), 2);
    assert_eq!(sha256_hex(&input)?, input_hash);
    Ok(())
}

#[cfg(windows)]
#[test]
fn clean_refuses_case_variant_of_an_output_name_with_force() -> TestResult {
    let scratch = Scratch::new("clean_refuses_case_variant_of_an_output_name_with_force");
    let out = scratch.0.join("out");
    fs::create_dir_all(&out)?;
    let input = out.join("CLEAN.PCAP");
    write_three_frames(&input)?;
    let input_hash = sha256_hex(&input)?;

    let forced = CleanOptions {
        force: true,
        ..CleanOptions::default()
    };
    let result = run_clean(&input, &out, &forced);

    assert!(matches!(result, Err(PipelineError::OutputIsInput { .. })));
    assert_eq!(sha256_hex(&input)?, input_hash);
    Ok(())
}

#[cfg(windows)]
#[test]
fn clean_refuses_envelopes_name_that_differs_only_in_case_from_clean_pcap() -> TestResult {
    let (scratch, input) = three_frame_input("clean_refuses_envelopes_case_variant")?;
    let out = scratch.0.join("out");
    let options = CleanOptions {
        envelopes: Some(out.join("CLEAN.PCAP")),
        ..CleanOptions::default()
    };
    let err = match run_clean(&input, &out, &options) {
        Err(err) => err,
        Ok(_) => return Err("run_clean accepted a case variant of clean.pcap".into()),
    };
    assert!(matches!(err, PipelineError::OutputClash { .. }));
    assert_eq!(err.exit_code(), 2);
    assert!(partial_files(&out)?.is_empty());
    Ok(())
}

/// A classic little-endian microsecond file with the given records. Each record is
/// (ts_sec, ts_usec, bytes), with the fields written as given.
fn classic_micro_file(records: &[(u32, u32, Vec<u8>)]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
    out.extend_from_slice(&2_u16.to_le_bytes());
    out.extend_from_slice(&4_u16.to_le_bytes());
    out.extend_from_slice(&0_i32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&65_535_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    for (ts_sec, ts_usec, data) in records {
        let len = u32::try_from(data.len())?;
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}

#[test]
fn clean_keeps_classic_timestamp_fields_as_read() -> TestResult {
    let scratch = Scratch::new("clean_keeps_classic_timestamp_fields_as_read");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    let data = udp_frame(&block_of(&[GOOD_RECORD.as_slice()])?)?;
    // ts_usec 1_000_000 is not a normal microsecond value, and ts_sec u32::MAX with ts_usec
    // 1_500_000 would fail a split back into seconds and microseconds. Both must pass through.
    let bytes = classic_micro_file(&[
        (1_796_058_000, 1_000_000, data.clone()),
        (u32::MAX, 1_500_000, data),
    ])?;
    fs::write(&input, &bytes)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert!(summary.complete);
    assert_eq!(summary.frames_clean_cat021, 2);
    assert_eq!(fs::read(out.join("clean.pcap"))?, bytes);
    Ok(())
}

#[test]
fn clean_of_a_fault_free_classic_file_is_byte_identical() -> TestResult {
    let scratch = Scratch::new("clean_of_a_fault_free_classic_file_is_byte_identical");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    let data = udp_frame(&block_of(&[GOOD_RECORD.as_slice()])?)?;
    let bytes = classic_micro_file(&[
        (1_796_058_000, 123_456, data.clone()),
        (1_796_058_000, 123_457, data.clone()),
        (1_796_058_001, 0, data),
    ])?;
    fs::write(&input, &bytes)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert_eq!(summary.frames_in, 3);
    assert_eq!(summary.frames_quarantined, 0);
    assert_eq!(fs::read(out.join("clean.pcap"))?, bytes);
    Ok(())
}

#[test]
fn clean_refuses_missing_input() -> TestResult {
    let scratch = Scratch::new("clean_refuses_missing_input");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("absent.pcap");

    let result = run_clean(&input, &scratch.0.join("out"), &CleanOptions::default());

    assert!(matches!(result, Err(PipelineError::InputMissing { .. })));
    Ok(())
}

#[test]
fn clean_leftover_partial_files_are_replaced() -> TestResult {
    let (scratch, input) = three_frame_input("clean_leftover_partial_files_are_replaced")?;
    let out = scratch.0.join("out");
    fs::create_dir_all(&out)?;
    fs::write(out.join("clean.pcap.partial"), b"junk!")?;

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert_eq!(summary.frames_in, 3);
    assert_eq!(summary.frames_clean_cat021, 1);
    assert_eq!(summary.frames_passthrough, 1);
    assert_eq!(summary.frames_quarantined, 1);
    assert_eq!(summary.records_by_status.ok, 2);
    assert_eq!(read_frames(&out.join("clean.pcap"))?.len(), 2);
    assert_eq!(read_frames(&out.join("quarantine.pcap"))?.len(), 1);
    assert!(partial_files(&out)?.is_empty());
    Ok(())
}

#[test]
fn clean_truncated_tail_gives_complete_false_and_unframed_tail() -> TestResult {
    let scratch = Scratch::new("clean_truncated_tail_gives_complete_false_and_unframed_tail");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("truncated.pcap");
    write_truncated(&input)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert!(!summary.complete);
    assert_eq!(
        summary.unframed_tail,
        Some(Tail {
            offset: 208,
            length: 24
        })
    );
    let stop = summary.stop_fault.as_ref().ok_or("no stop_fault")?;
    assert_eq!(stop.code, FaultCode::ErrUnframedTail);
    assert_eq!(stop.file_offset, Some(208));
    assert_eq!(summary.frames_in, 2);
    assert!(partial_files(&out)?.is_empty());
    let run: Json = serde_json::from_slice(&fs::read(out.join("run.json"))?)?;
    assert_eq!(run.get("complete"), Some(&Json::Bool(false)));
    Ok(())
}

/// A UDP frame whose only block is CAT048. No spec is loaded for CAT048, so the block is skipped.
fn cat048_frame(index: u64, ts_ns: u64) -> Result<Frame, Box<dyn Error>> {
    frame_of(index, udp_frame(&[48, 0, 4, 0])?, ts_ns)
}

#[test]
fn clean_cat048_frame_is_passthrough_not_cat021() -> TestResult {
    let scratch = Scratch::new("clean_cat048_frame_is_passthrough_not_cat021");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
    broken.extend_from_slice(&[0x15, 0x01]);
    let frames = [
        frame_of(0, udp_frame(&block_of(&[GOOD_RECORD.as_slice()])?)?, TS)?,
        cat048_frame(1, TS + 1_000_000)?,
        frame_of(2, udp_frame(&broken)?, TS + 2_000_000)?,
    ];
    let mut out = PcapOut::create(&input, &header())?;
    for frame in &frames {
        out.write_frame(frame)?;
    }
    out.finish()?;
    let out_dir = scratch.0.join("out");

    let summary = run_clean(&input, &out_dir, &CleanOptions::default())?;

    assert_eq!(summary.frames_in, 3);
    assert_eq!(summary.frames_clean_cat021, 1);
    assert_eq!(summary.frames_passthrough, 1);
    assert_eq!(summary.frames_quarantined, 1);
    let [frame0, frame1, frame2] = frames.as_slice() else {
        return Err("expected 3 frames".into());
    };
    let clean = read_frames(&out_dir.join("clean.pcap"))?;
    let clean_data: Vec<&Vec<u8>> = clean.iter().map(|frame| &frame.data).collect();
    assert_eq!(clean_data, [&frame0.data, &frame1.data]);
    let quarantine = read_frames(&out_dir.join("quarantine.pcap"))?;
    let quarantine_data: Vec<&Vec<u8>> = quarantine.iter().map(|frame| &frame.data).collect();
    assert_eq!(quarantine_data, [&frame2.data]);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn clean_cli_second_run_exits_2() -> TestResult {
    let (scratch, input) = three_frame_input("clean_cli_second_run_exits_2")?;
    let out = scratch.0.join("out");
    let bin = env!("CARGO_BIN_EXE_flightmind");

    let first = Command::new(bin)
        .arg("clean")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .output()?;
    let second = Command::new(bin)
        .arg("clean")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .output()?;

    assert_eq!(first.status.code(), Some(0));
    assert_eq!(second.status.code(), Some(2));
    assert!(!second.stderr.is_empty());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn clean_cli_truncated_tail_exits_3() -> TestResult {
    let scratch = Scratch::new("clean_cli_truncated_tail_exits_3");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("truncated.pcap");
    write_truncated(&input)?;
    let out = scratch.0.join("out");

    let run = Command::new(env!("CARGO_BIN_EXE_flightmind"))
        .arg("clean")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .output()?;

    assert_eq!(run.status.code(), Some(3));
    Ok(())
}

/// A recording of one frame whose block has `pairs` two-byte records, each RECOVERED because the
/// block fails at its tail, then a lone 0x40 tail record that is QUARANTINED.
fn tail_block_recording(path: &Path, pairs: usize) -> TestResult {
    let pair: &[u8] = &[0x40, 0x00];
    let tail: &[u8] = &[0x40];
    let mut records: Vec<&[u8]> = vec![pair; pairs];
    records.push(tail);
    let frame = frame_of(0, udp_frame(&block_of(&records)?)?, TS)?;
    let mut out = PcapOut::create(path, &header())?;
    out.write_frame(&frame)?;
    out.finish()?;
    Ok(())
}

#[test]
fn frame_with_64_recovered_envelopes_writes_no_cap_line() -> TestResult {
    let scratch = Scratch::new("frame_with_64_recovered_envelopes_writes_no_cap_line");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    tail_block_recording(&input, 64)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert_eq!(summary.records_by_status.recovered, 64);
    assert_eq!(summary.records_by_status.quarantined, 1);
    let faults = fs::read_to_string(out.join("faults.jsonl"))?;
    assert_eq!(faults.lines().count(), 65);
    assert!(!faults.contains("suppressed"));
    assert_eq!(summary.faults_output.suppressed_by_frame_cap, 0);
    assert_eq!(summary.faults_output.cap_lines_written, 0);
    Ok(())
}

#[test]
fn frame_with_65_recovered_envelopes_writes_a_cap_line_after_the_tail() -> TestResult {
    let scratch =
        Scratch::new("frame_with_65_recovered_envelopes_writes_a_cap_line_after_the_tail");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    tail_block_recording(&input, 65)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert_eq!(summary.records_by_status.recovered, 65);
    let faults = fs::read_to_string(out.join("faults.jsonl"))?;
    let lines: Vec<&str> = faults.lines().collect();
    assert_eq!(lines.len(), 66);
    let tail: Json = serde_json::from_str(lines.get(64).ok_or("no tail line")?)?;
    assert_eq!(
        tail.pointer("/health/status"),
        Some(&Json::from("QUARANTINED"))
    );
    let cap: Json = serde_json::from_str(lines.get(65).ok_or("no cap line")?)?;
    assert_eq!(
        cap.get("suppressed"),
        Some(&serde_json::json!({"recovered": 1, "quarantined": 0}))
    );
    assert_eq!(
        cap.pointer("/health/faults/0/code"),
        Some(&Json::from("WARN_FAULT_LINES_SUPPRESSED"))
    );
    assert_eq!(summary.faults_output.suppressed_by_frame_cap, 1);
    assert_eq!(summary.faults_output.cap_lines_written, 1);
    assert_eq!(summary.faults_output.lines_written, 66);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn clean_cli_budget_reached_exits_4() -> TestResult {
    let (scratch, input) = three_frame_input("clean_cli_budget_reached_exits_4")?;
    let out = scratch.0.join("out");

    let run = Command::new(env!("CARGO_BIN_EXE_flightmind"))
        .arg("clean")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .arg("--max-fault-bytes")
        .arg("1")
        .output()?;

    assert_eq!(run.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("faults.jsonl reached its byte budget of 1 bytes"),
        "stderr was: {stderr}"
    );
    assert!(out.join("run.json").exists());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn decode_cli_writes_every_envelope_and_exits_0() -> TestResult {
    let (scratch, input) = three_frame_input("decode_cli_writes_every_envelope_and_exits_0")?;
    let ndjson = scratch.0.join("all.ndjson");
    let run = Command::new(env!("CARGO_BIN_EXE_flightmind"))
        .arg("decode")
        .arg(&input)
        .arg("--ndjson")
        .arg(&ndjson)
        .output()?;
    assert_eq!(run.status.code(), Some(0));
    let text = fs::read_to_string(&ndjson)?;
    let lines = text
        .lines()
        .map(serde_json::from_str::<Json>)
        .collect::<Result<Vec<Json>, _>>()?;
    let ok_lines = lines
        .iter()
        .filter(|line| line.pointer("/health/status") == Some(&Json::from("OK")))
        .count();
    assert_eq!(ok_lines, 2);
    assert_eq!(lines.len(), 3);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn clean_cli_budget_message_names_the_envelopes_file_given() -> TestResult {
    let (scratch, input) =
        three_frame_input("clean_cli_budget_message_names_the_envelopes_file_given")?;
    let out = scratch.0.join("out");
    let envelopes = scratch.0.join("all.ndjson");
    let run = Command::new(env!("CARGO_BIN_EXE_flightmind"))
        .arg("clean")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .arg("--envelopes")
        .arg(&envelopes)
        .arg("--max-envelope-bytes")
        .arg("1")
        .output()?;
    assert_eq!(run.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("all.ndjson reached its byte budget of 1 bytes"),
        "stderr was: {stderr}"
    );
    assert!(!stderr.contains("envelopes.ndjson"), "stderr was: {stderr}");
    Ok(())
}

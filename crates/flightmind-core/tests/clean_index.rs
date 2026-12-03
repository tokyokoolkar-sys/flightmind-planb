//! Tests of the track index that a clean or extract run writes with `--index`. Each test writes a
//! small recording, runs the pipeline with an index, and reads the index back with DuckDB. The
//! fixture helpers are copied from tests/clean.rs.
#![cfg(feature = "index")]

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use duckdb::Connection;
use etherparse::PacketBuilder;
use flightmind_core::clean::{run_clean, run_extract, CleanOptions, FrameRange, PipelineError};
use flightmind_core::frame::{FileHeader, Frame};
use flightmind_core::index::read::{PageFilter, TrackIndex};
use flightmind_core::index::schema::HealthCode;
use flightmind_core::index::IndexRow;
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

fn sha256_hex(path: &Path) -> Result<String, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A scratch directory under the system temp dir, removed on creation and again on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path =
            std::env::temp_dir().join(format!("fm-clean-index-{}-{name}", std::process::id()));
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

/// Writes the 3-frame input plus a fourth frame into a fresh scratch directory and returns
/// (scratch, input path). The fourth frame's block has one RECOVERED record and then one
/// QUARANTINED record. The bytes are the layout of `tail_block_recording` in tests/clean.rs.
fn faulted_input(name: &str) -> Result<(Scratch, PathBuf), Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    let pair: &[u8] = &[0x40, 0x00];
    let tail: &[u8] = &[0x40];
    let mut frames = three_frames()?;
    frames.push(frame_of(
        3,
        udp_frame(&block_of(&[pair, tail])?)?,
        TS + 3_000_000,
    )?);
    let mut out = PcapOut::create(&input, &header())?;
    for frame in frames {
        out.write_frame(&frame)?;
    }
    out.finish()?;
    Ok((scratch, input))
}

/// The index file of a run whose outputs are in `out`.
fn index_path_of(out: &Path) -> PathBuf {
    out.join("index.duckdb")
}

/// Options that write the index into `out` and nothing else.
fn index_options(out: &Path) -> CleanOptions {
    CleanOptions {
        index: Some(index_path_of(out)),
        ..CleanOptions::default()
    }
}

/// The number of envelope lines that carry a record position. Each such line has one row in the
/// index. A block-level fault line has neither key, so it is not counted.
fn keyed_envelope_lines(path: &Path) -> Result<u64, Box<dyn Error>> {
    let mut keyed: u64 = 0;
    for line in fs::read_to_string(path)?.lines() {
        let envelope: Json = serde_json::from_str(line)?;
        let provenance = envelope
            .get("provenance")
            .ok_or("envelope has no provenance")?;
        let is_set = |name: &str| provenance.get(name).is_some_and(|value| !value.is_null());
        if is_set("block_index_in_frame") && is_set("record_index_in_block") {
            keyed += 1;
        }
    }
    Ok(keyed)
}

/// The number of rows in the `records` table, and the smallest frame index among them.
fn index_records(path: &Path) -> Result<(u64, Option<u64>), Box<dyn Error>> {
    let conn = Connection::open(path)?;
    let (count, first_frame): (i64, Option<u64>) = conn.query_row(
        "SELECT count(*), min(frame_index) FROM records",
        (),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((u64::try_from(count)?, first_frame))
}

/// Every row of the index, read with `TrackIndex::page` in seq order.
fn all_index_rows(path: &Path) -> Result<Vec<IndexRow>, Box<dyn Error>> {
    let index = TrackIndex::open(path)?;
    let filter = PageFilter::default();
    let mut rows = Vec::new();
    let mut after = None;
    loop {
        // 1,000 is the largest page `TrackIndex::page` takes.
        let page = index.page(&filter, after, 1_000)?;
        rows.extend(page.rows);
        match page.next_after_seq {
            Some(next) => after = Some(next),
            None => return Ok(rows),
        }
    }
}

/// The `complete` and `finished` flags of the index.
fn index_flags(path: &Path) -> Result<(bool, bool), Box<dyn Error>> {
    let conn = Connection::open(path)?;
    let flags = conn.query_row("SELECT complete, finished FROM index_meta", (), |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    Ok(flags)
}

#[test]
fn clean_without_index_writes_no_index_file_and_no_index_output() -> TestResult {
    let (scratch, input) =
        three_frame_input("clean_without_index_writes_no_index_file_and_no_index_output")?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &CleanOptions::default())?;

    assert!(summary.index_output.is_none());
    assert!(!index_path_of(&out).exists());
    let json: Json = serde_json::from_slice(&fs::read(out.join("summary.json"))?)?;
    assert!(json.get("index_output").is_none());
    Ok(())
}

#[test]
fn clean_with_index_has_one_row_per_keyed_envelope() -> TestResult {
    let (scratch, input) = three_frame_input("clean_with_index_has_one_row_per_keyed_envelope")?;
    let out = scratch.0.join("out");
    let opts = CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        ..index_options(&out)
    };

    let summary = run_clean(&input, &out, &opts)?;

    let keyed = keyed_envelope_lines(&out.join("envelopes.ndjson"))?;
    assert!(keyed > 0, "the fixture has no keyed envelope");
    let output = summary.index_output.as_ref().ok_or("no index_output")?;
    assert_eq!(output.rows, keyed);
    let (rows, _) = index_records(&index_path_of(&out))?;
    assert_eq!(rows, keyed);
    Ok(())
}

#[test]
fn clean_index_refuses_an_existing_index_without_force_and_leaves_it_unchanged() -> TestResult {
    let (scratch, input) = three_frame_input(
        "clean_index_refuses_an_existing_index_without_force_and_leaves_it_unchanged",
    )?;
    // Only the index is in `out`, so the index is the first existing output the run checks.
    let first = scratch.0.join("first");
    run_clean(&input, &first, &index_options(&first))?;
    let out = scratch.0.join("out");
    fs::create_dir_all(&out)?;
    fs::copy(index_path_of(&first), index_path_of(&out))?;
    let before = sha256_hex(&index_path_of(&out))?;

    let err = match run_clean(&input, &out, &index_options(&out)) {
        Ok(_) => return Err("the run should refuse the existing index".into()),
        Err(err) => err,
    };

    match &err {
        PipelineError::OutputExists { path } => assert_eq!(path, &index_path_of(&out)),
        other => return Err(format!("expected OutputExists, got {other}").into()),
    }
    assert_eq!(err.exit_code(), 2);
    assert_eq!(sha256_hex(&index_path_of(&out))?, before);
    Ok(())
}

#[test]
fn clean_index_with_force_replaces_the_existing_index() -> TestResult {
    let (scratch, input) = three_frame_input("clean_index_with_force_replaces_the_existing_index")?;
    let out = scratch.0.join("out");
    let first = run_clean(&input, &out, &index_options(&out))?;
    let forced = CleanOptions {
        force: true,
        ..index_options(&out)
    };

    let second = run_clean(&input, &out, &forced)?;

    assert_eq!(second.index_output, first.index_output);
    assert!(index_path_of(&out).exists());
    Ok(())
}

#[test]
fn extract_with_index_has_the_keyed_envelope_lines_of_its_region() -> TestResult {
    let (scratch, input) =
        three_frame_input("extract_with_index_has_the_keyed_envelope_lines_of_its_region")?;
    let out = scratch.0.join("out");
    let opts = CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        ..index_options(&out)
    };
    // Frames 1 and 2 only. Frame 0 holds the other keyed envelope, which is outside the region.
    let range = FrameRange {
        first: 1,
        last: Some(2),
    };

    let summary = run_extract(&input, &out, &opts, range)?;

    let keyed = keyed_envelope_lines(&out.join("envelopes.ndjson"))?;
    assert_eq!(keyed, 1);
    let output = summary.index_output.as_ref().ok_or("no index_output")?;
    assert_eq!(output.rows, keyed);
    let (rows, first_frame) = index_records(&index_path_of(&out))?;
    assert_eq!(rows, keyed);
    assert_eq!(first_frame, Some(1));
    Ok(())
}

#[test]
fn clean_index_of_a_run_stopped_by_a_file_fault_is_incomplete() -> TestResult {
    let scratch = Scratch::new("clean_index_of_a_run_stopped_by_a_file_fault_is_incomplete");
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("truncated.pcap");
    write_truncated(&input)?;
    let out = scratch.0.join("out");

    let summary = run_clean(&input, &out, &index_options(&out))?;

    assert!(!summary.complete);
    assert!(summary.index_output.is_some());
    let (complete, finished) = index_flags(&index_path_of(&out))?;
    assert!(!complete);
    assert!(finished);
    Ok(())
}

#[test]
fn index_rows_equal_with_and_without_envelopes() -> TestResult {
    let (scratch, input) = faulted_input("index_rows_equal_with_and_without_envelopes")?;
    let dir_a = scratch.0.join("a");
    let dir_b = scratch.0.join("b");
    let with_envelopes = CleanOptions {
        envelopes: Some(dir_a.join("envelopes.ndjson")),
        ..index_options(&dir_a)
    };

    let summary = run_clean(&input, &dir_a, &with_envelopes)?;
    run_clean(&input, &dir_b, &index_options(&dir_b))?;

    let faulted = summary.records_by_status.recovered + summary.records_by_status.quarantined;
    assert!(
        faulted > 0,
        "the fixture has no RECOVERED or QUARANTINED record"
    );
    let rows_a = all_index_rows(&index_path_of(&dir_a))?;
    assert!(!rows_a.is_empty(), "the run with envelopes wrote no rows");
    assert!(
        rows_a.iter().any(|row| row.status != HealthCode::Ok),
        "no row of the run with envelopes has a faulted status"
    );
    assert_eq!(all_index_rows(&index_path_of(&dir_b))?, rows_a);
    let aircraft_a = TrackIndex::open(&index_path_of(&dir_a))?.aircraft()?;
    let aircraft_b = TrackIndex::open(&index_path_of(&dir_b))?.aircraft()?;
    assert_eq!(aircraft_b, aircraft_a);
    Ok(())
}

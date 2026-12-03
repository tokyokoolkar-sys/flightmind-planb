//! Tests of `fetch::RecordingFile`. Each test writes a small recording, runs the pipeline with
//! envelopes and an index, and fetches record lines from the recording file. The fixture helpers
//! are copied from tests/clean_index.rs.
#![cfg(feature = "index")]

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use etherparse::PacketBuilder;
use flightmind_core::clean::{run_clean, CleanOptions};
use flightmind_core::fetch::{FetchError, RecordingFile};
use flightmind_core::frame::{FileHeader, Frame};
use flightmind_core::index::read::{PageFilter, TrackIndex};
use flightmind_core::index::schema::HealthCode;
use flightmind_core::index::IndexRow;
use flightmind_core::sink::pcap_out::PcapOut;
use serde_json::Value as Json;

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

/// A scratch directory under the system temp dir, removed on creation and again on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("fm-fetch-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

/// Runs the clean pipeline with envelopes and an index on the faulted input. Returns the scratch
/// directory, the input path and the output directory.
fn run_faulted(name: &str) -> Result<(Scratch, PathBuf, PathBuf), Box<dyn Error>> {
    let (scratch, input) = faulted_input(name)?;
    let out = scratch.0.join("out");
    let opts = CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        index: Some(out.join("index.duckdb")),
        ..CleanOptions::default()
    };
    run_clean(&input, &out, &opts)?;
    Ok((scratch, input, out))
}

/// Opens the recording with the source name, size and spec revision that the index of `out` stores.
fn open_recording(input: &Path, out: &Path) -> Result<RecordingFile, Box<dyn Error>> {
    let index = TrackIndex::open(&out.join("index.duckdb"))?;
    let meta = index.meta();
    RecordingFile::open(input, &meta.source_file, meta.input_bytes, &meta.spec_rev)
        .map_err(|err| format!("{err:?}").into())
}

/// Every row of the index, read with `TrackIndex::page` in seq order.
fn all_index_rows(out: &Path) -> Result<Vec<IndexRow>, Box<dyn Error>> {
    let index = TrackIndex::open(&out.join("index.duckdb"))?;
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

/// A record envelope line, keyed by (frame index, block index, record index).
type LinesByPosition = HashMap<(u64, u64, u64), String>;

/// The record envelope lines of `envelopes.ndjson`, keyed by position. Lines without a record
/// position are left out.
fn record_lines_by_position(path: &Path) -> Result<LinesByPosition, Box<dyn Error>> {
    let mut by_position = HashMap::new();
    for line in fs::read_to_string(path)?.lines() {
        let envelope: Json = serde_json::from_str(line)?;
        let provenance = envelope
            .get("provenance")
            .ok_or("envelope has no provenance")?;
        let key = (
            provenance.get("frame_index").and_then(Json::as_u64),
            provenance
                .get("block_index_in_frame")
                .and_then(Json::as_u64),
            provenance
                .get("record_index_in_block")
                .and_then(Json::as_u64),
        );
        if let (Some(frame), Some(block), Some(record)) = key {
            if by_position
                .insert((frame, block, record), line.to_owned())
                .is_some()
            {
                return Err(format!(
                    "two envelopes share frame {frame} block {block} record {record}"
                )
                .into());
            }
        }
    }
    Ok(by_position)
}

#[test]
fn fetch_lines_equal_envelope_lines() -> TestResult {
    let (_scratch, input, out) = run_faulted("fetch_lines_equal_envelope_lines")?;
    let rows = all_index_rows(&out)?;
    let expected = record_lines_by_position(&out.join("envelopes.ndjson"))?;
    assert_eq!(expected.len(), rows.len());
    let file = open_recording(&input, &out)?;
    let mut special = 0_u64;
    for row in &rows {
        let line = file
            .envelope_line(
                row.frame_index,
                row.frame_file_offset,
                row.block_index,
                row.record_index,
            )
            .map_err(|err| format!("{err:?}"))?
            .ok_or("no line for an indexed record")?;
        let position = (
            row.frame_index,
            u64::from(row.block_index),
            u64::from(row.record_index),
        );
        let want = expected
            .get(&position)
            .ok_or("no envelope line for an indexed record")?;
        assert_eq!(
            String::from_utf8_lossy(&line),
            want.as_str(),
            "frame {position:?}"
        );
        if matches!(row.status, HealthCode::Recovered | HealthCode::Quarantined) {
            special += 1;
        }
    }
    assert!(
        special > 0,
        "the fixture has no RECOVERED or QUARANTINED row"
    );
    Ok(())
}

#[test]
fn wrong_size_is_refused() -> TestResult {
    let (_scratch, input, out) = run_faulted("wrong_size_is_refused")?;
    let index = TrackIndex::open(&out.join("index.duckdb"))?;
    let meta = index.meta();
    let refused = RecordingFile::open(
        &input,
        &meta.source_file,
        meta.input_bytes + 1,
        &meta.spec_rev,
    );
    assert!(matches!(refused, Err(FetchError::WrongSize { .. })));
    Ok(())
}

#[test]
fn wrong_spec_is_refused() -> TestResult {
    let (_scratch, input, out) = run_faulted("wrong_spec_is_refused")?;
    let index = TrackIndex::open(&out.join("index.duckdb"))?;
    let meta = index.meta();
    let refused = RecordingFile::open(
        &input,
        &meta.source_file,
        meta.input_bytes,
        "not-the-spec-rev",
    );
    assert!(matches!(refused, Err(FetchError::SpecMismatch { .. })));
    Ok(())
}

#[test]
fn wrong_offset_does_not_return_the_record() -> TestResult {
    let (_scratch, input, out) = run_faulted("wrong_offset_does_not_return_the_record")?;
    let rows = all_index_rows(&out)?;
    let file = open_recording(&input, &out)?;
    let record = rows
        .iter()
        .find(|row| row.frame_index == 0)
        .ok_or("no row in frame 0")?;
    let other_frame = rows
        .iter()
        .find(|row| row.frame_index == 3)
        .ok_or("no row in frame 3")?;
    let true_line = file
        .envelope_line(
            record.frame_index,
            record.frame_file_offset,
            record.block_index,
            record.record_index,
        )
        .map_err(|err| format!("{err:?}"))?;
    let wrong = file
        .envelope_line(
            record.frame_index,
            other_frame.frame_file_offset,
            record.block_index,
            record.record_index,
        )
        .map_err(|err| format!("{err:?}"))?;
    assert!(true_line.is_some());
    assert_ne!(wrong, true_line);
    Ok(())
}

#[test]
fn frame_past_end_is_an_error_or_none() -> TestResult {
    let (_scratch, input, out) = run_faulted("frame_past_end_is_an_error_or_none")?;
    let file = open_recording(&input, &out)?;
    let end = fs::metadata(&input)?.len();
    let result = file.envelope_line(0, end, 0, 0);
    assert!(
        matches!(result, Err(FetchError::Frame(_)) | Ok(None)),
        "got {result:?}"
    );
    Ok(())
}

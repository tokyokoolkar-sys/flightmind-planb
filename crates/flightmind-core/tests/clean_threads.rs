#![cfg(feature = "index")]
//! Tests that a threaded clean or extract run (`CleanOptions::threads`) writes the same output as a
//! sequential run. The fixture helpers are copied from tests/clean.rs and tests/clean_index.rs.
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use etherparse::PacketBuilder;
use flightmind_core::clean::{run_clean, run_extract, CleanOptions, FrameRange};
use flightmind_core::fault::FaultCode;
use flightmind_core::frame::{FileHeader, Frame, FrameReader};
use flightmind_core::index::read::{PageFilter, TrackIndex};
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

/// Output files of a run with envelopes.
const ALL_OUTPUTS: [&str; 4] = [
    "clean.pcap",
    "quarantine.pcap",
    "faults.jsonl",
    "envelopes.ndjson",
];

/// Output files of a run without envelopes.
const PCAP_AND_FAULTS: [&str; 3] = ["clean.pcap", "quarantine.pcap", "faults.jsonl"];

/// Thread counts compared against the sequential run in the envelope test.
const THREAD_COUNTS: [usize; 2] = [2, 8];

/// Frames in the threaded fixture.
const FRAMES: u64 = 1_600;

/// Frames whose block is replaced by `tail_block(BIG_TAIL_PAIRS)`. Each such frame has more
/// than 64 RECOVERED or QUARANTINED lines, so the per-frame cap applies.
const BIG_TAIL_FRAMES: [u64; 3] = [511, 512, 1_023];
const BIG_TAIL_PAIRS: usize = 70;

/// The frame that the stop-fault test cuts the file inside, and how many bytes past its start
/// are kept.
const CUT_FRAME: usize = 1_000;
const CUT_BYTES: u64 = 10;

/// The frame region of the extract test.
const EXTRACT_FIRST: u64 = 500;
const EXTRACT_LAST: u64 = 1_100;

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

/// A CAT021 block of `pairs` two-byte RECOVERED records, then a lone 0x40 tail that is
/// QUARANTINED. With `pairs` of 1 this is the layout of `tail_block_recording` in tests/clean.rs:
/// one RECOVERED record and one QUARANTINED record.
fn tail_block(pairs: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let pair: &[u8] = &[0x40, 0x00];
    let tail: &[u8] = &[0x40];
    let mut records: Vec<&[u8]> = vec![pair; pairs];
    records.push(tail);
    block_of(&records)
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

/// Frame `index` of the fixture. Its content is chosen by `index % 5`, except for the frames in
/// `BIG_TAIL_FRAMES`, which carry `tail_block(BIG_TAIL_PAIRS)`.
///   0: UDP, one CAT021 block of three good records.
///   1: UDP, `tail_block(1)`: one RECOVERED and one QUARANTINED record.
///   2: TCP, passes through.
///   3: UDP, one good block then `[0x15, 0x01]` (ERR_BLOCK_HEADER_TRUNCATED).
///   4: UDP, one CAT048 block `[48, 0, 4, 0]`, skipped.
fn threads_frame(index: u64) -> Result<Frame, Box<dyn Error>> {
    let ts_ns = TS + index * 1_000_000;
    let data = if BIG_TAIL_FRAMES.contains(&index) {
        udp_frame(&tail_block(BIG_TAIL_PAIRS)?)?
    } else {
        match index % 5 {
            0 => udp_frame(&block_of(&[GOOD_RECORD.as_slice(); 3])?)?,
            1 => udp_frame(&tail_block(1)?)?,
            2 => tcp_frame(&[0xAA; 10])?,
            3 => {
                let mut broken = block_of(&[GOOD_RECORD.as_slice()])?;
                broken.extend_from_slice(&[0x15, 0x01]);
                udp_frame(&broken)?
            }
            _ => udp_frame(&[48, 0, 4, 0])?,
        }
    };
    frame_of(index, data, ts_ns)
}

/// A scratch directory under the system temp dir, removed on creation and again on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path =
            std::env::temp_dir().join(format!("fm-clean-threads-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes the threaded fixture into a fresh scratch directory and returns (scratch, input path).
fn threads_input(name: &str) -> Result<(Scratch, PathBuf), Box<dyn Error>> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(&scratch.0)?;
    let input = scratch.0.join("input.pcap");
    let mut out = PcapOut::create(&input, &header())?;
    for index in 0..FRAMES {
        out.write_frame(&threads_frame(index)?)?;
    }
    out.finish()?;
    Ok((scratch, input))
}

fn read_frames(path: &Path) -> Result<Vec<Frame>, Box<dyn Error>> {
    let reader = FrameReader::new(File::open(path)?).map_err(|fault| format!("{fault:?}"))?;
    let frames = reader
        .collect::<Result<Vec<Frame>, _>>()
        .map_err(|fault| format!("{fault:?}"))?;
    Ok(frames)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_file(path: &Path) -> Result<String, Box<dyn Error>> {
    Ok(sha256_hex(&fs::read(path)?))
}

fn file_len(path: &Path) -> Result<u64, Box<dyn Error>> {
    Ok(fs::metadata(path)?.len())
}

/// The index file of a run whose outputs are in `out`.
fn index_path_of(out: &Path) -> PathBuf {
    out.join("index.duckdb")
}

/// Options that write envelopes into `out`, with the given thread count and optional byte
/// budgets (faults.jsonl, then envelopes.ndjson).
fn with_envelopes(out: &Path, threads: usize, budgets: Option<(u64, u64)>) -> CleanOptions {
    CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        threads,
        max_fault_bytes: budgets.map(|(faults, _)| faults),
        max_envelope_bytes: budgets.map(|(_, envelopes)| envelopes),
        ..CleanOptions::default()
    }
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

/// Removes every `duration_ms` key, at any depth of `value`.
fn strip_duration(value: &mut Json) {
    match value {
        Json::Object(map) => {
            map.remove("duration_ms");
            for child in map.values_mut() {
                strip_duration(child);
            }
        }
        Json::Array(items) => {
            for item in items {
                strip_duration(item);
            }
        }
        _ => {}
    }
}

/// The `summary.json` of `dir` without `duration_ms`.
fn summary_json(dir: &Path) -> Result<Json, Box<dyn Error>> {
    let mut json: Json = serde_json::from_slice(&fs::read(dir.join("summary.json"))?)?;
    strip_duration(&mut json);
    Ok(json)
}

/// The `run.json` of `dir` without `duration_ms`. The entry for `summary.json` is checked
/// against the file on disk, then removed, because its hash depends on `duration_ms`.
fn run_json(dir: &Path) -> Result<Json, Box<dyn Error>> {
    let mut run: Json = serde_json::from_slice(&fs::read(dir.join("run.json"))?)?;
    let summary_bytes = fs::read(dir.join("summary.json"))?;
    let outputs = run
        .get_mut("outputs")
        .and_then(Json::as_object_mut)
        .ok_or("run.json has no outputs object")?;
    let recorded = outputs
        .remove("summary.json")
        .ok_or("run.json does not record summary.json")?;
    assert_eq!(
        recorded.get("sha256").and_then(Json::as_str),
        Some(sha256_hex(&summary_bytes).as_str()),
        "run.json hash of summary.json in {}",
        dir.display()
    );
    assert_eq!(
        recorded.get("bytes").and_then(Json::as_u64),
        Some(u64::try_from(summary_bytes.len())?),
        "run.json size of summary.json in {}",
        dir.display()
    );
    strip_duration(&mut run);
    Ok(run)
}

/// Asserts that each file named in `names` has the same bytes in `other` as in `reference`.
fn assert_same_files(reference: &Path, other: &Path, names: &[&str]) -> TestResult {
    for name in names {
        assert_eq!(
            fs::read(other.join(name))?,
            fs::read(reference.join(name))?,
            "{name} in {} differs from {}",
            other.display(),
            reference.display()
        );
    }
    Ok(())
}

#[test]
fn outputs_equal_at_threads_1_2_8_with_envelopes_and_small_budgets() -> TestResult {
    let (scratch, input) =
        threads_input("outputs_equal_at_threads_1_2_8_with_envelopes_and_small_budgets")?;
    // Run 1 has no budgets. Its file sizes set the budgets for every later run.
    let r1 = scratch.0.join("r1");
    run_clean(&input, &r1, &with_envelopes(&r1, 1, None))?;
    let budgets = (
        file_len(&r1.join("faults.jsonl"))? / 2,
        file_len(&r1.join("envelopes.ndjson"))? / 2,
    );

    let t1 = scratch.0.join("t1");
    let summary = run_clean(
        &input,
        &t1,
        &CleanOptions {
            index: Some(index_path_of(&t1)),
            ..with_envelopes(&t1, 1, Some(budgets))
        },
    )?;
    assert!(
        summary.records_by_status.recovered > 0,
        "no RECOVERED record"
    );
    assert!(
        summary.records_by_status.quarantined > 0,
        "no QUARANTINED record"
    );
    assert!(
        summary.faults_output.suppressed_by_frame_cap > 0,
        "the frame cap refused no line"
    );
    assert!(
        summary.faults_output.cap_lines_written > 0,
        "no cap line was written"
    );
    let envelopes_output = summary
        .envelopes_output
        .as_ref()
        .ok_or("no envelopes_output in the summary")?;
    assert!(
        envelopes_output.suppressed_by_budget > 0,
        "the envelope budget refused no envelope"
    );
    let t1_rows = all_index_rows(&index_path_of(&t1))?;
    let t1_summary = summary_json(&t1)?;
    let t1_run = run_json(&t1)?;

    for threads in THREAD_COUNTS {
        let dir = scratch.0.join(format!("t{threads}"));
        run_clean(
            &input,
            &dir,
            &CleanOptions {
                index: Some(index_path_of(&dir)),
                ..with_envelopes(&dir, threads, Some(budgets))
            },
        )?;
        assert_same_files(&t1, &dir, &ALL_OUTPUTS)?;
        assert_eq!(
            summary_json(&dir)?,
            t1_summary,
            "summary.json at threads {threads}"
        );
        assert_eq!(run_json(&dir)?, t1_run, "run.json at threads {threads}");
        assert_eq!(
            all_index_rows(&index_path_of(&dir))?,
            t1_rows,
            "index rows at threads {threads}"
        );
    }
    Ok(())
}

#[test]
fn index_only_rows_equal_at_threads_1_and_8() -> TestResult {
    let (scratch, input) = threads_input("index_only_rows_equal_at_threads_1_and_8")?;
    let t1 = scratch.0.join("t1");
    run_clean(
        &input,
        &t1,
        &CleanOptions {
            index: Some(index_path_of(&t1)),
            threads: 1,
            ..CleanOptions::default()
        },
    )?;
    let rows = all_index_rows(&index_path_of(&t1))?;
    assert!(!rows.is_empty(), "the index has no rows");
    let aircraft = TrackIndex::open(&index_path_of(&t1))?.aircraft()?;

    let t8 = scratch.0.join("t8");
    run_clean(
        &input,
        &t8,
        &CleanOptions {
            index: Some(index_path_of(&t8)),
            threads: 8,
            ..CleanOptions::default()
        },
    )?;
    assert_same_files(&t1, &t8, &PCAP_AND_FAULTS)?;
    assert_eq!(
        all_index_rows(&index_path_of(&t8))?,
        rows,
        "index rows at threads 8"
    );
    assert_eq!(
        TrackIndex::open(&index_path_of(&t8))?.aircraft()?,
        aircraft,
        "aircraft at threads 8"
    );
    Ok(())
}

#[test]
fn stop_fault_equal_at_threads_1_and_8() -> TestResult {
    let (scratch, input) = threads_input("stop_fault_equal_at_threads_1_and_8")?;
    let frames = read_frames(&input)?;
    let cut_frame = frames
        .get(CUT_FRAME)
        .ok_or("the fixture has no cut frame")?;
    let cut_at = cut_frame
        .file_offset
        .checked_add(CUT_BYTES)
        .ok_or("cut offset overflows")?;
    OpenOptions::new()
        .write(true)
        .open(&input)?
        .set_len(cut_at)?;

    let mut dirs = Vec::new();
    for threads in [1usize, 8] {
        let dir = scratch.0.join(format!("t{threads}"));
        let summary = run_clean(
            &input,
            &dir,
            &CleanOptions {
                index: Some(index_path_of(&dir)),
                ..with_envelopes(&dir, threads, None)
            },
        )?;
        assert!(
            !summary.complete,
            "the cut run reports complete at threads {threads}"
        );
        let stop = summary
            .stop_fault
            .as_ref()
            .ok_or("the cut run has no stop_fault")?;
        assert_eq!(
            stop.code,
            FaultCode::ErrUnframedTail,
            "stop code at threads {threads}"
        );
        assert_eq!(
            stop.file_offset,
            Some(cut_frame.file_offset),
            "stop offset at threads {threads}"
        );
        dirs.push(dir);
    }
    let [t1, t8] = dirs.as_slice() else {
        return Err("expected two runs".into());
    };
    assert_same_files(t1, t8, &ALL_OUTPUTS)?;
    assert_eq!(
        summary_json(t8)?,
        summary_json(t1)?,
        "summary.json at threads 8"
    );
    assert_eq!(run_json(t8)?, run_json(t1)?, "run.json at threads 8");
    assert_eq!(
        all_index_rows(&index_path_of(t8))?,
        all_index_rows(&index_path_of(t1))?,
        "index rows at threads 8"
    );
    Ok(())
}

#[test]
fn extract_equal_at_threads_1_and_8() -> TestResult {
    let (scratch, input) = threads_input("extract_equal_at_threads_1_and_8")?;
    let range = || FrameRange {
        first: EXTRACT_FIRST,
        last: Some(EXTRACT_LAST),
    };
    let t1 = scratch.0.join("t1");
    let summary = run_extract(&input, &t1, &with_envelopes(&t1, 1, None), range())?;
    assert!(summary.region.is_some(), "the extract run has no region");
    let t8 = scratch.0.join("t8");
    run_extract(&input, &t8, &with_envelopes(&t8, 8, None), range())?;
    assert_same_files(&t1, &t8, &ALL_OUTPUTS)?;
    assert_eq!(
        summary_json(&t8)?,
        summary_json(&t1)?,
        "summary.json at threads 8"
    );
    assert_eq!(run_json(&t8)?, run_json(&t1)?, "run.json at threads 8");
    Ok(())
}

/// Index-only clean of the file named by `FM_THREADS_PCAP` at threads 1, 2 and 8. Each run prints
/// its row count, a digest of its rows and the hashes of its output files. The rows and the files
/// of every run must match.
#[test]
#[ignore = "needs FM_THREADS_PCAP to point at a real recording"]
fn threads_rows_equal_on_a_real_recording() -> TestResult {
    let Some(pcap) = std::env::var_os("FM_THREADS_PCAP") else {
        println!("FM_THREADS_PCAP is not set; threads_rows_equal_on_a_real_recording skipped");
        return Ok(());
    };
    let input = PathBuf::from(pcap);
    let scratch = Scratch::new("threads_rows_equal_on_a_real_recording");
    let mut results: Vec<(usize, String, Vec<String>)> = Vec::new();
    for threads in [1usize, 2, 8] {
        let out = scratch.0.join(format!("threads-{threads}"));
        fs::create_dir_all(&out)?;
        run_clean(
            &input,
            &out,
            &CleanOptions {
                index: Some(index_path_of(&out)),
                threads,
                ..CleanOptions::default()
            },
        )?;
        let rows = all_index_rows(&index_path_of(&out))?;
        let mut hasher = Sha256::new();
        for row in &rows {
            hasher.update(format!("{row:?}\n").as_bytes());
        }
        let digest = sha256_hex(hasher.finalize().as_slice());
        println!("threads={threads} rows={} digest={digest}", rows.len());
        let mut hashes = Vec::new();
        for name in PCAP_AND_FAULTS {
            hashes.push(sha256_file(&out.join(name))?);
        }
        println!(
            "threads={threads} clean.pcap={} quarantine.pcap={} faults.jsonl={}",
            hashes[0], hashes[1], hashes[2]
        );
        results.push((rows.len(), digest, hashes));
    }
    let first = results.first().ok_or("no runs")?.clone();
    for result in &results {
        assert_eq!(
            *result, first,
            "rows or output files differ between thread counts"
        );
    }
    Ok(())
}

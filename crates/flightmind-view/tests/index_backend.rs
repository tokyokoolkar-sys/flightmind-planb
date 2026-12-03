//! Tests of the index backend: a run folder with `index.duckdb`. Each test writes a small CAT021
//! recording, runs `flightmind_core::clean::run_clean` with an index (and envelopes where a test
//! compares the two backends), and opens the folder with `open_run`. The record bytes are copied
//! from `flightmind-core/tests/clean_index.rs`, and the Ethernet, IPv4 and UDP headers are written
//! by hand, so no extra dependency is needed.
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flightmind_core::clean::{run_clean, CleanOptions};
use flightmind_core::frame::{split_ns, FileHeader, Frame};
use flightmind_core::sink::pcap_out::PcapOut;
use flightmind_view::claude::ClaudeClient;
use flightmind_view::index::{RunIndex, ViewError};
use flightmind_view::session::Session;
use flightmind_view::store::{open_run, Backend, IndexStore};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

/// A 30-byte CAT021 record: FSPEC, I010, I040, I130, I080, I170 and RE (BPS). The bytes at 17..20
/// are the ICAO24 in I080. Hand-worked in `codec::decode`.
const GOOD_RECORD: [u8; 30] = [
    0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
    0x35, 0x0C, // I010
    0x0B, 0x8C, // I040
    0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
    0x48, 0x40, 0xD6, // I080
    0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
    0x04, 0x80, 0x08, 0x54, // RE
];

/// ICAO24 4840D6 as the three bytes of I080.
const ICAO_A: [u8; 3] = [0x48, 0x40, 0xD6];

/// ICAO24 8A09F6 as the three bytes of I080.
const ICAO_B: [u8; 3] = [0x8A, 0x09, 0xF6];

/// Time of the first frame, in nanoseconds.
const TS: u64 = 1_796_058_000_123_456_789;

/// The record name that the run gives its first record, with the recording file name `input.pcap`.
const FIRST_RAW_REF: &str = "input.pcap:0.0.0";

/// `GOOD_RECORD` with the given ICAO24 in I080.
fn record(icao: [u8; 3]) -> [u8; 30] {
    let mut bytes = GOOD_RECORD;
    bytes[17..20].copy_from_slice(&icao);
    bytes
}

/// One CAT021 block holding `records`: CAT, a 16-bit LEN that counts the header, then the records.
fn block_of(records: &[[u8; 30]]) -> Result<Vec<u8>, Box<dyn Error>> {
    let body: Vec<u8> = records.iter().flatten().copied().collect();
    let len = u16::try_from(body.len() + 3)?;
    let mut bytes = vec![21];
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}

/// An Ethernet / IPv4 / UDP frame from port 1234 to port 21 carrying `payload`.
fn udp_frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let udp_len = u16::try_from(8 + payload.len())?;
    let ip_len = u16::try_from(20 + 8 + payload.len())?;
    let mut bytes = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x00];
    bytes.extend_from_slice(&[0x45, 0x00]);
    bytes.extend_from_slice(&ip_len.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2]);
    bytes.extend_from_slice(&[0x04, 0xD2, 0x00, 0x15]);
    bytes.extend_from_slice(&udp_len.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

/// The pcap header: little-endian, nanosecond timestamps, Ethernet link type.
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

/// Writes one pcap at `path` with one UDP frame per block, one millisecond apart.
fn write_recording(path: &Path, blocks: &[Vec<u8>]) -> Result<(), Box<dyn Error>> {
    let mut out = PcapOut::create(path, &header())?;
    for (position, block) in blocks.iter().enumerate() {
        let ts_ns = TS + u64::try_from(position)? * 1_000_000;
        let (ts_sec, ts_frac) = split_ns(ts_ns).ok_or("timestamp does not fit")?;
        let data = udp_frame(block)?;
        let frame = Frame {
            index: u64::try_from(position)?,
            file_offset: 0,
            ts_ns,
            ts_sec,
            ts_frac,
            linktype: 1,
            origlen: u32::try_from(data.len())?,
            data,
        };
        out.write_frame(&frame)?;
    }
    out.finish()?;
    Ok(())
}

/// Creates a new, uniquely named folder for one test.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-view-tests")
        .join(format!("index-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Runs the clean pipeline on `input` into `out`, with the index and, when `envelopes` is true,
/// the envelope file too.
fn clean(input: &Path, out: &Path, envelopes: bool) -> Result<(), Box<dyn Error>> {
    let opts = CleanOptions {
        index: Some(out.join("index.duckdb")),
        envelopes: envelopes.then(|| out.join("envelopes.ndjson")),
        ..CleanOptions::default()
    };
    run_clean(input, out, &opts)?;
    Ok(())
}

/// A session over `backend` with no API key.
fn session(backend: impl Into<Backend>) -> Session {
    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    Session::new(backend, None, client)
}

/// Three frames: one record of aircraft A, then two records of aircraft B in two frames. So B
/// has two track points and A has one, which puts B first in the aircraft list.
fn three_frame_blocks() -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    Ok(vec![
        block_of(&[record(ICAO_A)])?,
        block_of(&[record(ICAO_B)])?,
        block_of(&[record(ICAO_B)])?,
    ])
}

#[test]
fn open_run_prefers_the_index_and_refuses_a_foreign_one() -> TestResult {
    let root = fresh_dir("prefer")?;
    let three = root.join("three.pcap");
    write_recording(&three, &three_frame_blocks()?)?;
    let both = root.join("both");
    clean(&three, &both, true)?;
    assert!(
        matches!(open_run(&both, None)?, Backend::Index(_)),
        "a folder with both files opens as the index"
    );

    let one = root.join("one.pcap");
    write_recording(&one, &[block_of(&[record(ICAO_A)])?])?;
    let short = root.join("short");
    clean(&one, &short, false)?;
    assert!(
        open_run(&short, None).is_ok(),
        "an index whose counts match opens"
    );

    // A folder with the 3-frame run.json and the 1-frame index: the counts disagree.
    let foreign = root.join("foreign");
    fs::create_dir_all(&foreign)?;
    fs::copy(both.join("run.json"), foreign.join("run.json"))?;
    fs::copy(short.join("index.duckdb"), foreign.join("index.duckdb"))?;
    let refused = open_run(&foreign, None).err();
    assert!(
        matches!(refused, Some(ViewError::IndexMismatch)),
        "a foreign index is refused with IndexMismatch"
    );
    Ok(())
}

#[test]
fn aircraft_order_matches_the_envelope_backend() -> TestResult {
    let root = fresh_dir("order")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let both = root.join("both");
    clean(&input, &both, true)?;

    let envelope = session(RunIndex::open(&both)?);
    let indexed = session(open_run(&both, None)?);

    let list = indexed.aircraft_list();
    let first = list
        .as_array()
        .and_then(|entries| entries.first())
        .ok_or("the aircraft list is empty")?;
    assert_eq!(
        first["icao24"], "8a09f6",
        "the aircraft with more points comes first"
    );
    assert_eq!(list, envelope.aircraft_list(), "the lists are equal");
    assert_eq!(
        indexed.run_summary(),
        envelope.run_summary(),
        "the run summaries are equal"
    );
    assert_eq!(
        indexed.track("8a09f6"),
        envelope.track("8a09f6"),
        "the tracks are equal"
    );
    Ok(())
}

#[test]
fn record_needs_the_recording_then_matches_the_envelope_line() -> TestResult {
    let root = fresh_dir("record")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let index_only = root.join("index-only");
    clean(&input, &index_only, false)?;
    let with_envelopes = root.join("with-envelopes");
    clean(&input, &with_envelopes, true)?;

    let before = session(open_run(&index_only, None)?);
    assert_eq!(
        before.needs_recording().as_deref(),
        Some("input.pcap"),
        "the run names the recording it needs"
    );
    let Err(failure) = before.record(FIRST_RAW_REF) else {
        return Err("a record with no recording linked should fail".into());
    };
    assert_eq!(failure.status, 409);
    assert_eq!(failure.message, "link the recording first");

    let linked = session(open_run(&index_only, Some(&input))?);
    assert_eq!(linked.needs_recording(), None, "the recording is linked");
    let envelope = session(RunIndex::open(&with_envelopes)?);
    assert_eq!(
        linked.record(FIRST_RAW_REF),
        envelope.record(FIRST_RAW_REF),
        "the record read from the recording equals the envelope line"
    );
    let value: Value = linked.record(FIRST_RAW_REF).map_err(|f| f.message)?;
    assert_eq!(value["raw_ref"], FIRST_RAW_REF);
    Ok(())
}

/// Writes `value` as the top-level `overlays` of the run in `dir`. `None` removes the key.
fn set_overlays(dir: &Path, value: Option<Value>) -> Result<(), Box<dyn Error>> {
    let run_path = dir.join("run.json");
    let mut run: Value = serde_json::from_str(&fs::read_to_string(&run_path)?)?;
    let object = run.as_object_mut().ok_or("run.json is not an object")?;
    match value {
        Some(value) => object.insert("overlays".to_owned(), value),
        None => object.remove("overlays"),
    };
    fs::write(&run_path, serde_json::to_string(&run)?)?;
    Ok(())
}

#[test]
fn a_run_with_overlays_refuses_the_link() -> TestResult {
    let root = fresh_dir("overlays")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let with_overlays = root.join("with-overlays");
    clean(&input, &with_overlays, false)?;
    set_overlays(&with_overlays, Some(Value::from(1)))?;

    let store = IndexStore::open(&with_overlays)?;
    assert_eq!(
        store.needs_recording(),
        None,
        "a run with overlays has no recording to link"
    );
    let Err(failure) = store.link(&input) else {
        return Err("a run with overlays should refuse the link".into());
    };
    assert_eq!(failure.status, 422);
    assert_eq!(
        failure.message,
        "this run used overlays; its records cannot be re-decoded from the recording"
    );

    let overlay = session(open_run(&with_overlays, None)?);
    assert_eq!(
        overlay.needs_recording(),
        None,
        "the session asks for no recording"
    );
    let Err(failure) = overlay.record(FIRST_RAW_REF) else {
        return Err("a record of a run with overlays should fail".into());
    };
    assert_eq!(failure.status, 409);
    assert_eq!(
        failure.message,
        "this run used overlays; its records cannot be re-decoded from the recording"
    );
    Ok(())
}

#[test]
fn a_run_with_zero_overlays_opens_and_links() -> TestResult {
    let root = fresh_dir("zero-overlays")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let plain = root.join("plain");
    clean(&input, &plain, false)?;
    set_overlays(&plain, Some(Value::from(0)))?;

    let store = IndexStore::open(&plain)?;
    assert_eq!(store.needs_recording().as_deref(), Some("input.pcap"));
    store.link(&input).map_err(|failure| failure.message)?;
    assert_eq!(store.needs_recording(), None, "the recording is linked");
    Ok(())
}

#[test]
fn an_overlays_value_that_is_not_a_non_negative_integer_refuses_the_open() -> TestResult {
    let root = fresh_dir("overlays-value")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let run_dir = root.join("run");
    clean(&input, &run_dir, false)?;

    let cases = [
        None,
        Some(Value::from("1")),
        Some(Value::from(1.5)),
        Some(Value::from(-1)),
    ];
    for value in cases {
        let label = format!("{value:?}");
        set_overlays(&run_dir, value)?;
        match IndexStore::open(&run_dir).err() {
            Some(ViewError::RunFile(message)) => assert_eq!(
                message, "run.json does not record a usable overlays count",
                "{label}"
            ),
            other => return Err(format!("{label}: expected RunFile, got {other:?}").into()),
        }
        assert!(
            open_run(&run_dir, None).is_err(),
            "{label}: open_run refuses the run too"
        );
    }
    Ok(())
}

/// `record` with the I130 latitude's first byte changed. The byte count does not change, so the
/// file still passes the size check of `link`.
fn record_moved(icao: [u8; 3]) -> [u8; 30] {
    let mut bytes = record(icao);
    bytes[11] ^= 0x01;
    bytes
}

/// `record` with the I010 SAC byte changed. The byte count does not change.
fn record_other_sac(icao: [u8; 3]) -> [u8; 30] {
    let mut bytes = record(icao);
    bytes[7] ^= 0x01;
    bytes
}

#[test]
fn a_record_from_another_recording_fails_the_line_check() -> TestResult {
    let root = fresh_dir("line-check")?;
    let input = root.join("input.pcap");
    write_recording(&input, &three_frame_blocks()?)?;
    let index_only = root.join("index-only");
    clean(&input, &index_only, false)?;

    // Two recordings of the same size. Each differs from `input` in one record: the first in
    // its position, the second in its SAC. Time, status, aircraft and frame are unchanged.
    let moved_blocks = [
        block_of(&[record_moved(ICAO_A)])?,
        block_of(&[record(ICAO_B)])?,
        block_of(&[record(ICAO_B)])?,
    ];
    let other_sac_blocks = [
        block_of(&[record_other_sac(ICAO_A)])?,
        block_of(&[record(ICAO_B)])?,
        block_of(&[record(ICAO_B)])?,
    ];
    let moved = root.join("moved.pcap");
    write_recording(&moved, &moved_blocks)?;
    let other_sac = root.join("other-sac.pcap");
    write_recording(&other_sac, &other_sac_blocks)?;

    let same = IndexStore::open(&index_only)?;
    same.link(&input).map_err(|failure| failure.message)?;
    same.record(FIRST_RAW_REF)
        .map_err(|failure| failure.message)?;

    for other in [&moved, &other_sac] {
        let store = IndexStore::open(&index_only)?;
        store.link(other).map_err(|failure| failure.message)?;
        let Err(failure) = store.record(FIRST_RAW_REF) else {
            return Err(format!("{} should fail the line check", other.display()).into());
        };
        assert_eq!(failure.status, 500);
        assert_eq!(
            failure.message,
            "the recording file does not match the index at input.pcap:0.0.0"
        );
    }
    Ok(())
}

#![cfg(feature = "index")]
//! Tests of the index writer: rows written, read back, and the derived tables.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use duckdb::Connection;
use flightmind_core::envelope::{Asterix, Envelope, Health, HealthStatus, Provenance};
use flightmind_core::frame::Frame;
use flightmind_core::index::{partial_paths, HealthCode, IndexError, IndexRow, IndexWriter};
use serde_json::{json, Map, Value as Json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The source file name the envelopes name.
const SOURCE: &str = "input.pcap";

/// A scratch folder under the system temp dir, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> TestResult<Scratch> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path =
            std::env::temp_dir().join(format!("fm-index-{}-{stamp}-{name}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Scratch(path))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn frame(index: u64) -> Frame {
    Frame {
        index,
        file_offset: 24_u64.saturating_add(index.saturating_mul(100)),
        ts_ns: 1_700_000_000_000_000_000_u64.saturating_add(index),
        ts_sec: 1_700_000_000,
        ts_frac: 0,
        linktype: 1,
        origlen: 0,
        data: Vec::new(),
    }
}

fn items(value: Json) -> Map<String, Json> {
    match value {
        Json::Object(map) => map,
        _ => Map::new(),
    }
}

/// A category 21 record envelope at block 0, record 0 of `frame`.
fn record(frame: &Frame, status: HealthStatus, tod_s: Option<f64>, value: Json) -> Envelope {
    Envelope {
        envelope_version: "1.0.0",
        provenance: Provenance {
            source_file: SOURCE.to_owned(),
            frame_index: frame.index,
            block_index_in_frame: Some(0),
            record_index_in_block: Some(0),
            pcap_ts_ns: frame.ts_ns.to_string(),
            net: None,
            block_span: None,
            byte_span: None,
        },
        asterix: Asterix {
            category: Some(21),
            edition: None,
            ref_edition: None,
            edition_confidence: None,
            spec_source: None,
            spec_rev: None,
            sac: Some(7),
            sic: Some(3),
            tod_seconds: tod_s,
            tod_source: None,
            items: items(value),
        },
        health: Health {
            status,
            faults: Vec::new(),
        },
        raw_hex: None,
        suppressed: None,
    }
}

/// An envelope of a block-level fault: it has a block index but no record index.
fn block_fault(frame: &Frame) -> Envelope {
    let mut env = record(frame, HealthStatus::Quarantined, None, json!({}));
    env.provenance.record_index_in_block = None;
    env
}

fn health_of(code: u8) -> TestResult<HealthCode> {
    match code {
        0 => Ok(HealthCode::Ok),
        1 => Ok(HealthCode::Recovered),
        2 => Ok(HealthCode::Quarantined),
        other => Err(format!("unknown status code {other}").into()),
    }
}

/// Reads every row of `records` back, ordered by seq.
fn read_rows(path: &Path) -> TestResult<Vec<IndexRow>> {
    let conn = Connection::open(path)?;
    let mut stmt = conn.prepare(
        "SELECT seq, frame_index, block_index, record_index, frame_file_offset, pcap_ts_ns, status, category, sac, sic, tod_s, icao24, callsign, squawk, lat, lon, alt_ft FROM records ORDER BY seq",
    )?;
    let mut out = Vec::new();
    let mut rs = stmt.query([])?;
    while let Some(row) = rs.next()? {
        out.push(IndexRow {
            seq: row.get(0)?,
            frame_index: row.get(1)?,
            block_index: row.get(2)?,
            record_index: row.get(3)?,
            frame_file_offset: row.get(4)?,
            pcap_ts_ns: row.get(5)?,
            status: health_of(row.get(6)?)?,
            category: row.get(7)?,
            sac: row.get(8)?,
            sic: row.get(9)?,
            tod_s: row.get(10)?,
            icao24: row.get(11)?,
            callsign: row.get(12)?,
            squawk: row.get(13)?,
            lat: row.get(14)?,
            lon: row.get(15)?,
            alt_ft: row.get(16)?,
        });
    }
    Ok(out)
}

fn row_of(seq: u64, frame: &Frame, env: &Envelope) -> TestResult<IndexRow> {
    IndexRow::from_envelope(seq, frame, env).ok_or_else(|| "expected a row".into())
}

#[test]
fn rows_round_trip_through_the_file() -> TestResult {
    let dir = Scratch::new("round-trip")?;
    let final_path = dir.file("index.duckdb");
    let f0 = frame(0);
    let f1 = frame(1);
    let f2 = frame(2);
    let e0 = record(
        &f0,
        HealthStatus::Ok,
        Some(100.5),
        json!({
            "I080": {"raw": 0xABCDEF_u32},
            "I131": {"LAT": {"value": 51.5}, "LON": {"value": -0.25}},
            "I145": {"value": 350.0},
            "I070": {"MODE3A": {"value": "1200"}},
            "I170": {"value": "BAW123  "},
        }),
    );
    let e1 = record(
        &f1,
        HealthStatus::Recovered,
        None,
        json!({
            "I080": {"raw": 0x123456_u32},
            "I130": {"LAT": {"value": 10.0}, "LON": {"value": 20.0}},
        }),
    );
    let mut e2 = record(&f2, HealthStatus::Quarantined, None, json!({}));
    e2.provenance.block_index_in_frame = Some(2);
    e2.provenance.record_index_in_block = Some(1);
    let expected = vec![
        row_of(0, &f0, &e0)?,
        row_of(1, &f1, &e1)?,
        row_of(2, &f2, &e2)?,
    ];

    let mut writer = IndexWriter::create(&final_path, SOURCE, 4096, "rev-1")?;
    for row in expected.clone() {
        writer.append(row)?;
    }
    assert_eq!(writer.rows(), 3);
    let out = writer.finish(true)?;
    assert_eq!(out.rows, 3);
    assert_eq!(out.aircraft, 1);

    assert_eq!(read_rows(&final_path)?, expected);
    Ok(())
}

#[test]
fn empty_index_is_finished_with_zero_rows() -> TestResult {
    let dir = Scratch::new("empty")?;
    let final_path = dir.file("index.duckdb");
    let writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    let out = writer.finish(true)?;
    assert_eq!(out.rows, 0);
    assert_eq!(out.aircraft, 0);
    assert!(final_path.exists());
    assert!(!partial_paths(&final_path)[0].exists());

    let conn = Connection::open(&final_path)?;
    let (rows, complete, finished): (u64, bool, bool) = conn.query_row(
        "SELECT rows, complete, finished FROM index_meta",
        (),
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!((rows, complete, finished), (0, true, true));
    Ok(())
}

#[test]
fn callsign_before_first_point_is_ignored() -> TestResult {
    let dir = Scratch::new("callsign")?;
    let final_path = dir.file("index.duckdb");
    let f0 = frame(0);
    let f1 = frame(1);
    let f2 = frame(2);
    // Seq 0 names the aircraft with no position. Seq 1 is the first point and has no callsign.
    let named_early = record(
        &f0,
        HealthStatus::Ok,
        None,
        json!({"I080": {"raw": 0x00BEEF_u32}, "I170": {"value": "EARLY"}}),
    );
    let first_point = record(
        &f1,
        HealthStatus::Ok,
        Some(10.0),
        json!({"I080": {"raw": 0x00BEEF_u32}, "I131": {"LAT": {"value": 1.0}, "LON": {"value": 2.0}}}),
    );
    let later = record(
        &f2,
        HealthStatus::Ok,
        Some(11.0),
        json!({"I080": {"raw": 0x00BEEF_u32}, "I131": {"LAT": {"value": 1.1}, "LON": {"value": 2.1}}}),
    );
    let mut writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    writer.append(row_of(0, &f0, &named_early)?)?;
    writer.append(row_of(1, &f1, &first_point)?)?;
    writer.append(row_of(2, &f2, &later)?)?;
    writer.finish(true)?;

    let conn = Connection::open(&final_path)?;
    let callsign: Option<String> = conn.query_row(
        "SELECT callsign FROM aircraft WHERE icao24 = 48879",
        (),
        |row| row.get(0),
    )?;
    assert_eq!(callsign, None);
    Ok(())
}

#[test]
fn tag_counts_include_recovered_and_exclude_quarantined() -> TestResult {
    let dir = Scratch::new("tags")?;
    let final_path = dir.file("index.duckdb");
    let f0 = frame(0);
    let f1 = frame(1);
    let f2 = frame(2);
    let f3 = frame(3);
    let f4 = frame(4);
    let point = record(
        &f0,
        HealthStatus::Ok,
        Some(1.0),
        json!({"I080": {"raw": 0x0000AA_u32}, "I131": {"LAT": {"value": 3.0}, "LON": {"value": 4.0}}, "I070": {"MODE3A": {"value": "7700"}}}),
    );
    let recovered_tag = record(
        &f1,
        HealthStatus::Recovered,
        Some(2.0),
        json!({"I080": {"raw": 0x0000AA_u32}, "I070": {"MODE3A": {"value": "7700"}}}),
    );
    let quarantined_tag = record(
        &f2,
        HealthStatus::Quarantined,
        Some(3.0),
        json!({"I080": {"raw": 0x0000AA_u32}, "I070": {"MODE3A": {"value": "7500"}}}),
    );
    let unlisted_tag = record(
        &f3,
        HealthStatus::Ok,
        Some(4.0),
        json!({"I070": {"MODE3A": {"value": "7600"}}}),
    );
    let unlisted_quarantined = record(
        &f4,
        HealthStatus::Quarantined,
        Some(5.0),
        json!({"I070": {"MODE3A": {"value": "7600"}}}),
    );
    let mut writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    let rows = [
        (&f0, &point),
        (&f1, &recovered_tag),
        (&f2, &quarantined_tag),
        (&f3, &unlisted_tag),
        (&f4, &unlisted_quarantined),
    ];
    for (seq, (frame, env)) in rows.iter().enumerate() {
        writer.append(row_of(u64::try_from(seq)?, frame, env)?)?;
    }
    writer.finish(true)?;

    let conn = Connection::open(&final_path)?;
    let (s7500, s7600, s7700): (u64, u64, u64) = conn.query_row(
        "SELECT squawk_7500, squawk_7600, squawk_7700 FROM aircraft WHERE icao24 = 170",
        (),
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!((s7500, s7600, s7700), (0, 0, 2));
    let unlisted: u64 =
        conn.query_row("SELECT tag_records_unlisted FROM tag_summary", (), |row| {
            row.get(0)
        })?;
    assert_eq!(unlisted, 1);
    Ok(())
}

#[test]
fn leftover_partial_is_replaced_and_existing_final_is_refused() -> TestResult {
    let dir = Scratch::new("exists")?;
    let final_path = dir.file("index.duckdb");
    let [partial, wal] = partial_paths(&final_path);
    fs::write(&partial, b"not a database")?;
    fs::write(&wal, b"junk")?;

    let writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    writer.finish(true)?;
    assert!(final_path.exists());
    assert!(!partial.exists());

    assert!(matches!(
        IndexWriter::create(&final_path, SOURCE, 0, "rev-1"),
        Err(IndexError::Exists { .. })
    ));
    Ok(())
}

#[test]
fn block_fault_gives_no_row() -> TestResult {
    let f0 = frame(0);
    let env = block_fault(&f0);
    assert_eq!(IndexRow::from_envelope(0, &f0, &env), None);
    Ok(())
}

#[test]
fn i131_is_preferred_over_i130() -> TestResult {
    let f0 = frame(0);
    let env = record(
        &f0,
        HealthStatus::Ok,
        None,
        json!({
            "I131": {"LAT": {"value": 51.5}, "LON": {"value": -0.25}},
            "I130": {"LAT": {"value": 10.0}, "LON": {"value": 20.0}},
        }),
    );
    let row = row_of(0, &f0, &env)?;
    assert_eq!((row.lat, row.lon), (Some(51.5), Some(-0.25)));
    Ok(())
}

#[test]
fn icao24_above_24_bits_gives_none() -> TestResult {
    let f0 = frame(0);
    let env = record(
        &f0,
        HealthStatus::Ok,
        None,
        json!({"I080": {"raw": 0x0100_0000_u32}}),
    );
    let row = row_of(0, &f0, &env)?;
    assert_eq!(row.icao24, None);
    Ok(())
}

#[test]
fn rows_past_one_batch_are_all_written() -> TestResult {
    let dir = Scratch::new("batch")?;
    let final_path = dir.file("index.duckdb");
    let f0 = frame(0);
    let env = record(
        &f0,
        HealthStatus::Ok,
        Some(1.0),
        json!({"I080": {"raw": 1_u32}, "I131": {"LAT": {"value": 1.0}, "LON": {"value": 2.0}}}),
    );
    // One full batch of 122,880 rows and one row in the second batch.
    let total: u64 = 122_881;
    let mut writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    for seq in 0..total {
        writer.append(row_of(seq, &f0, &env)?)?;
    }
    let out = writer.finish(true)?;
    assert_eq!(out.rows, total);
    assert_eq!(out.aircraft, 1);

    let conn = Connection::open(&final_path)?;
    let (count, last): (u64, u64) = conn.query_row(
        "SELECT count(*)::UBIGINT, max(seq) FROM records",
        (),
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(count, total);
    assert_eq!(last, total.saturating_sub(1));
    Ok(())
}

#[test]
fn varied_rows_across_two_batches_round_trip() -> TestResult {
    let dir = Scratch::new("varied")?;
    let final_path = dir.file("index.duckdb");
    // One full batch of 122,880 rows and one row in the second batch.
    let total: u64 = 122_881;
    let expected: Vec<IndexRow> = (0..total)
        .map(|i| IndexRow {
            seq: i,
            frame_index: i,
            block_index: 0,
            record_index: 0,
            frame_file_offset: 24,
            pcap_ts_ns: 1_700_000_000_000_000_000,
            status: HealthCode::Ok,
            category: Some(21),
            sac: Some(7),
            sic: Some(3),
            tod_s: Some(1.5),
            icao24: Some(0xABCDEF),
            callsign: if i % 2 == 0 {
                Some(format!("CS{i}"))
            } else {
                None
            },
            squawk: if i % 7 == 0 {
                Some("7700".to_string())
            } else {
                None
            },
            lat: if i % 2 == 0 { Some(51.5) } else { None },
            lon: if i % 2 == 0 { Some(-0.25) } else { None },
            alt_ft: if i % 2 == 0 { Some(350.0) } else { None },
        })
        .collect();

    let mut writer = IndexWriter::create(&final_path, SOURCE, 0, "rev-1")?;
    for row in expected.clone() {
        writer.append(row)?;
    }
    let out = writer.finish(true)?;
    assert_eq!(out.rows, total);

    let read = read_rows(&final_path)?;
    assert_eq!(read.len(), expected.len());
    assert_eq!(read.first().map(|row| row.seq), Some(0));
    assert_eq!(
        read.last().map(|row| row.seq),
        Some(total.saturating_sub(1))
    );
    assert_eq!(read, expected);
    Ok(())
}

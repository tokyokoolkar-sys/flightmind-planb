//! Tests for the run folder record index. Each test writes its own `run.json` and
//! `envelopes.ndjson` under the system temp folder. No recording data is used.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flightmind_view::{RawRef, RecordKey, RunIndex, ViewError};
use serde_json::{json, Value};

/// ICAO address 0x8A09F6 as the raw decimal value that the envelope carries in I080.
const ICAO_8A09F6: u64 = 9_046_518;

/// Creates a new, uniquely named folder for one test run.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-view-tests")
        .join(format!("{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Writes `run.json` and `envelopes.ndjson`. Each line gets a newline at its end.
fn write_run(dir: &Path, run_json: &str, lines: &[String]) -> Result<(), Box<dyn Error>> {
    fs::write(dir.join("run.json"), run_json)?;
    let mut body = lines.join("\n");
    if !lines.is_empty() {
        body.push('\n');
    }
    fs::write(dir.join("envelopes.ndjson"), body)?;
    Ok(())
}

/// Builds a keyed envelope with the given health status and ASTERIX items.
fn keyed(source: &str, frame: u64, block: u32, record: u32, status: &str, items: Value) -> String {
    json!({
        "envelope_version": "1.0.0",
        "provenance": {
            "source_file": source,
            "frame_index": frame,
            "block_index_in_frame": block,
            "record_index_in_block": record
        },
        "asterix": {
            "category": 21,
            "tod_seconds": 86155.8515625,
            "items": items
        },
        "health": {"status": status, "faults": []},
        "raw_hex": ""
    })
    .to_string()
}

/// Builds a fault-only envelope with no record position.
fn fault_only(source: &str, frame: u64) -> String {
    json!({
        "envelope_version": "1.0.0",
        "provenance": {
            "source_file": source,
            "frame_index": frame,
            "block_index_in_frame": null,
            "record_index_in_block": null
        },
        "health": {"status": "FAULT", "faults": ["F1"]},
        "raw_hex": ""
    })
    .to_string()
}

/// ASTERIX items with an ICAO address (I080) and a WGS-84 position from I130.
fn position_items(icao: u64, lat: f64, lon: f64) -> Value {
    json!({
        "I080": {"raw": icao, "value": null},
        "I130": {
            "LAT": {"raw": 0, "unit": "°", "value": lat},
            "LON": {"raw": 0, "unit": "°", "value": lon}
        }
    })
}

#[test]
fn raw_ref_round_trips() -> Result<(), Box<dyn Error>> {
    let text = "ADSB_COMSOFT_20261001-00.pcap:12.3.4";
    let parsed: RawRef = text.parse()?;
    assert_eq!(parsed.recording, "ADSB_COMSOFT_20261001-00.pcap");
    assert_eq!(
        parsed.key,
        RecordKey {
            frame: 12,
            block: 3,
            record: 4
        }
    );
    assert_eq!(parsed.to_string(), text);

    // The split is on the last ':', so a recording id may contain ':'.
    let windows: RawRef = r"C:\data\a.pcap:1.2.3".parse()?;
    assert_eq!(windows.recording, r"C:\data\a.pcap");
    Ok(())
}

#[test]
fn raw_ref_rejects_malformed_text() {
    let too_long = format!("a:{}.1.1", "1".repeat(600));
    let cases = [
        "",
        "no-colon-here",
        ":1.2.3",
        "a:1.2",
        "a:1.2.3.4",
        "a:x.2.3",
        "a:-1.2.3",
        "a:+1.2.3",
        "a:1..3",
        "a:1.2.3 ",
        "a:18446744073709551616.1.1",
        "a:1.4294967296.1",
        too_long.as_str(),
    ];
    for text in cases {
        assert!(
            matches!(text.parse::<RawRef>(), Err(ViewError::BadRawRef(_))),
            "expected BadRawRef for {text:?}"
        );
    }
}

#[test]
fn missing_envelopes_file_gives_exact_message() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("missing_envelopes")?;
    fs::write(dir.join("run.json"), "{}")?;
    let err = RunIndex::open(&dir).err().ok_or("open should fail")?;
    let expected_path = dir.join("envelopes.ndjson");
    match &err {
        ViewError::MissingFile { path } => assert_eq!(path, &expected_path),
        other => return Err(format!("expected MissingFile, got {other:?}").into()),
    }
    assert_eq!(
        err.to_string(),
        format!(
            "{} not found; run flightmind clean <input> --out <dir> --envelopes <dir>\\envelopes.ndjson",
            expected_path.display()
        )
    );
    Ok(())
}

#[test]
fn fault_only_line_is_skipped() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("fault_only")?;
    let key = RecordKey {
        frame: 1,
        block: 0,
        record: 0,
    };
    let lines = vec![
        fault_only("a.pcap", 0),
        keyed(
            "a.pcap",
            1,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 1.5, 2.5),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let keys: Vec<RecordKey> = index.records().iter().map(|(k, _)| *k).collect();
    assert_eq!(keys, vec![key]);
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    assert_eq!(plane.points.len(), 1);
    Ok(())
}

#[test]
fn duplicate_key_is_counted_and_first_offset_kept() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("duplicate_key")?;
    let first = keyed(
        "a.pcap",
        2,
        0,
        0,
        "OK",
        position_items(ICAO_8A09F6, 10.0, 20.0),
    );
    let lines = vec![
        keyed(
            "a.pcap",
            5,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 30.0, 40.0),
        ),
        first.clone(),
        keyed(
            "a.pcap",
            2,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 99.0, 99.0),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    assert_eq!(index.duplicate_refs, 1);
    assert_eq!(index.records().len(), 2);
    let key = RecordKey {
        frame: 2,
        block: 0,
        record: 0,
    };
    let first_offset = u64::try_from(lines[0].len() + 1)?;
    assert_eq!(index.offset_of(key), Some(first_offset));
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    let point = plane
        .points
        .iter()
        .find(|p| p.key == key)
        .ok_or("point for key missing")?;
    assert_eq!(point.lat, 10.0);
    assert_eq!(plane.points.len(), 2);
    Ok(())
}

#[test]
fn two_source_files_give_mixed_recordings() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("mixed")?;
    let lines = vec![
        keyed("a.pcap", 0, 0, 0, "OK", json!({})),
        keyed("b.pcap", 1, 0, 0, "OK", json!({})),
    ];
    write_run(&dir, "{}", &lines)?;
    let err = RunIndex::open(&dir).err().ok_or("open should fail")?;
    assert!(
        matches!(err, ViewError::MixedRecordings),
        "expected MixedRecordings, got {err:?}"
    );
    Ok(())
}

#[test]
fn i131_is_preferred_over_i130() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("i131_preferred")?;
    let mut items = position_items(ICAO_8A09F6, 1.0, 2.0);
    items["I131"] = json!({
        "LAT": {"raw": 0, "unit": "°", "value": 3.5},
        "LON": {"raw": 0, "unit": "°", "value": 4.5}
    });
    write_run(&dir, "{}", &[keyed("a.pcap", 0, 0, 0, "OK", items)])?;
    let index = RunIndex::open(&dir)?;
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    let point = plane.points.first().ok_or("no point")?;
    assert_eq!(point.lat, 3.5);
    assert_eq!(point.lon, 4.5);
    Ok(())
}

#[test]
fn non_ok_line_is_not_tracked_but_reads_back() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("non_ok")?;
    let line = keyed(
        "a.pcap",
        0,
        0,
        0,
        "RECOVERED",
        position_items(ICAO_8A09F6, 1.0, 2.0),
    );
    write_run(&dir, "{}", std::slice::from_ref(&line))?;
    let index = RunIndex::open(&dir)?;
    assert!(index.aircraft("8a09f6").is_none());
    assert!(index.aircraft.is_empty());
    assert_eq!(index.records().len(), 1);
    assert_eq!(index.ok_records, 0);
    let key = RecordKey {
        frame: 0,
        block: 0,
        record: 0,
    };
    let value = index.read_line(key)?.ok_or("line not readable")?;
    assert_eq!(
        value.pointer("/health/status").and_then(Value::as_str),
        Some("RECOVERED")
    );
    Ok(())
}

#[test]
fn empty_envelopes_file_gives_nothing() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("empty")?;
    write_run(&dir, "{}", &[])?;
    let index = RunIndex::open(&dir)?;
    assert!(index.aircraft.is_empty());
    assert!(index.records().is_empty());
    assert_eq!(index.ok_records, 0);
    assert_eq!(index.duplicate_refs, 0);
    Ok(())
}

#[test]
fn read_line_returns_the_line_parsed_as_json() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("read_line")?;
    let lines = vec![
        keyed(
            "a.pcap",
            0,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 1.0, 2.0),
        ),
        keyed(
            "a.pcap",
            1,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 3.0, 4.0),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let key = RecordKey {
        frame: 1,
        block: 0,
        record: 0,
    };
    let read = index.read_line(key)?.ok_or("key should be indexed")?;
    let expected: Value = serde_json::from_str(&lines[1])?;
    assert_eq!(read, expected);
    let unknown = RecordKey {
        frame: 99,
        block: 0,
        record: 0,
    };
    assert!(index.read_line(unknown)?.is_none());
    Ok(())
}

#[test]
fn budget_frame_is_read_when_present() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("budget_present")?;
    write_run(
        &dir,
        r#"{"envelopes_output":{"budget_reached_at_frame":777}}"#,
        &[],
    )?;
    assert_eq!(RunIndex::open(&dir)?.budget_reached_at_frame, Some(777));
    Ok(())
}

#[test]
fn budget_frame_is_none_when_absent() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("budget_absent")?;
    write_run(&dir, "{}", &[])?;
    assert_eq!(RunIndex::open(&dir)?.budget_reached_at_frame, None);
    Ok(())
}

#[test]
fn callsign_is_trimmed_and_empty_values_are_ignored() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("callsign")?;
    let mut first = position_items(ICAO_8A09F6, 1.0, 2.0);
    first["I170"] = json!({"raw": 0, "value": "MYU935  "});
    let mut second = position_items(ICAO_8A09F6, 1.1, 2.1);
    second["I170"] = json!({"raw": 0, "value": "   "});
    let lines = vec![
        keyed("a.pcap", 0, 0, 0, "OK", first),
        keyed("a.pcap", 1, 0, 0, "OK", second),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    assert_eq!(plane.callsign.as_deref(), Some("MYU935"));
    Ok(())
}

#[test]
fn altitude_is_flight_level_times_one_hundred() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("altitude")?;
    let mut items = position_items(ICAO_8A09F6, 1.0, 2.0);
    items["I145"] = json!({"raw": 1278, "unit": "FL", "value": 319.5});
    items["I070"] = json!({"MODE3A": {"raw": 72, "value": "0110"}});
    write_run(&dir, "{}", &[keyed("a.pcap", 0, 0, 0, "OK", items)])?;
    let index = RunIndex::open(&dir)?;
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    let point = plane.points.first().ok_or("no point")?;
    assert_eq!(point.alt_ft, Some(31950.0));
    assert_eq!(point.squawk.as_deref(), Some("0110"));
    assert_eq!(point.tod_s, Some(86155.8515625));
    Ok(())
}

#[test]
fn points_and_aircraft_are_ordered() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("ordering")?;
    // Aircraft 000002 has two points, written in reverse order. 000001 and 000003 have one each.
    let lines = vec![
        keyed("a.pcap", 9, 0, 0, "OK", position_items(2, 1.0, 1.0)),
        keyed("a.pcap", 1, 0, 0, "OK", position_items(1, 1.0, 1.0)),
        keyed("a.pcap", 4, 0, 0, "OK", position_items(3, 1.0, 1.0)),
        keyed("a.pcap", 3, 0, 0, "OK", position_items(2, 1.0, 1.0)),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let order: Vec<&str> = index.aircraft.iter().map(|a| a.icao24.as_str()).collect();
    assert_eq!(order, vec!["000002", "000001", "000003"]);
    let first = index.aircraft.first().ok_or("no aircraft")?;
    let frames: Vec<u64> = first.points.iter().map(|p| p.key.frame).collect();
    assert_eq!(frames, vec![3, 9]);
    let keys: Vec<u64> = index.records().iter().map(|(k, _)| k.frame).collect();
    assert_eq!(keys, vec![1, 3, 4, 9]);
    Ok(())
}

#[test]
#[ignore = "needs FLIGHTMIND_VIEW_RUN set to a run folder"]
fn real_run_opens() -> Result<(), Box<dyn Error>> {
    let run = std::env::var("FLIGHTMIND_VIEW_RUN")?;
    let index = RunIndex::open(Path::new(&run))?;
    assert!(index.ok_records > 0);
    assert!(!index.aircraft.is_empty());
    eprintln!(
        "aircraft: {} ok_records: {}",
        index.aircraft.len(),
        index.ok_records
    );
    Ok(())
}

//! Tests for the HTTP-free session: the failures of the track and record reads, the question path
//! without a key, and the question limiter. No HTTP is involved.
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flightmind_view::claude::ClaudeClient;
use flightmind_view::index::RunIndex;
use flightmind_view::session::{AskLimiter, Session};
use serde_json::json;

/// ICAO 24-bit address 8A09F6 as the decimal raw value of I080.
const ICAO_8A09F6: u64 = 9_046_518;

/// Creates a new, uniquely named folder for one test.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-view-tests")
        .join(format!("session-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Writes `run.json` and `envelopes.ndjson` with two keyed OK records of one aircraft.
fn write_fixture(dir: &Path) -> Result<(), Box<dyn Error>> {
    let lines = [
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 50.0, 8.0),
        ),
        keyed(
            "run.pcap",
            2,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 50.1, 8.1),
        ),
    ];
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(dir.join("run.json"), "{}")?;
    fs::write(dir.join("envelopes.ndjson"), body)?;
    Ok(())
}

/// Builds a keyed envelope with the given health status and ASTERIX items.
fn keyed(
    source: &str,
    frame: u64,
    block: u32,
    record: u32,
    status: &str,
    items: serde_json::Value,
) -> String {
    json!({
        "envelope_version": "1.0.0",
        "provenance": {
            "source_file": source,
            "frame_index": frame,
            "block_index_in_frame": block,
            "record_index_in_block": record
        },
        "asterix": {"category": 21, "tod_seconds": 86155.8515625, "items": items},
        "health": {"status": status, "faults": []},
        "raw_hex": ""
    })
    .to_string()
}

/// ASTERIX items with an ICAO address (I080) and a position from I130.
fn position_items(icao: u64, lat: f64, lon: f64) -> serde_json::Value {
    json!({
        "I080": {"raw": icao, "value": null},
        "I130": {
            "LAT": {"raw": 0, "unit": "°", "value": lat},
            "LON": {"raw": 0, "unit": "°", "value": lon}
        }
    })
}

/// A session over the fixture run in a new folder, with no API key.
fn session_without_key() -> Result<Session, Box<dyn Error>> {
    let dir = fresh_dir("nokey")?;
    write_fixture(&dir)?;
    let index = RunIndex::open(&dir)?;
    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    Ok(Session::new(index, None, client))
}

#[test]
fn track_of_unknown_aircraft_is_404_with_text() -> Result<(), Box<dyn Error>> {
    let session = session_without_key()?;
    let Err(failure) = session.track("ffffff") else {
        return Err("the track of an unknown aircraft should fail".into());
    };
    assert_eq!(failure.status, 404);
    assert_eq!(failure.message, "no such aircraft in this run");
    Ok(())
}

#[test]
fn record_in_bad_form_is_400() -> Result<(), Box<dyn Error>> {
    let session = session_without_key()?;
    let Err(failure) = session.record("run.pcap:nonsense") else {
        return Err("a malformed raw_ref should fail".into());
    };
    assert_eq!(failure.status, 400);
    Ok(())
}

#[test]
fn record_of_other_recording_is_404() -> Result<(), Box<dyn Error>> {
    let session = session_without_key()?;
    let Err(failure) = session.record("other.pcap:1.0.0") else {
        return Err("a record of another recording should fail".into());
    };
    assert_eq!(failure.status, 404);
    Ok(())
}

#[test]
fn ask_without_key_returns_error_answer_and_takes_no_slot() -> Result<(), Box<dyn Error>> {
    let session = session_without_key()?;
    let limiter = AskLimiter::new();
    let mut log: Vec<u8> = Vec::new();
    let Ok(value) = session.ask(&limiter, "any go-arounds?", None, &mut log) else {
        return Err("ask without a key should return Ok".into());
    };
    assert_eq!(value["status"], "error");
    assert_eq!(value["error"], "ANTHROPIC_API_KEY is not set");
    for n in 1..=5 {
        assert!(limiter.take_slot(), "slot {n} should be free");
    }
    Ok(())
}

#[test]
fn limiter_refuses_the_sixth_slot_in_a_window() -> Result<(), Box<dyn Error>> {
    let limiter = AskLimiter::new();
    for n in 1..=5 {
        assert!(limiter.take_slot(), "slot {n}");
    }
    assert!(!limiter.take_slot(), "the sixth slot should be refused");
    Ok(())
}

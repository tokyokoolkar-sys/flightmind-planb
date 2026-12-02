//! Tests for the desktop state: the errors when no run is open, opening a run from a folder, a
//! failed open keeping the previous run, the one-at-a-time open, and the key never appearing in a
//! reply. The fixture is the same kind of run folder the view's server tests use.
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flightmind_desktop::Desktop;
use flightmind_view::claude::{ApiKey, ClaudeClient};
use flightmind_view::session::Failure;
use serde_json::{json, Value};
use std::time::Duration;

/// A key that must never appear in any reply.
const SENTINEL_KEY: &str = "sk-test-SENTINEL-7f3a";

/// ICAO 24-bit address 8A09F6 as the decimal raw value of I080.
const ICAO_8A09F6: u64 = 9_046_518;

/// Creates a new, uniquely named folder for one test.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-desktop-tests")
        .join(format!("state-{name}-{}-{nanos}", std::process::id()));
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
fn keyed(source: &str, frame: u64, block: u32, record: u32, status: &str, items: Value) -> String {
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
fn position_items(icao: u64, lat: f64, lon: f64) -> Value {
    json!({
        "I080": {"raw": icao, "value": null},
        "I130": {
            "LAT": {"raw": 0, "unit": "°", "value": lat},
            "LON": {"raw": 0, "unit": "°", "value": lon}
        }
    })
}

/// Turns a command failure into a test error, keeping its message.
fn ok<T>(result: Result<T, Failure>) -> Result<T, Box<dyn Error>> {
    result.map_err(|failure| failure.message.into())
}

/// A client that would fail if it were ever called. These tests never ask a question.
fn unused_client() -> ClaudeClient {
    ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(1))
}

#[test]
fn data_commands_without_a_run_are_409() -> Result<(), Box<dyn Error>> {
    let desktop = Desktop::new(None);
    let failures = [
        desktop.run_summary().err(),
        desktop.aircraft().err(),
        desktop.track("8a09f6").err(),
        desktop.record("run.pcap:1.0.0").err(),
        desktop.ask("q", None, &mut Vec::new()).err(),
    ];
    for failure in failures {
        let failure = failure.ok_or("a command with no run open returned Ok")?;
        assert_eq!(failure.status, 409);
        assert_eq!(failure.message, "no run is open; choose a run folder");
    }
    Ok(())
}

#[test]
fn startup_dir_opens_and_later_calls_return_the_same_summary() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("startup")?;
    write_fixture(&dir)?;
    let desktop = Desktop::new(Some(dir));

    let first = ok(desktop.current_or_startup_run())?.ok_or("the startup folder was not opened")?;
    let second = ok(desktop.current_or_startup_run())?.ok_or("the open run was not returned")?;
    assert_eq!(first, second);
    assert_eq!(first["ok_records"], 2);
    assert_eq!(first["recording"], "run.pcap");
    Ok(())
}

#[test]
fn no_startup_dir_returns_none() -> Result<(), Box<dyn Error>> {
    let desktop = Desktop::new(None);
    assert!(ok(desktop.current_or_startup_run())?.is_none());
    Ok(())
}

#[test]
fn bad_folder_is_422_and_keeps_the_previous_run() -> Result<(), Box<dyn Error>> {
    let good = fresh_dir("good")?;
    write_fixture(&good)?;
    let empty = fresh_dir("empty")?;
    let desktop = Desktop::new(None);
    ok(desktop.open_dir_with(&good, None, unused_client()))?;

    let failure = desktop
        .open_dir_with(&empty, None, unused_client())
        .err()
        .ok_or("an empty folder opened")?;
    assert_eq!(failure.status, 422);
    let summary = ok(desktop.run_summary())?;
    assert_eq!(
        summary["recording"], "run.pcap",
        "the previous run was lost"
    );
    Ok(())
}

#[test]
fn open_while_opening_is_409_and_works_after_the_guard_drops() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("opening")?;
    write_fixture(&dir)?;
    let desktop = Desktop::new(None);

    let guard = ok(desktop.begin_opening())?;
    let failure = desktop
        .open_dir_with(&dir, None, unused_client())
        .err()
        .ok_or("an open during another open succeeded")?;
    assert_eq!(failure.status, 409);
    drop(guard);

    let summary = ok(desktop.open_dir_with(&dir, None, unused_client()))?;
    assert_eq!(summary["ok_records"], 2);
    Ok(())
}

#[test]
fn the_key_never_appears_in_any_reply() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("key")?;
    write_fixture(&dir)?;
    let desktop = Desktop::new(None);
    let key = ApiKey::for_tests(SENTINEL_KEY);
    let summary = ok(desktop.open_dir_with(&dir, Some(key), unused_client()))?;

    let mut texts = vec![
        summary.to_string(),
        ok(desktop.aircraft())?.to_string(),
        ok(desktop.track("8a09f6"))?.to_string(),
        ok(desktop.record("run.pcap:1.0.0"))?.to_string(),
    ];
    let asked = desktop.ask("", None, &mut Vec::new());
    texts.push(match asked {
        Ok(value) => value.to_string(),
        Err(failure) => failure.message,
    });
    for text in texts {
        assert!(
            !text.contains("SENTINEL"),
            "the key reached a reply: {text}"
        );
    }
    assert_eq!(summary["key_present"], true);
    Ok(())
}

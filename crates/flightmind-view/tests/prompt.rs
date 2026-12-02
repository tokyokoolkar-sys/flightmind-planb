//! Tests for the model context builder. Each test writes its own `run.json` and
//! `envelopes.ndjson` under the system temp folder. No recording data is used.
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flightmind_view::prompt::{build_context, MAX_PROMPT_CHARS};
use flightmind_view::RunIndex;
use serde_json::json;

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
fn write_run(dir: &Path, lines: &[String]) -> Result<(), Box<dyn Error>> {
    fs::write(dir.join("run.json"), "{}")?;
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(dir.join("envelopes.ndjson"), body)?;
    Ok(())
}

/// One OK category 21 envelope with one position for aircraft `icao` at record (frame, 0, 0).
/// `alt_ft` goes in as flight level I145, and `squawk` as Mode 3/A code I070.
fn point_line(
    source: &str,
    frame: u64,
    icao: u64,
    tod_s: f64,
    alt_ft: Option<f64>,
    squawk: Option<&str>,
) -> String {
    let lat = 50.0 + frame as f64 * 0.001;
    let mut items = json!({
        "I080": {"raw": icao, "value": null},
        "I130": {"LAT": {"value": lat}, "LON": {"value": 8.0}},
        "I170": {"value": "ABC123  "}
    });
    if let Some(obj) = items.as_object_mut() {
        if let Some(alt) = alt_ft {
            obj.insert("I145".to_owned(), json!({"value": alt / 100.0}));
        }
        if let Some(code) = squawk {
            obj.insert("I070".to_owned(), json!({"MODE3A": {"value": code}}));
        }
    }
    json!({
        "envelope_version": "1.0.0",
        "provenance": {
            "source_file": source,
            "frame_index": frame,
            "block_index_in_frame": 0,
            "record_index_in_block": 0
        },
        "asterix": {"category": 21, "tod_seconds": tod_s, "items": items},
        "health": {"status": "OK", "faults": []},
        "raw_hex": ""
    })
    .to_string()
}

/// Lists every raw_ref written in `text`. A ref starts with `run.pcap:` and ends at a space,
/// a comma or an `@`.
fn refs_in(text: &str) -> BTreeSet<String> {
    text.split(|c: char| c.is_whitespace() || c == ',' || c == '@')
        .filter(|token| token.starts_with("run.pcap:"))
        .map(str::to_owned)
        .collect()
}

/// Three aircraft with squawks. Aircraft 000010 has three points, 000020 has one, and 000030
/// has two, one with no altitude.
fn three_aircraft_lines(source: &str) -> Vec<String> {
    vec![
        point_line(source, 1, 0x10, 100.0, Some(1000.0), None),
        point_line(source, 2, 0x10, 101.0, Some(5000.0), Some("7700")),
        point_line(source, 3, 0x10, 102.0, Some(900.0), Some("7600")),
        point_line(source, 4, 0x20, 103.0, Some(2000.0), None),
        point_line(source, 5, 0x30, 104.0, None, Some("7500")),
        point_line(source, 6, 0x30, 105.0, Some(3000.0), Some("7700")),
    ]
}

#[test]
fn long_track_is_thinned_and_keeps_extremes() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("thin")?;
    let icao = 0xAB_CDEF_u64;
    let mut lines = Vec::new();
    for frame in 0..1000u64 {
        let alt = match frame {
            500 => 1000.0,
            700 => 40_000.0,
            other => 10_000.0 + (other % 500) as f64 * 10.0,
        };
        lines.push(point_line(
            "run.pcap",
            frame,
            icao,
            3600.0 + frame as f64,
            Some(alt),
            None,
        ));
    }
    write_run(&dir, &lines)?;
    let index = RunIndex::open(&dir)?;
    let context = build_context(&index, Some("abcdef"));

    let track: Vec<&str> = context
        .text
        .lines()
        .skip_while(|line| !line.starts_with("TRACK "))
        .collect();
    let header = track.first().ok_or("no TRACK header")?;
    assert!(header.ends_with("thinned_from=1000"), "header was {header}");
    let points = track.len().saturating_sub(1);
    assert!(points <= 403, "kept {points} points");
    for frame in [0u64, 500, 700, 999] {
        let suffix = format!(" run.pcap:{frame}.0.0");
        assert!(
            track.iter().any(|line| line.ends_with(&suffix)),
            "frame {frame} missing from track"
        );
    }
    // The lowest and highest points are kept with their altitudes.
    assert!(track
        .iter()
        .any(|line| line.contains(" 1000 run.pcap:500.0.0")));
    assert!(track
        .iter()
        .any(|line| line.contains(" 40000 run.pcap:700.0.0")));
    Ok(())
}

#[test]
fn every_ref_in_text_is_cited_and_no_more() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("cited")?;
    write_run(&dir, &three_aircraft_lines("run.pcap"))?;
    let index = RunIndex::open(&dir)?;
    let context = build_context(&index, Some("000010"));
    let in_text = refs_in(&context.text);
    assert!(!in_text.is_empty());
    assert_eq!(in_text, context.cited);
    Ok(())
}

#[test]
fn oversized_context_drops_lines_but_keeps_selected() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("cap")?;
    let total: u64 = 1200;
    let mut lines = Vec::new();
    for i in 0..total {
        lines.push(point_line(
            "run.pcap",
            i,
            0x10_0000 + i,
            3600.0,
            Some(1000.0),
            None,
        ));
    }
    write_run(&dir, &lines)?;
    let index = RunIndex::open(&dir)?;
    let selected = format!("{:06x}", 0x10_0000 + total - 1);
    let context = build_context(&index, Some(&selected));

    assert!(context.text.len() <= MAX_PROMPT_CHARS);
    assert!(context
        .text
        .contains(&format!("SELECTED {selected} ABC123")));
    assert!(context
        .text
        .lines()
        .any(|line| line.starts_with(&format!("AIRCRAFT {selected} "))));
    let shown_line = context
        .text
        .lines()
        .nth(2)
        .ok_or("text has no third line")?;
    assert!(
        shown_line.starts_with("AIRCRAFT_SHOWN "),
        "line was {shown_line}"
    );
    let shown: usize = shown_line
        .split_whitespace()
        .nth(1)
        .ok_or("no count")?
        .parse()?;
    let aircraft_lines = context
        .text
        .lines()
        .filter(|line| line.starts_with("AIRCRAFT "))
        .count();
    assert_eq!(aircraft_lines, shown);
    assert!(shown < usize::try_from(total)?);
    Ok(())
}

#[test]
fn time_of_day_prints_as_hh_mm_ss_sss() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("time")?;
    let lines = vec![point_line(
        "run.pcap",
        1,
        0x10,
        86155.851,
        Some(1000.0),
        None,
    )];
    write_run(&dir, &lines)?;
    let index = RunIndex::open(&dir)?;
    let context = build_context(&index, Some("000010"));
    assert!(context.text.contains("first=23:55:55.851Z"));
    assert!(context
        .text
        .lines()
        .any(|line| line.starts_with("23:55:55.851Z ")));
    Ok(())
}

#[test]
fn unknown_selected_aircraft_prints_none() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("unknown")?;
    write_run(&dir, &three_aircraft_lines("run.pcap"))?;
    let index = RunIndex::open(&dir)?;
    let context = build_context(&index, Some("ffffff"));
    assert!(context.text.lines().any(|line| line == "SELECTED none"));
    assert!(!context.text.lines().any(|line| line.starts_with("TRACK ")));
    Ok(())
}

#[test]
fn same_input_gives_same_text() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("deterministic")?;
    write_run(&dir, &three_aircraft_lines("run.pcap"))?;
    let index = RunIndex::open(&dir)?;
    let first = build_context(&index, Some("000030"));
    let second = build_context(&index, Some("000030"));
    assert_eq!(first, second);
    Ok(())
}

#[test]
fn track_is_halved_when_one_block_is_over_the_cap() -> Result<(), Box<dyn Error>> {
    // A recording name of about 400 bytes makes every track line long. Then 403 lines are over
    // the cap, and the track is halved until it fits.
    let dir = fresh_dir("halved")?;
    let source = format!("{}.pcap", "a".repeat(400));
    let mut lines = Vec::new();
    for frame in 0..1000u64 {
        lines.push(point_line(
            &source,
            frame,
            0x10,
            3600.0,
            Some(1000.0 + frame as f64),
            None,
        ));
    }
    write_run(&dir, &lines)?;
    let index = RunIndex::open(&dir)?;
    let context = build_context(&index, Some("000010"));
    assert!(context.text.len() <= MAX_PROMPT_CHARS);
    assert!(context
        .text
        .lines()
        .any(|line| line.starts_with("TRACK_POINTS_SENT ")));
    let track_header = context
        .text
        .lines()
        .find(|line| line.starts_with("TRACK "))
        .ok_or("no TRACK header")?;
    assert!(track_header.ends_with("thinned_from=1000"));
    Ok(())
}

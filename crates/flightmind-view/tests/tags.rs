//! Tests for the emergency squawk tags (ADR-004): the rule, how tags attach to aircraft, the
//! aircraft list order and the run summary. Each test writes its own `run.json` and
//! `envelopes.ndjson` under the system temp folder. No recording data is used.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flightmind_view::claude::ClaudeClient;
use flightmind_view::detect::{squawk_tag, summarize, AircraftTag, TagKind, TaggedRecord};
use flightmind_view::index::RunIndex;
use flightmind_view::session::Session;
use flightmind_view::RecordKey;
use serde_json::{json, Value};

/// ICAO address 0x8A09F6 as the raw decimal value that the envelope carries in I080.
const ICAO_8A09F6: u64 = 9_046_518;

/// Creates a new, uniquely named folder for one test run.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-view-tests")
        .join(format!("tags-{name}-{}-{nanos}", std::process::id()));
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

/// Adds a Mode 3/A code (I070) to `items`, as a four-digit string in `MODE3A.value`.
fn squawk(mut items: Value, code: &str) -> Value {
    items["I070"] = json!({"MODE3A": {"raw": 0, "value": code}});
    items
}

/// The record key at `frame`, block 0, record 0.
fn key(frame: u64) -> RecordKey {
    RecordKey {
        frame,
        block: 0,
        record: 0,
    }
}

/// A tagged record with the given kind, key and time of day.
fn tagged(kind: TagKind, record: RecordKey, tod_s: Option<f64>) -> TaggedRecord {
    TaggedRecord {
        kind,
        key: record,
        tod_s,
    }
}

/// A session over the run in `dir`, with no API key.
fn session_for(dir: &Path) -> Result<Session, Box<dyn Error>> {
    let index = RunIndex::open(dir)?;
    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    Ok(Session::new(index, None, client))
}

#[test]
fn squawk_7700_on_an_ok_record_tags_its_aircraft() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_7700")?;
    let lines = vec![
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            squawk(position_items(ICAO_8A09F6, 50.0, 8.0), "7700"),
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
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let tags = index.tags_of("8a09f6");
    assert_eq!(tags.len(), 1);
    let tag = tags.first().ok_or("no tag")?;
    assert_eq!(tag.kind, TagKind::Squawk7700);
    assert_eq!(tag.records, 1);
    assert_eq!(tag.first, key(1));
    assert_eq!(tag.last, key(1));
    assert_eq!(tag.first_tod_s, Some(86155.8515625));
    assert_eq!(index.tagged_aircraft(), 1);
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn squawk_record_without_position_tags_an_aircraft_that_has_points() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_no_position")?;
    let lines = vec![
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            squawk(json!({"I080": {"raw": ICAO_8A09F6, "value": null}}), "7700"),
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
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let plane = index.aircraft("8a09f6").ok_or("aircraft missing")?;
    assert_eq!(plane.points.len(), 1);
    let tags = index.tags_of("8a09f6");
    assert_eq!(tags.len(), 1);
    let tag = tags.first().ok_or("no tag")?;
    assert_eq!(tag.records, 1);
    assert_eq!(tag.first, key(1));
    assert_eq!(tag.last, key(1));
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn aircraft_with_only_unpositioned_squawk_lines_is_not_listed_and_counts_as_unlisted(
) -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_only_unpositioned")?;
    let lines = vec![keyed(
        "run.pcap",
        1,
        0,
        0,
        "OK",
        squawk(json!({"I080": {"raw": ICAO_8A09F6, "value": null}}), "7700"),
    )];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    assert!(index.aircraft("8a09f6").is_none());
    assert!(index.aircraft.is_empty());
    assert!(index.tags_of("8a09f6").is_empty());
    assert_eq!(index.tagged_aircraft(), 0);
    assert_eq!(index.tag_records_unlisted, 1);
    Ok(())
}

#[test]
fn squawk_record_without_i080_counts_as_unlisted() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_no_i080")?;
    let items = squawk(
        json!({"I130": {
            "LAT": {"raw": 0, "value": 50.0},
            "LON": {"raw": 0, "value": 8.0}
        }}),
        "7700",
    );
    write_run(&dir, "{}", &[keyed("run.pcap", 1, 0, 0, "OK", items)])?;
    let index = RunIndex::open(&dir)?;
    assert!(index.aircraft.is_empty());
    assert_eq!(index.tagged_aircraft(), 0);
    assert_eq!(index.tag_records_unlisted, 1);
    Ok(())
}

#[test]
fn quarantined_squawk_record_is_not_tagged() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_quarantined")?;
    let items = squawk(position_items(ICAO_8A09F6, 50.0, 8.0), "7700");
    write_run(
        &dir,
        "{}",
        &[keyed("run.pcap", 1, 0, 0, "QUARANTINED", items)],
    )?;
    let index = RunIndex::open(&dir)?;
    assert!(index.tags_of("8a09f6").is_empty());
    assert_eq!(index.tagged_aircraft(), 0);
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn recovered_squawk_record_is_tagged() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_recovered")?;
    let lines = vec![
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
            "RECOVERED",
            squawk(position_items(ICAO_8A09F6, 50.1, 8.1), "7700"),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let tags = index.tags_of("8a09f6");
    assert_eq!(tags.len(), 1);
    let tag = tags.first().ok_or("no tag")?;
    assert_eq!(tag.kind, TagKind::Squawk7700);
    assert_eq!(tag.first, key(2));
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn codes_that_are_not_exactly_7500_7600_7700_are_not_tagged() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("codes_not_tagged")?;
    let codes = ["7701", "0770", "7777", "1200"];
    let lines: Vec<String> = (1_u64..)
        .zip(codes)
        .map(|(frame, code)| {
            keyed(
                "run.pcap",
                frame,
                0,
                0,
                "OK",
                squawk(position_items(ICAO_8A09F6, 50.0, 8.0), code),
            )
        })
        .collect();
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    assert_eq!(index.aircraft("8a09f6").map(|p| p.points.len()), Some(4));
    assert!(index.tags_of("8a09f6").is_empty());
    assert_eq!(index.tagged_aircraft(), 0);
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn duplicate_line_of_a_tagged_record_counts_once() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_duplicate")?;
    let line = keyed(
        "run.pcap",
        1,
        0,
        0,
        "OK",
        squawk(position_items(ICAO_8A09F6, 50.0, 8.0), "7700"),
    );
    write_run(&dir, "{}", &[line.clone(), line])?;
    let index = RunIndex::open(&dir)?;
    assert_eq!(index.duplicate_refs, 1);
    let tags = index.tags_of("8a09f6");
    assert_eq!(tags.len(), 1);
    assert_eq!(tags.first().map(|tag| tag.records), Some(1));
    Ok(())
}

#[test]
fn aircraft_with_7700_then_7600_has_two_tags_in_kind_order() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_two_kinds")?;
    let lines = vec![
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            squawk(position_items(ICAO_8A09F6, 50.0, 8.0), "7700"),
        ),
        keyed(
            "run.pcap",
            2,
            0,
            0,
            "OK",
            squawk(position_items(ICAO_8A09F6, 50.1, 8.1), "7600"),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let index = RunIndex::open(&dir)?;
    let kinds: Vec<TagKind> = index.tags_of("8a09f6").iter().map(|tag| tag.kind).collect();
    assert_eq!(kinds, vec![TagKind::Squawk7600, TagKind::Squawk7700]);
    Ok(())
}

#[test]
fn non_cat021_record_is_not_tagged() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("squawk_cat62")?;
    let mut value: Value = serde_json::from_str(&keyed(
        "run.pcap",
        1,
        0,
        0,
        "OK",
        squawk(position_items(ICAO_8A09F6, 50.0, 8.0), "7700"),
    ))?;
    value["asterix"]["category"] = json!(62);
    write_run(&dir, "{}", &[value.to_string()])?;
    let index = RunIndex::open(&dir)?;
    assert!(index.aircraft.is_empty());
    assert!(index.tags_of("8a09f6").is_empty());
    assert_eq!(index.tagged_aircraft(), 0);
    assert_eq!(index.tag_records_unlisted, 0);
    Ok(())
}

#[test]
fn aircraft_list_puts_tagged_aircraft_first_and_keeps_order_within_groups(
) -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("list_order")?;
    let lines = vec![
        // 000001: one point, tagged 7700.
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            squawk(position_items(1, 50.0, 8.0), "7700"),
        ),
        // 000002: three points, untagged.
        keyed("run.pcap", 2, 0, 0, "OK", position_items(2, 50.0, 8.0)),
        keyed("run.pcap", 3, 0, 0, "OK", position_items(2, 50.0, 8.0)),
        keyed("run.pcap", 4, 0, 0, "OK", position_items(2, 50.0, 8.0)),
        // 000003: two points, untagged.
        keyed("run.pcap", 5, 0, 0, "OK", position_items(3, 50.0, 8.0)),
        keyed("run.pcap", 6, 0, 0, "OK", position_items(3, 50.0, 8.0)),
        // 000004: one point, tagged 7600.
        keyed(
            "run.pcap",
            7,
            0,
            0,
            "OK",
            squawk(position_items(4, 50.0, 8.0), "7600"),
        ),
    ];
    write_run(&dir, "{}", &lines)?;
    let session = session_for(&dir)?;
    let list = session.aircraft_list();
    let entries = list.as_array().ok_or("aircraft list is not an array")?;
    let order: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["icao24"].as_str())
        .collect();
    assert_eq!(order, vec!["000001", "000004", "000002", "000003"]);

    let tagged = entries.first().ok_or("no first entry")?;
    assert_eq!(tagged["tags"].as_array().map(Vec::len), Some(1));
    let tag = &tagged["tags"][0];
    assert_eq!(tag["tag"], "squawk_7700");
    assert_eq!(tag["code"], "7700");
    assert_eq!(tag["label"], "Emergency squawk 7700");
    assert_eq!(tag["meaning"], "general emergency");
    assert_eq!(tag["records"], 1);
    assert_eq!(tag["first_raw_ref"], "run.pcap:1.0.0");
    assert_eq!(tag["last_raw_ref"], "run.pcap:1.0.0");
    assert_eq!(tag["first_tod"], json!(86155.8515625));
    assert_eq!(tag["last_tod"], json!(86155.8515625));

    let second = entries.get(1).ok_or("no second entry")?;
    assert_eq!(second["tags"][0]["tag"], "squawk_7600");
    assert_eq!(second["tags"][0]["first_raw_ref"], "run.pcap:7.0.0");

    for entry in entries.get(2..).ok_or("no untagged entries")? {
        assert_eq!(entry["tags"], json!([]), "untagged entry {entry}");
    }
    Ok(())
}

#[test]
fn run_summary_reports_tagged_aircraft_and_unlisted_records() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("summary")?;
    let lines = vec![
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            squawk(position_items(1, 50.0, 8.0), "7700"),
        ),
        keyed(
            "run.pcap",
            2,
            0,
            0,
            "OK",
            squawk(json!({"I080": {"raw": 2, "value": null}}), "7600"),
        ),
        keyed("run.pcap", 3, 0, 0, "OK", position_items(3, 50.0, 8.0)),
    ];
    write_run(&dir, "{}", &lines)?;
    let session = session_for(&dir)?;
    let summary = session.run_summary();
    assert_eq!(summary["tagged_aircraft"], 1);
    assert_eq!(summary["tag_records_unlisted"], 1);
    assert_eq!(summary["aircraft_count"], 2);
    Ok(())
}

#[test]
fn squawk_tag_accepts_only_the_three_exact_codes() {
    assert_eq!(squawk_tag("7500"), Some(TagKind::Squawk7500));
    assert_eq!(squawk_tag("7600"), Some(TagKind::Squawk7600));
    assert_eq!(squawk_tag("7700"), Some(TagKind::Squawk7700));
    for code in ["7701", "0770", "7777", "1200", " 7700", "7700 ", ""] {
        assert_eq!(squawk_tag(code), None, "code {code:?}");
    }
}

#[test]
fn summarize_of_nothing_is_empty() {
    assert!(summarize(Vec::new()).is_empty());
}

#[test]
fn summarize_of_one_record_gives_one_tag() {
    let out = summarize(vec![tagged(TagKind::Squawk7500, key(4), Some(10.5))]);
    assert_eq!(
        out,
        vec![AircraftTag {
            kind: TagKind::Squawk7500,
            records: 1,
            first: key(4),
            first_tod_s: Some(10.5),
            last: key(4),
            last_tod_s: Some(10.5),
        }]
    );
}

#[test]
fn summarize_sorts_records_and_drops_duplicate_keys() {
    let out = summarize(vec![
        tagged(TagKind::Squawk7700, key(3), Some(30.0)),
        tagged(TagKind::Squawk7600, key(1), Some(10.0)),
        tagged(TagKind::Squawk7700, key(2), Some(20.0)),
        // Same key as the record above. The first one in the input is kept.
        tagged(TagKind::Squawk7700, key(2), Some(99.0)),
    ]);
    assert_eq!(
        out,
        vec![
            AircraftTag {
                kind: TagKind::Squawk7600,
                records: 1,
                first: key(1),
                first_tod_s: Some(10.0),
                last: key(1),
                last_tod_s: Some(10.0),
            },
            AircraftTag {
                kind: TagKind::Squawk7700,
                records: 2,
                first: key(2),
                first_tod_s: Some(20.0),
                last: key(3),
                last_tod_s: Some(30.0),
            },
        ]
    );
}

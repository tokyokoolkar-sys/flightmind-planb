//! Checks that the viewer's `RunIndex` and the DuckDB index (`TrackIndex`) agree on one real
//! recording. The test is ignored by default. It runs only when `FM_PARITY_PCAP` names a pcap.
use std::collections::{BTreeSet, HashSet};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flightmind_core::clean::{run_clean, CleanOptions};
use flightmind_core::index::raw_ref;
use flightmind_core::index::read::{AircraftRow, PageFilter, PointRow, TrackIndex};
use flightmind_view::claude::ClaudeClient;
use flightmind_view::detect::{AircraftTag, TagKind};
use flightmind_view::prompt::Context;
use flightmind_view::session::{Failure, Session};
use flightmind_view::store::{open_run, Backend};
use flightmind_view::{Aircraft, RunIndex, TrackPoint};
use serde_json::{json, Value};

/// Every this many rows of the index are fetched by record in `backends_agree_on_a_recording`.
const ROW_STEP: u64 = 1_000;

/// Most characters of one value shown in a printed difference line.
const SHOWN_CHARS: usize = 200;

/// Most printed difference lines. The count printed after them is the full count.
const PRINTED_DIFFERENCES: usize = 50;

/// Largest absolute difference allowed between two float values in this test.
const FLOAT_TOLERANCE: f64 = 1e-9;
/// Page size for reading every record of the index.
const RECORD_PAGE: u32 = 1_000;
/// Page size for reading one aircraft's track.
const TRACK_PAGE: u32 = 50_000;
/// How many aircraft, from the top of the list, have every track point compared.
const TRACK_COMPARED: usize = 3;

#[test]
#[ignore = "needs FM_PARITY_PCAP"]
fn index_parity_with_the_viewer() -> Result<(), Box<dyn Error>> {
    let Ok(pcap) = std::env::var("FM_PARITY_PCAP") else {
        return Ok(());
    };
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir =
        std::env::temp_dir().join(format!("flightmind-parity-{}-{nanos}", std::process::id()));
    let out = dir.join("out");
    let index_path = dir.join("index.duckdb");
    fs::create_dir_all(&dir)?;

    // RunIndex::open needs run.json and envelopes.ndjson in one folder, so the envelope file is
    // written into the run folder `out`, next to run.json.
    let options = CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        index: Some(index_path.clone()),
        ..Default::default()
    };
    let summary = run_clean(Path::new(&pcap), &out, &options)?;
    assert!(summary.index_output.is_some(), "run_clean wrote no index");

    let view = RunIndex::open(&out)?;
    let index = TrackIndex::open(&index_path)?;
    let rows = index.aircraft()?;

    assert_eq!(
        view.ok_records,
        index.ok_records()?,
        "ok_records: RunIndex vs TrackIndex"
    );
    assert_eq!(
        view.tag_records_unlisted,
        index.tag_records_unlisted()?,
        "tag_records_unlisted: RunIndex vs TrackIndex"
    );
    assert_eq!(
        view.aircraft.len(),
        rows.len(),
        "aircraft count: RunIndex vs TrackIndex"
    );

    // The order the viewer shows: tagged aircraft first, then the index order within each group
    // (session.rs puts tagged aircraft first with a stable partition).
    let mut visible: Vec<&flightmind_view::Aircraft> = view.aircraft.iter().collect();
    visible.sort_by_key(|plane| view.tags_of(&plane.icao24).is_empty());

    let first_difference = visible
        .iter()
        .copied()
        .zip(rows.iter())
        .enumerate()
        .find_map(|(position, (plane, row))| {
            let index_icao24 = hex24(row.icao24);
            (plane.icao24 != index_icao24).then_some((position, plane.icao24.clone(), index_icao24))
        });
    assert_eq!(
        first_difference, None,
        "aircraft order: first position where they differ, as (position, RunIndex icao24, TrackIndex icao24)"
    );

    for (plane, row) in visible.iter().copied().zip(rows.iter()) {
        check_aircraft(&view, plane, row);
    }

    for (plane, row) in visible
        .iter()
        .copied()
        .zip(rows.iter())
        .take(TRACK_COMPARED)
    {
        let track = read_track(&index, row.icao24)?;
        assert_eq!(
            track.len(),
            plane.points.len(),
            "track point count of {}: RunIndex vs TrackIndex",
            plane.icao24
        );
        for (position, (viewer, stored)) in plane.points.iter().zip(track.iter()).enumerate() {
            check_point(&plane.icao24, position, viewer, stored);
        }
    }

    let (records, distinct) = count_records(&index)?;
    assert_eq!(
        records, distinct,
        "records: row count vs distinct (frame_index, block_index, record_index)"
    );

    eprintln!("aircraft={}", view.aircraft.len());
    for plane in &view.aircraft {
        let tags = view.tags_of(&plane.icao24);
        if tags.is_empty() {
            continue;
        }
        eprintln!(
            "{} squawk_7500={} squawk_7600={} squawk_7700={}",
            plane.icao24,
            tag_count(tags, TagKind::Squawk7500),
            tag_count(tags, TagKind::Squawk7600),
            tag_count(tags, TagKind::Squawk7700)
        );
    }

    drop(view);
    drop(index);
    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Formats an ICAO24 as six lowercase hex digits, the same form the viewer uses.
fn hex24(icao24: u32) -> String {
    format!("{icao24:06x}")
}

/// Compares one aircraft from the viewer with its `aircraft` row.
fn check_aircraft(view: &RunIndex, plane: &Aircraft, row: &AircraftRow) {
    let id = &plane.icao24;
    assert_eq!(
        plane.callsign, row.callsign,
        "callsign of {id}: RunIndex vs TrackIndex"
    );
    assert_eq!(
        plane.points.len() as u64,
        row.points,
        "points of {id}: RunIndex vs TrackIndex"
    );
    assert_close(
        &format!("first_tod of {id}"),
        plane.points.first().and_then(|p| p.tod_s),
        row.first_tod,
    );
    assert_close(
        &format!("last_tod of {id}"),
        plane.points.last().and_then(|p| p.tod_s),
        row.last_tod,
    );
    let min_alt = plane
        .points
        .iter()
        .filter_map(|p| p.alt_ft)
        .reduce(f64::min);
    let max_alt = plane
        .points
        .iter()
        .filter_map(|p| p.alt_ft)
        .reduce(f64::max);
    assert_close(&format!("min_alt_ft of {id}"), min_alt, row.min_alt_ft);
    assert_close(&format!("max_alt_ft of {id}"), max_alt, row.max_alt_ft);

    let tags = view.tags_of(id);
    assert_eq!(
        tag_count(tags, TagKind::Squawk7500),
        row.squawk_7500,
        "squawk_7500 records of {id}: RunIndex vs TrackIndex"
    );
    assert_eq!(
        tag_count(tags, TagKind::Squawk7600),
        row.squawk_7600,
        "squawk_7600 records of {id}: RunIndex vs TrackIndex"
    );
    assert_eq!(
        tag_count(tags, TagKind::Squawk7700),
        row.squawk_7700,
        "squawk_7700 records of {id}: RunIndex vs TrackIndex"
    );
}

/// Compares one track point from the viewer with the stored point at the same position.
fn check_point(icao24: &str, position: usize, viewer: &TrackPoint, stored: &PointRow) {
    let what = format!("point {position} of {icao24}");
    assert_eq!(
        (viewer.key.frame, viewer.key.block, viewer.key.record),
        (stored.frame_index, stored.block_index, stored.record_index),
        "{what}: (frame, block, record) RunIndex vs TrackIndex"
    );
    assert_close(&format!("{what} tod_s"), viewer.tod_s, stored.tod_s);
    assert_close(&format!("{what} lat"), Some(viewer.lat), Some(stored.lat));
    assert_close(&format!("{what} lon"), Some(viewer.lon), Some(stored.lon));
    assert_close(&format!("{what} alt_ft"), viewer.alt_ft, stored.alt_ft);
    assert_eq!(
        viewer.squawk, stored.squawk,
        "{what} squawk: RunIndex vs TrackIndex"
    );
}

/// Asserts two optional floats match within `FLOAT_TOLERANCE` (absolute, 1e-9), or are both None.
fn assert_close(what: &str, viewer: Option<f64>, stored: Option<f64>) {
    let same = match (viewer, stored) {
        (None, None) => true,
        (Some(a), Some(b)) => (a - b).abs() <= FLOAT_TOLERANCE,
        _ => false,
    };
    assert!(
        same,
        "{what}: RunIndex {viewer:?} vs TrackIndex {stored:?} (absolute tolerance 1e-9)"
    );
}

/// Returns how many tagged records of one kind the viewer holds for an aircraft.
fn tag_count(tags: &[AircraftTag], kind: TagKind) -> u64 {
    tags.iter()
        .find(|tag| tag.kind == kind)
        .map_or(0, |tag| tag.records)
}

/// Reads every track point of one aircraft from the index, in seq order.
fn read_track(index: &TrackIndex, icao24: u32) -> Result<Vec<PointRow>, Box<dyn Error>> {
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = index.track_page(icao24, after, TRACK_PAGE)?;
        let Some(last) = page.last() else {
            break;
        };
        after = Some(last.seq);
        all.extend(page);
    }
    Ok(all)
}

/// Counts every record in the index, and the distinct (frame, block, record) keys among them.
fn count_records(index: &TrackIndex) -> Result<(usize, usize), Box<dyn Error>> {
    let filter = PageFilter::default();
    let mut total = 0usize;
    let mut keys = HashSet::new();
    let mut after = None;
    loop {
        let page = index.page(&filter, after, RECORD_PAGE)?;
        for row in &page.rows {
            keys.insert((row.frame_index, row.block_index, row.record_index));
            total += 1;
        }
        match page.next_after_seq {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok((total, keys.len()))
}

/// Runs the clean pipeline once with both outputs, opens the run through the envelope backend and
/// through the index backend, and compares every route the viewer serves: the run summary, the
/// aircraft list, each aircraft's track, the records that the tracks and tags cite, every
/// 1,000th index row, and the question context. Every difference is printed. The test fails when
/// there is one. The run folder is kept, and its path is printed.
#[test]
#[ignore = "needs FM_PARITY_PCAP"]
fn backends_agree_on_a_recording() -> Result<(), Box<dyn Error>> {
    let Ok(pcap) = std::env::var("FM_PARITY_PCAP") else {
        return Ok(());
    };
    let recording = Path::new(&pcap);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!(
        "flightmind-backends-{}-{nanos}",
        std::process::id()
    ));
    let out = root.join("clean");
    fs::create_dir_all(&out)?;

    // (a) One clean run writes the envelope file and the index into `out`.
    let options = CleanOptions {
        envelopes: Some(out.join("envelopes.ndjson")),
        index: Some(out.join("index.duckdb")),
        ..Default::default()
    };
    let summary = run_clean(recording, &out, &options)?;
    assert!(summary.index_output.is_some(), "run_clean wrote no index");
    eprintln!("run folder (kept): {}", out.display());

    // (b) The index-only folder has the index and run.json, and no envelope file.
    let index_only = root.join("index-only");
    fs::create_dir_all(&index_only)?;
    fs::copy(out.join("index.duckdb"), index_only.join("index.duckdb"))?;
    fs::copy(out.join("run.json"), index_only.join("run.json"))?;
    assert!(
        !index_only.join("envelopes.ndjson").exists(),
        "the index-only folder must not hold envelopes"
    );

    // Each backend is opened twice: once as a session for the routes, and once as a backend for
    // `Backend::context`, which the session does not expose.
    let envelope = Session::new(RunIndex::open(&out)?, None, parity_client());
    let envelope_context = Backend::from(RunIndex::open(&out)?);
    let indexed = Session::new(open_run(&index_only, None)?, None, parity_client());
    // (c) The recording is linked to the index backend.
    indexed
        .link_recording(recording)
        .map_err(|failure| failure.message)?;
    let indexed_context = open_run(&index_only, Some(recording))?;

    let mut diffs: Vec<String> = Vec::new();

    // (d1) The run summary. No key is excluded. Both backends read the same run.json and the same
    // records, so every key is expected to match.
    diff_json(
        "run_summary",
        "",
        &envelope.run_summary(),
        &indexed.run_summary(),
        &mut diffs,
    );

    // (d2) The aircraft list, in order.
    let env_list = envelope.aircraft_list();
    diff_json(
        "aircraft_list",
        "",
        &env_list,
        &indexed.aircraft_list(),
        &mut diffs,
    );
    let entries: Vec<Value> = env_list.as_array().cloned().unwrap_or_default();
    let icaos: Vec<String> = entries
        .iter()
        .filter_map(|entry| entry["icao24"].as_str().map(str::to_owned))
        .collect();

    // Raw_refs to fetch by record: the first three tracks, the first and last tag of every tagged
    // aircraft, and every 1,000th index row. A set, so each record is fetched once.
    let mut raw_refs: BTreeSet<String> = BTreeSet::new();

    // (d3) The track of every aircraft, every field, with the points and the thinning count.
    for (position, icao) in icaos.iter().enumerate() {
        let env_track = outcome(envelope.track(icao));
        let idx_track = outcome(indexed.track(icao));
        diff_json(
            &format!("track {icao}"),
            "",
            &env_track,
            &idx_track,
            &mut diffs,
        );
        if position < TRACK_COMPARED {
            for point in env_track["points"].as_array().into_iter().flatten() {
                if let Some(text) = point["raw_ref"].as_str() {
                    raw_refs.insert(text.to_owned());
                }
            }
        }
    }
    for entry in &entries {
        for tag in entry["tags"].as_array().into_iter().flatten() {
            for field in ["first_raw_ref", "last_raw_ref"] {
                if let Some(text) = tag[field].as_str() {
                    raw_refs.insert(text.to_owned());
                }
            }
        }
    }

    // Every 1,000th row of the index, counted from row 0 in seq order.
    let index = TrackIndex::open(&index_only.join("index.duckdb"))?;
    let source = index.meta().source_file.clone();
    let filter = PageFilter::default();
    let mut after = None;
    let mut index_rows: u64 = 0;
    loop {
        let page = index.page(&filter, after, RECORD_PAGE)?;
        for row in &page.rows {
            if index_rows.is_multiple_of(ROW_STEP) {
                raw_refs.insert(raw_ref(
                    &source,
                    row.frame_index,
                    row.block_index,
                    row.record_index,
                ));
            }
            index_rows += 1;
        }
        match page.next_after_seq {
            Some(next) => after = Some(next),
            None => break,
        }
    }

    // (d4, e) Each record, from both backends. The JSON text of the reply must be equal, byte for
    // byte. The reply body is `Value::to_string()`, the same text the server sends.
    for raw in &raw_refs {
        let env_value = outcome(envelope.record(raw));
        let idx_value = outcome(indexed.record(raw));
        let env_text = env_value.to_string();
        let idx_text = idx_value.to_string();
        if env_text != idx_text {
            let at = env_text
                .bytes()
                .zip(idx_text.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| env_text.len().min(idx_text.len()));
            diffs.push(format!(
                "route=record {raw} field=json-text first differing byte {at} envelope={} index={}",
                cut(env_text.get(at..).unwrap_or("")),
                cut(idx_text.get(at..).unwrap_or("")),
            ));
        }
        diff_json(
            &format!("record {raw}"),
            "",
            &env_value,
            &idx_value,
            &mut diffs,
        );
    }

    // (d5) The question context, for no aircraft, the first aircraft and the first tagged aircraft.
    let mut contexts: Vec<(String, Option<String>)> = vec![("context None".to_owned(), None)];
    if let Some(first) = icaos.first() {
        contexts.push((format!("context {first}"), Some(first.clone())));
    }
    let first_tagged = entries
        .iter()
        .find(|entry| is_tagged(entry))
        .and_then(|entry| entry["icao24"].as_str().map(str::to_owned));
    match first_tagged {
        Some(icao) => contexts.push((format!("context {icao} (tagged)"), Some(icao))),
        None => {
            eprintln!("context of a tagged aircraft: none, this recording has no tagged aircraft")
        }
    }
    for (route, selected) in &contexts {
        let env_context = context_outcome(envelope_context.context(selected.as_deref()));
        let idx_context = context_outcome(indexed_context.context(selected.as_deref()));
        diff_context(route, &env_context, &idx_context, &mut diffs);
    }

    eprintln!(
        "index_rows={index_rows} records_checked={} tagged_aircraft={}",
        raw_refs.len(),
        entries.iter().filter(|entry| is_tagged(entry)).count()
    );
    for line in diffs.iter().take(PRINTED_DIFFERENCES) {
        eprintln!("{line}");
    }
    eprintln!("aircraft={} differences={}", icaos.len(), diffs.len());
    assert!(
        diffs.is_empty(),
        "{} differences between the envelope and index backends; see the printed lines",
        diffs.len()
    );
    Ok(())
}

/// The client for the parity checks. No question is asked, so no request leaves the machine.
fn parity_client() -> ClaudeClient {
    ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5))
}

/// The value of a route reply. A failure becomes an object with its status and message, so that a
/// route that fails on one backend only is a difference like any other.
fn outcome(result: Result<Value, Failure>) -> Value {
    match result {
        Ok(value) => value,
        Err(failure) => json!({
            "error_status": failure.status,
            "error_message": failure.message,
        }),
    }
}

/// True when an entry of the aircraft list has at least one tag.
fn is_tagged(entry: &Value) -> bool {
    entry["tags"]
        .as_array()
        .is_some_and(|tags| !tags.is_empty())
}

/// The context, or the failure text.
fn context_outcome(result: Result<Context, Failure>) -> Result<Context, String> {
    result.map_err(|failure| format!("{} {}", failure.status, failure.message))
}

/// Walks two JSON values and adds one line to `out` for each place where they differ. The line
/// names the route and the field path, such as `points[12].lat`, and shows both values.
fn diff_json(route: &str, field: &str, envelope: &Value, index: &Value, out: &mut Vec<String>) {
    match (envelope, index) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for key in keys {
                let path = if field.is_empty() {
                    key.to_string()
                } else {
                    format!("{field}.{key}")
                };
                match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => diff_json(route, &path, x, y, out),
                    (x, y) => out.push(difference(route, &path, x, y)),
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                out.push(format!(
                    "route={route} field={field}.length envelope={} index={}",
                    a.len(),
                    b.len()
                ));
            }
            for (position, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                diff_json(route, &format!("{field}[{position}]"), x, y, out);
            }
        }
        _ => {
            if envelope != index {
                out.push(difference(route, field, Some(envelope), Some(index)));
            }
        }
    }
}

/// Adds the differences between two contexts to `out`: each line that differs, the lines the
/// texts do not share, and the raw_refs that only one side cites. A context that fails on one
/// side is a difference.
fn diff_context(
    route: &str,
    envelope: &Result<Context, String>,
    index: &Result<Context, String>,
    out: &mut Vec<String>,
) {
    let (env, idx) = match (envelope, index) {
        (Ok(env), Ok(idx)) => (env, idx),
        (env, idx) => {
            out.push(format!(
                "route={route} field=context envelope={} index={}",
                cut(&format!("{env:?}")),
                cut(&format!("{idx:?}"))
            ));
            return;
        }
    };
    let env_lines: Vec<&str> = env.text.lines().collect();
    let idx_lines: Vec<&str> = idx.text.lines().collect();
    if env_lines.len() != idx_lines.len() {
        out.push(format!(
            "route={route} field=lines envelope={} index={}",
            env_lines.len(),
            idx_lines.len()
        ));
    }
    for (position, (x, y)) in env_lines.iter().zip(idx_lines.iter()).enumerate() {
        if x != y {
            out.push(format!(
                "route={route} field=line {} envelope={} index={}",
                position + 1,
                cut(x),
                cut(y)
            ));
        }
    }
    for raw in env.cited.difference(&idx.cited) {
        out.push(format!("route={route} field=cited envelope-only={raw}"));
    }
    for raw in idx.cited.difference(&env.cited) {
        out.push(format!("route={route} field=cited index-only={raw}"));
    }
}

/// One difference line: the route, the field path and both values.
fn difference(route: &str, field: &str, envelope: Option<&Value>, index: Option<&Value>) -> String {
    format!(
        "route={route} field={field} envelope={} index={}",
        shown(envelope),
        shown(index)
    )
}

/// A value as text for a difference line, or `<missing>`.
fn shown(value: Option<&Value>) -> String {
    match value {
        None => "<missing>".to_owned(),
        Some(value) => cut(&value.to_string()),
    }
}

/// The first `SHOWN_CHARS` characters of `text`, with `...` when it is longer.
fn cut(text: &str) -> String {
    match text.char_indices().nth(SHOWN_CHARS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

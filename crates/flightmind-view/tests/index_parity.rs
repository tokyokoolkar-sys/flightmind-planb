//! Checks that the viewer's `RunIndex` and the DuckDB index (`TrackIndex`) agree on one real
//! recording. The test is ignored by default. It runs only when `FM_PARITY_PCAP` names a pcap.
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use flightmind_core::clean::{run_clean, CleanOptions};
use flightmind_core::index::read::{AircraftRow, PageFilter, PointRow, TrackIndex};
use flightmind_view::detect::{AircraftTag, TagKind};
use flightmind_view::{Aircraft, RunIndex, TrackPoint};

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

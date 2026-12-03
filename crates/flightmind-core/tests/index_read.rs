#![cfg(feature = "index")]
//! Tests of the index reader: pages, filters, limits and the derived tables, on files built by
//! the writer.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use duckdb::Connection;
use flightmind_core::index::read::{PageFilter, SpanRef, SquawkFirst, TagSpan, TrackIndex};
use flightmind_core::index::{HealthCode, IndexError, IndexRow, IndexWriter};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Rows in the walk and filter tests. Not a multiple of 1,000, so the last page is short.
const TOTAL: u64 = 20_250;

/// Page size used when walking every page.
const PAGE: u32 = 1_000;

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

/// One record. `seq` decides the values, so every test can work out the expected rows.
fn sample_row(seq: u64) -> IndexRow {
    let status = match seq % 10 {
        0 => HealthCode::Quarantined,
        1 => HealthCode::Recovered,
        _ => HealthCode::Ok,
    };
    let squawk = if seq.is_multiple_of(500) {
        "7700"
    } else if seq.is_multiple_of(333) {
        "7600"
    } else {
        "1200"
    };
    // Every thousandth record has no aircraft address.
    let icao24 = if seq % 1_000 == 999 {
        None
    } else {
        Some(0x100_u32.saturating_add(u32::try_from(seq % 37).unwrap_or(0)))
    };
    IndexRow {
        seq,
        frame_index: seq / 10,
        block_index: 0,
        record_index: 0,
        frame_file_offset: seq.saturating_mul(100),
        pcap_ts_ns: seq,
        status,
        category: Some(21),
        sac: Some(7),
        sic: Some(3),
        tod_s: Some((seq % 7_200) as f64),
        icao24,
        callsign: Some(format!("CS{}", seq % 37)),
        squawk: Some(squawk.to_owned()),
        lat: Some(50.0 + (seq % 100) as f64 * 0.01),
        lon: Some(-1.0 - (seq % 100) as f64 * 0.01),
        alt_ft: Some((seq % 400) as f64 * 100.0),
    }
}

/// Writes `rows` to a finished index at `path`.
fn build(path: &Path, rows: &[IndexRow]) -> TestResult {
    let mut writer = IndexWriter::create(path, "input.pcap", 0, "rev-1")?;
    for row in rows {
        writer.append(row.clone())?;
    }
    writer.finish(true)?;
    Ok(())
}

/// Every seq of `index` that matches `filter`, read by walking pages of `PAGE` rows.
fn walk(index: &TrackIndex, filter: &PageFilter) -> TestResult<Vec<u64>> {
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = index.page(filter, after, PAGE)?;
        seen.extend(page.rows.iter().map(|row| row.seq));
        if page.next_after_seq.is_some() != (page.rows.len() == PAGE as usize) {
            return Err("next_after_seq must be Some exactly when the page is full".into());
        }
        match page.next_after_seq {
            Some(next) => after = Some(next),
            None => return Ok(seen),
        }
    }
}

/// The seqs of `rows` that satisfy `keep`, in seq order.
fn expected(rows: &[IndexRow], keep: impl Fn(&IndexRow) -> bool) -> Vec<u64> {
    rows.iter()
        .filter(|row| keep(row))
        .map(|row| row.seq)
        .collect()
}

#[test]
fn keyset_pages_visit_every_row_once_in_order() -> TestResult {
    let dir = Scratch::new("walk")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;

    let index = TrackIndex::open(&path)?;
    assert_eq!(index.meta().schema_version, "1.0.0");
    assert_eq!(index.meta().rows, TOTAL);
    assert!(index.meta().complete);

    let seen = walk(&index, &PageFilter::default())?;
    assert_eq!(seen, (0..TOTAL).collect::<Vec<u64>>());

    let last = index.page(
        &PageFilter::default(),
        Some(TOTAL.saturating_sub(251)),
        PAGE,
    )?;
    assert_eq!(last.rows.len(), 250);
    assert_eq!(last.next_after_seq, None);
    Ok(())
}

#[test]
fn each_filter_alone_and_combined_matches_a_direct_scan() -> TestResult {
    let dir = Scratch::new("filters")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let by_icao = PageFilter {
        icao24: Some(0x105),
        ..PageFilter::default()
    };
    let expected_icao = expected(&rows, |row| row.icao24 == Some(0x105));
    assert!(!expected_icao.is_empty());
    assert_eq!(walk(&index, &by_icao)?, expected_icao);

    let by_status = PageFilter {
        status: Some(HealthCode::Quarantined),
        ..PageFilter::default()
    };
    let expected_status = expected(&rows, |row| row.status == HealthCode::Quarantined);
    assert!(!expected_status.is_empty());
    assert_eq!(walk(&index, &by_status)?, expected_status);

    let by_squawk = PageFilter {
        squawks: vec!["7700".to_owned()],
        ..PageFilter::default()
    };
    let expected_squawk = expected(&rows, |row| row.squawk.as_deref() == Some("7700"));
    assert!(!expected_squawk.is_empty());
    assert_eq!(walk(&index, &by_squawk)?, expected_squawk);

    let by_tod = PageFilter {
        tod_from: Some(1_000.0),
        tod_to: Some(2_000.0),
        ..PageFilter::default()
    };
    let expected_tod = expected(&rows, |row| {
        row.tod_s
            .is_some_and(|tod| (1_000.0..=2_000.0).contains(&tod))
    });
    assert!(!expected_tod.is_empty());
    assert_eq!(walk(&index, &by_tod)?, expected_tod);

    let combined = PageFilter {
        icao24: Some(0x105),
        status: Some(HealthCode::Ok),
        squawks: vec!["7700".to_owned(), "1200".to_owned()],
        tod_from: Some(1_000.0),
        tod_to: Some(2_000.0),
    };
    let expected_combined = expected(&rows, |row| {
        row.icao24 == Some(0x105)
            && row.status == HealthCode::Ok
            && matches!(row.squawk.as_deref(), Some("7700") | Some("1200"))
            && row
                .tod_s
                .is_some_and(|tod| (1_000.0..=2_000.0).contains(&tod))
    });
    assert!(!expected_combined.is_empty());
    assert_eq!(walk(&index, &combined)?, expected_combined);
    Ok(())
}

#[test]
fn track_page_walks_one_aircraft_in_seq_order() -> TestResult {
    let dir = Scratch::new("track")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    // A track holds OK, category 21 records with a position, as the writer's track_points does.
    let expected_track = expected(&rows, |row| {
        row.icao24 == Some(0x105)
            && row.status == HealthCode::Ok
            && row.category == Some(21)
            && row.lat.is_some()
            && row.lon.is_some()
    });
    assert!(!expected_track.is_empty());
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let points = index.track_page(0x105, after, 500)?;
        if points.is_empty() {
            break;
        }
        seen.extend(points.iter().map(|point| point.seq));
        after = points.last().map(|point| point.seq);
    }
    assert_eq!(seen, expected_track);

    let unknown = index.track_page(0xFF_FFFE, None, 10)?;
    assert!(unknown.is_empty());
    Ok(())
}

#[test]
fn out_of_range_limits_are_refused() -> TestResult {
    let dir = Scratch::new("limits")?;
    let path = dir.file("index.duckdb");
    build(&path, &[sample_row(0)])?;
    let index = TrackIndex::open(&path)?;
    let filter = PageFilter::default();

    assert!(matches!(
        index.page(&filter, None, 0),
        Err(IndexError::BadLimit(0))
    ));
    assert!(matches!(
        index.page(&filter, None, 1_001),
        Err(IndexError::BadLimit(1_001))
    ));
    assert!(matches!(
        index.track_page(0x100, None, 0),
        Err(IndexError::BadLimit(0))
    ));
    assert!(matches!(
        index.track_page(0x100, None, 50_001),
        Err(IndexError::BadLimit(50_001))
    ));
    Ok(())
}

#[test]
fn bad_filters_are_refused() -> TestResult {
    let dir = Scratch::new("bad-filter")?;
    let path = dir.file("index.duckdb");
    build(&path, &[sample_row(0)])?;
    let index = TrackIndex::open(&path)?;

    for squawk in ["7800", "77", "12345", "12a0"] {
        let filter = PageFilter {
            squawks: vec![squawk.to_owned()],
            ..PageFilter::default()
        };
        assert!(
            matches!(index.page(&filter, None, 10), Err(IndexError::BadFilter(_))),
            "squawk {squawk} should be refused"
        );
    }
    let reversed = PageFilter {
        tod_from: Some(10.0),
        tod_to: Some(5.0),
        ..PageFilter::default()
    };
    assert!(matches!(
        index.page(&reversed, None, 10),
        Err(IndexError::BadFilter(_))
    ));
    Ok(())
}

#[test]
fn unknown_aircraft_gives_an_empty_result() -> TestResult {
    let dir = Scratch::new("unknown")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..100).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let filter = PageFilter {
        icao24: Some(0xFF_FFFE),
        ..PageFilter::default()
    };
    let page = index.page(&filter, None, 100)?;
    assert!(page.rows.is_empty());
    assert_eq!(page.next_after_seq, None);
    assert!(index.track_page(0xFF_FFFE, None, 100)?.is_empty());
    Ok(())
}

#[test]
fn unfinished_file_is_refused() -> TestResult {
    let dir = Scratch::new("incomplete")?;
    let path = dir.file("index.duckdb");
    let mut writer = IndexWriter::create(&path, "input.pcap", 0, "rev-1")?;
    writer.append(sample_row(0))?;
    // finish() is the only way to make the final path exist. It then marks the file finished,
    // so the test clears that flag with a plain connection.
    writer.finish(true)?;
    {
        let conn = Connection::open(&path)?;
        conn.execute("UPDATE index_meta SET finished = false", ())?;
    }
    assert!(matches!(
        TrackIndex::open(&path),
        Err(IndexError::Incomplete { .. })
    ));
    Ok(())
}

#[test]
fn tagged_aircraft_comes_before_a_busier_untagged_one() -> TestResult {
    let dir = Scratch::new("order")?;
    let path = dir.file("index.duckdb");
    // Aircraft 0x200 has three points and no tag. Aircraft 0x300 has one point with a 7700 squawk.
    let mut rows = Vec::new();
    for seq in 0..3 {
        let mut row = sample_row(seq);
        row.status = HealthCode::Ok;
        row.icao24 = Some(0x200);
        row.squawk = Some("1200".to_owned());
        rows.push(row);
    }
    let mut tagged = sample_row(3);
    tagged.status = HealthCode::Ok;
    tagged.icao24 = Some(0x300);
    tagged.squawk = Some("7700".to_owned());
    rows.push(tagged);
    build(&path, &rows)?;

    let index = TrackIndex::open(&path)?;
    let order: Vec<u32> = index.aircraft()?.iter().map(|a| a.icao24).collect();
    assert_eq!(order, vec![0x300, 0x200]);
    assert_eq!(index.ok_records()?, 4);
    assert_eq!(index.tag_records_unlisted()?, 0);
    Ok(())
}

#[test]
fn open_missing_path_says_no_index_file() -> TestResult {
    let dir = Scratch::new("missing")?;
    let path = dir.file("index.duckdb");
    assert!(!path.exists());

    match TrackIndex::open(&path).err() {
        Some(IndexError::Db { message, .. }) => {
            assert_eq!(message, "no index file at this path");
        }
        other => return Err(format!("expected IndexError::Db, got {other:?}").into()),
    }
    Ok(())
}

/// Aircraft 0x3FF, then aircraft 0x400 with 50 points, interleaved by seq. Aircraft 0x400 has its
/// lowest altitude first at its point 7 and its highest first at its point 4 (both are ties), a
/// missing altitude at point 3 and a NaN altitude at point 9. Frame index is the seq, and every
/// record has record index 0, so each record has its own key.
fn thin_rows() -> Vec<IndexRow> {
    let mut rows = Vec::new();
    let mut k: u64 = 0;
    for seq in 0..60_u64 {
        let mut row = sample_row(seq);
        row.status = HealthCode::Ok;
        row.category = Some(21);
        row.squawk = Some("1200".to_owned());
        row.frame_index = seq;
        row.block_index = 0;
        row.record_index = 0;
        row.tod_s = Some(seq as f64);
        row.lat = Some(50.0);
        row.lon = Some(-1.0);
        if seq % 6 == 5 {
            row.icao24 = Some(0x3FF);
            row.alt_ft = Some(seq as f64);
        } else {
            row.icao24 = Some(0x400);
            row.alt_ft = match k {
                3 => None,
                9 => Some(f64::NAN),
                _ => Some((k.saturating_mul(37).saturating_add(5) % 11) as f64 * 100.0),
            };
            k = k.saturating_add(1);
        }
        rows.push(row);
    }
    rows
}

/// The position of the lowest (or highest) altitude point, the first one on a tie. Points without
/// a finite altitude are skipped. This copies `prompt::extreme_index` on purpose, so that the
/// test does not depend on the viewer crate.
fn reference_extreme(alts: &[Option<f64>], want_highest: bool) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (position, alt) in alts.iter().enumerate() {
        let Some(alt) = alt.filter(|v| v.is_finite()) else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((_, current)) => {
                if want_highest {
                    alt > current
                } else {
                    alt < current
                }
            }
        };
        if replace {
            best = Some((position, alt));
        }
    }
    best.map(|(position, _)| position)
}

/// The positions that `prompt::thin` keeps, copied from that function.
fn reference_keep(alts: &[Option<f64>], limit: usize) -> Vec<usize> {
    let limit = limit.max(1);
    let count = alts.len();
    if count <= limit {
        return (0..count).collect();
    }
    let stride = count.div_ceil(limit);
    let mut keep: BTreeSet<usize> = (0..count).step_by(stride).collect();
    keep.insert(count.saturating_sub(1));
    keep.extend(reference_extreme(alts, false));
    keep.extend(reference_extreme(alts, true));
    keep.into_iter().collect()
}

/// The seqs of aircraft 0x400 in seq order, and its altitudes in the same order.
fn track_of_400(rows: &[IndexRow]) -> (Vec<u64>, Vec<Option<f64>>) {
    rows.iter()
        .filter(|row| row.icao24 == Some(0x400))
        .map(|row| (row.seq, row.alt_ft))
        .unzip()
}

#[test]
fn track_thinned_keeps_the_rule_positions() -> TestResult {
    let dir = Scratch::new("thin")?;
    let path = dir.file("index.duckdb");
    let rows = thin_rows();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let (seqs, alts) = track_of_400(&rows);
    assert_eq!(seqs.len(), 50);
    let expected_positions = reference_keep(&alts, 7);
    assert_eq!(
        expected_positions.len(),
        10,
        "7 spread points, the last, lowest and highest"
    );
    assert!(
        expected_positions.contains(&7),
        "the first lowest point is kept"
    );
    assert!(
        expected_positions.contains(&4),
        "the first highest point is kept"
    );
    let expected: Vec<u64> = expected_positions
        .into_iter()
        .filter_map(|position| seqs.get(position).copied())
        .collect();

    let (points, total) = index.track_thinned(0x400, 7)?;
    assert_eq!(total, 50);
    assert_eq!(
        points.iter().map(|point| point.seq).collect::<Vec<_>>(),
        expected
    );

    let (empty, none) = index.track_thinned(0xFF_FFFE, 7)?;
    assert!(empty.is_empty());
    assert_eq!(none, 0);
    Ok(())
}

#[test]
fn track_points_rowid_follows_icao_seq() -> TestResult {
    let dir = Scratch::new("rowid")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;

    let conn = Connection::open(&path)?;
    let mut stmt = conn.prepare("SELECT rowid, icao24, seq FROM track_points ORDER BY rowid")?;
    let mut found = stmt.query(())?;
    let mut previous: Option<(u32, u64)> = None;
    let mut count = 0_u64;
    while let Some(row) = found.next()? {
        let icao24: u32 = row.get(1)?;
        let seq: u64 = row.get(2)?;
        if let Some(prior) = previous {
            assert!(
                (icao24, seq) > prior,
                "rowid order breaks (icao24, seq) order at {icao24:#x} seq {seq}"
            );
        }
        previous = Some((icao24, seq));
        count = count.saturating_add(1);
    }
    assert!(count > 0);
    Ok(())
}

#[test]
fn bbox_equals_min_and_max_of_all_points() -> TestResult {
    let dir = Scratch::new("bbox")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let points: Vec<&IndexRow> = rows
        .iter()
        .filter(|row| {
            row.status == HealthCode::Ok
                && row.category == Some(21)
                && row.icao24.is_some()
                && row.lat.is_some()
                && row.lon.is_some()
        })
        .collect();
    assert!(!points.is_empty());
    let lons = points.iter().filter_map(|row| row.lon);
    let lats = points.iter().filter_map(|row| row.lat);
    let min_lon = lons.clone().fold(f64::INFINITY, f64::min);
    let max_lon = lons.fold(f64::NEG_INFINITY, f64::max);
    let min_lat = lats.clone().fold(f64::INFINITY, f64::min);
    let max_lat = lats.fold(f64::NEG_INFINITY, f64::max);
    assert_eq!(index.bbox()?, Some([min_lon, min_lat, max_lon, max_lat]));

    let empty_path = dir.file("empty.duckdb");
    build(&empty_path, &[])?;
    assert_eq!(TrackIndex::open(&empty_path)?.bbox()?, None);
    Ok(())
}

#[test]
fn record_at_finds_a_row_and_none_for_a_missing_key() -> TestResult {
    let dir = Scratch::new("record-at")?;
    let path = dir.file("index.duckdb");
    let rows = thin_rows();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let wanted = rows.get(7).cloned();
    assert!(wanted.is_some());
    assert_eq!(index.record_at(7, 0, 0)?, wanted);
    assert_eq!(index.record_at(999, 0, 0)?, None);

    // Two records with one key are refused.
    let clash_path = dir.file("clash.duckdb");
    build(&clash_path, &[sample_row(0), sample_row(1)])?;
    let clash = TrackIndex::open(&clash_path)?;
    match clash.record_at(0, 0, 0) {
        Err(IndexError::Db { message, .. }) => assert_eq!(message, "two rows for key"),
        other => return Err(format!("expected two rows for key, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn try_clone_reads_the_same_rows() -> TestResult {
    let dir = Scratch::new("clone")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..100).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;
    let copy = index.try_clone()?;

    assert_eq!(copy.meta(), index.meta());
    assert_eq!(
        copy.page(&PageFilter::default(), None, 100)?,
        index.page(&PageFilter::default(), None, 100)?
    );
    assert_eq!(copy.aircraft()?, index.aircraft()?);
    Ok(())
}

#[test]
fn tag_spans_match_the_squawk_records() -> TestResult {
    let dir = Scratch::new("tags")?;
    let path = dir.file("index.duckdb");
    let rows: Vec<IndexRow> = (0..TOTAL).map(sample_row).collect();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    // Rows are in seq order, so the first and last matching row of each group are its span.
    let mut groups: BTreeMap<(u32, String), Vec<&IndexRow>> = BTreeMap::new();
    for row in &rows {
        let emergency = matches!(row.squawk.as_deref(), Some("7500" | "7600" | "7700"));
        if let (true, Some(icao24), Some(squawk)) = (
            row.category == Some(21)
                && matches!(row.status, HealthCode::Ok | HealthCode::Recovered)
                && emergency,
            row.icao24,
            row.squawk.clone(),
        ) {
            groups.entry((icao24, squawk)).or_default().push(row);
        }
    }
    let span = |row: &IndexRow| SpanRef {
        seq: row.seq,
        frame_index: row.frame_index,
        block_index: row.block_index,
        record_index: row.record_index,
        tod_s: row.tod_s,
    };
    let mut expected = Vec::new();
    for ((icao24, squawk), members) in &groups {
        let (Some(first), Some(last)) = (members.first(), members.last()) else {
            continue;
        };
        expected.push(TagSpan {
            icao24: *icao24,
            squawk: squawk.clone(),
            records: u64::try_from(members.len())?,
            first: span(first),
            last: span(last),
        });
    }
    assert!(!expected.is_empty());
    assert_eq!(index.tag_spans()?, expected);
    Ok(())
}

#[test]
fn extremes_pick_the_first_point_on_a_tie() -> TestResult {
    let dir = Scratch::new("extremes")?;
    let path = dir.file("index.duckdb");
    let rows = thin_rows();
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let (seqs, _) = track_of_400(&rows);
    let found = index.extremes()?;
    let row = found
        .iter()
        .find(|row| row.icao24 == 0x400)
        .ok_or("no extremes row for 0x400")?;
    let lowest = row.lowest.clone().ok_or("no lowest point")?;
    let highest = row.highest.clone().ok_or("no highest point")?;
    assert_eq!(lowest.alt_ft, 0.0);
    assert_eq!(Some(lowest.seq), seqs.get(7).copied());
    assert_eq!(highest.alt_ft, 1_000.0);
    assert_eq!(Some(highest.seq), seqs.get(4).copied());
    Ok(())
}

#[test]
fn squawk_firsts_list_the_first_record_of_each_squawk() -> TestResult {
    let dir = Scratch::new("squawk-firsts")?;
    let path = dir.file("index.duckdb");
    // Each entry is (aircraft, squawk, status, has a position). Its seq is its position in this list.
    let script: [(u32, &str, HealthCode, bool); 13] = [
        (0x500, "1200", HealthCode::Ok, true),
        (0x500, "7700", HealthCode::Ok, true),
        (0x500, "1200", HealthCode::Ok, true),
        (0x500, "2000", HealthCode::Ok, true),
        (0x500, "6000", HealthCode::Ok, false),
        (0x500, "3000", HealthCode::Quarantined, true),
        (0x500, "3000", HealthCode::Ok, true),
        (0x500, "4000", HealthCode::Recovered, true),
        (0x500, "4000", HealthCode::Ok, true),
        (0x500, "5000", HealthCode::Ok, true),
        (0x501, "7500", HealthCode::Ok, true),
        (0x501, "7500", HealthCode::Ok, true),
        (0x501, "7600", HealthCode::Recovered, true),
    ];
    let mut rows = Vec::new();
    for (seq, (icao24, squawk, status, positioned)) in script.iter().enumerate() {
        let mut row = sample_row(u64::try_from(seq)?);
        row.icao24 = Some(*icao24);
        row.squawk = Some((*squawk).to_owned());
        row.status = *status;
        row.category = Some(21);
        // Each record needs its own (frame, block, record) key, as in a real recording.
        row.frame_index = u64::try_from(seq)?;
        if !*positioned {
            row.lat = None;
            row.lon = None;
        }
        rows.push(row);
    }
    build(&path, &rows)?;
    let index = TrackIndex::open(&path)?;

    let span_of = |seq: u64| -> TestResult<SpanRef> {
        let row = rows
            .iter()
            .find(|row| row.seq == seq)
            .ok_or("no row with this seq")?;
        Ok(SpanRef {
            seq: row.seq,
            frame_index: row.frame_index,
            block_index: row.block_index,
            record_index: row.record_index,
            tod_s: row.tod_s,
        })
    };
    // Track points are OK, category 21, with a position. Seq 4 (no position), 5 and 7 (not OK),
    // and 12 (not OK) are not track points, so their squawks are not listed. Aircraft 0x500 has
    // six distinct track squawks, and only the first four in track order are kept: 1200 (seq 0),
    // 7700 (1), 2000 (3) and 3000 (6). 4000 and 5000 are dropped. Aircraft 0x501 has one code.
    let wanted: [(u32, &str, u64); 5] = [
        (0x500, "1200", 0),
        (0x500, "7700", 1),
        (0x500, "2000", 3),
        (0x500, "3000", 6),
        (0x501, "7500", 10),
    ];
    let mut expected = Vec::new();
    for (icao24, squawk, seq) in wanted {
        expected.push(SquawkFirst {
            icao24,
            squawk: squawk.to_owned(),
            first: span_of(seq)?,
        });
    }
    assert_eq!(index.squawk_firsts()?, expected);
    Ok(())
}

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

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use duckdb::Connection;
use flightmind_core::index::read::{PageFilter, TrackIndex};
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

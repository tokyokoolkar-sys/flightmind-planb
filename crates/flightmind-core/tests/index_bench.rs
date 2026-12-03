#![cfg(feature = "index")]
//! Timing of the index reader on a real index. Skipped unless `FM_BENCH_INDEX` names an index file.
//!
//! Run with: `FM_BENCH_INDEX=<path> cargo test -p flightmind-core --all-features --test index_bench -- --ignored --nocapture`
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::error::Error;
use std::path::Path;
use std::time::{Duration, Instant};

use duckdb::{AccessMode, Config, Connection, OptionalExt};
use flightmind_core::index::read::{PageFilter, PointRow, ThinPath, TrackIndex};
use flightmind_core::index::HealthCode;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Runs of each query.
const SAMPLES: usize = 50;

/// Page size for the page and track queries.
const PAGE: u32 = 1_000;

/// Largest track page the reader allows.
const TRACK_PAGE: u32 = 50_000;

/// Time window, in seconds of time of day, for query (e).
const WINDOW_S: f64 = 3_600.0;

#[test]
#[ignore = "needs FM_BENCH_INDEX"]
fn bench_index_queries() -> TestResult {
    let Ok(path_text) = std::env::var("FM_BENCH_INDEX") else {
        return Ok(());
    };
    let path = Path::new(&path_text);

    let median = median_seq(path)?;
    let started = Instant::now();
    let index = TrackIndex::open(path)?;
    println!("open_ms={:.3}", ms(started.elapsed()));

    let aircraft = index.aircraft()?;
    let first = aircraft.first().map(|a| a.icao24);

    time_query("a", || {
        Ok(index.page(&PageFilter::default(), None, PAGE)?.rows.len())
    })?;
    time_query("b", || {
        Ok(index
            .page(&PageFilter::default(), Some(median), PAGE)?
            .rows
            .len())
    })?;
    let quarantined = PageFilter {
        status: Some(HealthCode::Quarantined),
        ..PageFilter::default()
    };
    time_query("c", || Ok(index.page(&quarantined, None, PAGE)?.rows.len()))?;
    let squawk_7700 = PageFilter {
        squawks: vec!["7700".to_owned()],
        ..PageFilter::default()
    };
    time_query("d", || Ok(index.page(&squawk_7700, None, PAGE)?.rows.len()))?;
    match first {
        Some(icao24) => {
            let window = PageFilter {
                icao24: Some(icao24),
                tod_from: Some(0.0),
                tod_to: Some(WINDOW_S),
                ..PageFilter::default()
            };
            time_query("e", || Ok(index.page(&window, None, PAGE)?.rows.len()))?;
        }
        None => println!("query=e skipped: no aircraft in the index"),
    }
    time_query("f", || Ok(index.aircraft()?.len()))?;
    match first {
        Some(icao24) => time_query("g", || {
            Ok(index.track_page(icao24, None, TRACK_PAGE)?.len())
        })?,
        None => println!("query=g skipped: no aircraft in the index"),
    }
    Ok(())
}

/// The seq halfway through the index, read with a separate read-only connection that is closed
/// before the index is opened. Returns 0 for an empty index.
fn median_seq(path: &Path) -> TestResult<u64> {
    let config = Config::default().access_mode(AccessMode::ReadOnly)?;
    let conn = Connection::open_with_flags(path, config)?;
    let count: u64 = conn.query_row("SELECT count(*)::UBIGINT FROM records", (), |row| {
        row.get(0)
    })?;
    if count == 0 {
        return Ok(0);
    }
    let seq: u64 = conn.query_row(
        "SELECT seq FROM records ORDER BY seq LIMIT 1 OFFSET ?",
        (count / 2,),
        |row| row.get(0),
    )?;
    Ok(seq)
}

/// Runs `run` `SAMPLES` times and prints one line with the percentiles of the timings.
fn time_query(name: &str, mut run: impl FnMut() -> TestResult<usize>) -> TestResult {
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut rows = 0;
    for _ in 0..SAMPLES {
        let started = Instant::now();
        rows = run()?;
        samples.push(ms(started.elapsed()));
    }
    samples.sort_by(f64::total_cmp);
    let p50 = percentile(&samples, 50);
    let p95 = percentile(&samples, 95);
    let max = samples.last().copied().unwrap_or(0.0);
    println!("query={name} p50_ms={p50:.3} p95_ms={p95:.3} max_ms={max:.3} rows={rows}");
    Ok(())
}

/// The value at `pct` percent of the sorted samples, by index. For 50 samples the 95th percentile
/// is index 47.
fn percentile(sorted: &[f64], pct: usize) -> f64 {
    let Some(last) = sorted.len().checked_sub(1) else {
        return 0.0;
    };
    let index = sorted.len().saturating_mul(pct) / 100;
    sorted.get(index.min(last)).copied().unwrap_or(0.0)
}

fn ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1_000.0
}

/// Thread counts that the view bench times.
const VIEW_THREADS: [u32; 3] = [4, 8, 16];

/// Runs of each thread count.
const VIEW_REPEATS: usize = 3;

/// Points that the viewer keeps for its whole-track query.
const VIEW_EXTENT_LIMIT: u64 = 19_996;

/// Points that the viewer keeps for its short track query.
const VIEW_THIN_LIMIT: u64 = 400;

/// Times for one repeat of the view queries, in milliseconds.
struct ViewRun {
    open_ms: f64,
    bbox_ms: f64,
    tags_ms: f64,
    extent_thin_ms: f64,
    thin400_ms: f64,
    digest_ms: f64,
    squawks_ms: f64,
    record_ms: f64,
}

impl ViewRun {
    /// What the viewer pays before its first picture: open, bounding box, tags and the thinned track.
    fn open_path_ms(&self) -> f64 {
        self.open_ms + self.bbox_ms + self.tags_ms + self.extent_thin_ms
    }
}

#[test]
#[ignore = "needs FM_BENCH_INDEX"]
fn bench_view_queries() -> TestResult {
    let Ok(path_text) = std::env::var("FM_BENCH_INDEX") else {
        println!("bench_view_queries: FM_BENCH_INDEX is not set, nothing timed");
        return Ok(());
    };
    let path = Path::new(&path_text);
    println!("duckdb_version={}", duckdb_version(path)?);

    for threads in VIEW_THREADS {
        let mut runs = Vec::with_capacity(VIEW_REPEATS);
        for repeat in 1..=VIEW_REPEATS {
            let run = view_run(path, threads)?;
            println!(
                "run threads={threads} repeat={repeat} open_ms={:.3} bbox_ms={:.3} tags_ms={:.3} extent_thin_ms={:.3} open_path_ms={:.3} thin400_ms={:.3} digest_ms={:.3} squawks_ms={:.3} record_ms={:.3}",
                run.open_ms,
                run.bbox_ms,
                run.tags_ms,
                run.extent_thin_ms,
                run.open_path_ms(),
                run.thin400_ms,
                run.digest_ms,
                run.squawks_ms,
                run.record_ms,
            );
            runs.push(run);
        }
        let column = |pick: fn(&ViewRun) -> f64| -> f64 {
            let values: Vec<f64> = runs.iter().map(pick).collect();
            median(&values)
        };
        println!(
            "threads={threads} median open_path_ms={:.3} open_ms={:.3} bbox_ms={:.3} tags_ms={:.3} extent_thin_ms={:.3} thin400_ms={:.3} digest_ms={:.3} squawks_ms={:.3} record_ms={:.3}",
            column(ViewRun::open_path_ms),
            column(|run| run.open_ms),
            column(|run| run.bbox_ms),
            column(|run| run.tags_ms),
            column(|run| run.extent_thin_ms),
            column(|run| run.thin400_ms),
            column(|run| run.digest_ms),
            column(|run| run.squawks_ms),
            column(|run| run.record_ms),
        );
    }
    Ok(())
}

/// One pass of the view queries on a freshly opened index with `threads` threads.
fn view_run(path: &Path, threads: u32) -> TestResult<ViewRun> {
    let (index, open_ms) = timed(|| TrackIndex::open_with_threads(path, threads))?;
    let aircraft = index.aircraft()?;
    let busiest = aircraft
        .iter()
        .max_by_key(|row| row.points)
        .map(|row| row.icao24)
        .ok_or("the index has no aircraft")?;

    let (_, bbox_ms) = timed(|| index.bbox())?;
    let (_, tags_ms) = timed(|| index.tag_spans())?;
    let (_, extent_thin_ms) = timed(|| index.track_thinned(busiest, VIEW_EXTENT_LIMIT))?;
    let (thin, thin400_ms) = timed(|| index.track_thinned(busiest, VIEW_THIN_LIMIT))?;
    let (_, digest_ms) = timed(|| index.extremes())?;
    let (_, squawks_ms) = timed(|| index.squawk_firsts())?;

    let middle = thin
        .0
        .get(thin.0.len() / 2)
        .ok_or("the busiest aircraft has no points")?;
    let (_, record_ms) =
        timed(|| index.record_at(middle.frame_index, middle.block_index, middle.record_index))?;

    Ok(ViewRun {
        open_ms,
        bbox_ms,
        tags_ms,
        extent_thin_ms,
        thin400_ms,
        digest_ms,
        squawks_ms,
        record_ms,
    })
}

/// Runs `step` and returns its value with the time it took in milliseconds.
fn timed<T>(
    step: impl FnOnce() -> Result<T, flightmind_core::index::IndexError>,
) -> TestResult<(T, f64)> {
    let started = Instant::now();
    let value = step()?;
    Ok((value, ms(started.elapsed())))
}

/// The median of `values`: the middle value of the sorted list, or the upper middle for an even
/// count. Zero for an empty list.
fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted.get(sorted.len() / 2).copied().unwrap_or(0.0)
}

/// Rows of `track_points` whose (icao24, seq) pair is smaller than the pair in the row before it in
/// rowid order. The first row has no row before it, so it is not counted.
const BACKWARD_PAIRS: &str = "SELECT count(*)::UBIGINT FROM (SELECT icao24 < p_icao OR (icao24 = p_icao AND seq < p_seq) AS backward FROM (SELECT icao24, seq, lag(icao24) OVER (ORDER BY rowid) AS p_icao, lag(seq) OVER (ORDER BY rowid) AS p_seq FROM track_points)) WHERE backward";

/// The keep set of the thinned track, with the rule of `TrackIndex::track_thinned` written with
/// no rowid. Every `stride`-th point of seq order from the first, the last point, and the two
/// altitude points. Parameters: icao24, stride, last position, lowest seq, highest seq.
const REFERENCE_KEEP: &str = "SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk FROM (SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk, row_number() OVER (ORDER BY seq) - 1 AS pos FROM track_points WHERE icao24 = ?) WHERE pos % ? = 0 OR pos = ? OR seq = ? OR seq = ? ORDER BY seq";

/// The seq of the lowest altitude point, the first one when several share it. Parameter: icao24.
const LOWEST_SEQ: &str = "SELECT seq FROM track_points WHERE icao24 = ? AND isfinite(alt_ft) ORDER BY alt_ft ASC, seq ASC LIMIT 1";

/// The seq of the highest altitude point, the first one when several share it. Parameter: icao24.
const HIGHEST_SEQ: &str = "SELECT seq FROM track_points WHERE icao24 = ? AND isfinite(alt_ft) ORDER BY alt_ft DESC, seq ASC LIMIT 1";

/// The track point count of one aircraft. Parameter: icao24.
const POINT_COUNT: &str = "SELECT count(*)::UBIGINT FROM track_points WHERE icao24 = ?";

/// Points kept by the viewer's whole-track query. Same as `VIEW_EXTENT_LIMIT`.
const THIN_CHECK_LIMIT: u64 = VIEW_EXTENT_LIMIT;

/// Checks the thinning assumption on a real index: that rowid follows (icao24, seq). Prints
/// `backward_pairs` (0 when it holds) and `thin_fast_equals_fallback`, which compares
/// `track_thinned` with the rule written in SQL above, for the busiest aircraft.
/// The reference is a separate SQL query, not the private `thin_fallback`. Each read-only
/// connection is closed before the index is opened, as `median_seq` does.
#[test]
#[ignore = "needs FM_BENCH_INDEX"]
fn rowid_order_and_thinning_on_a_real_index() -> TestResult {
    let Ok(path_text) = std::env::var("FM_BENCH_INDEX") else {
        println!("rowid_order_and_thinning_on_a_real_index: FM_BENCH_INDEX is not set");
        return Ok(());
    };
    let path = Path::new(&path_text);
    let config = Config::default().access_mode(AccessMode::ReadOnly)?;
    let conn = Connection::open_with_flags(path, config)?;

    let rows: u64 = conn.query_row("SELECT count(*)::UBIGINT FROM track_points", (), |row| {
        row.get(0)
    })?;
    let backward: u64 = conn.query_row(BACKWARD_PAIRS, (), |row| row.get(0))?;
    println!("rows={rows}");
    println!("backward_pairs={backward}");

    let icao24: u32 = conn.query_row(
        "SELECT icao24 FROM aircraft ORDER BY points DESC, icao24 ASC LIMIT 1",
        (),
        |row| row.get(0),
    )?;
    let points: u64 = conn.query_row(POINT_COUNT, (icao24,), |row| row.get(0))?;
    let lowest: Option<u64> = conn
        .query_row(LOWEST_SEQ, (icao24,), |row| row.get(0))
        .optional()?;
    let highest: Option<u64> = conn
        .query_row(HIGHEST_SEQ, (icao24,), |row| row.get(0))
        .optional()?;
    let stride = points.div_ceil(THIN_CHECK_LIMIT).max(1);
    let last = i64::try_from(points.saturating_sub(1))?;
    let stride = i64::try_from(stride)?;
    let mut reference = Vec::new();
    {
        let mut stmt = conn.prepare(REFERENCE_KEEP)?;
        let found = stmt.query_map((icao24, stride, last, lowest, highest), |row| {
            Ok(PointRow {
                seq: row.get(0)?,
                frame_index: row.get(1)?,
                block_index: row.get(2)?,
                record_index: row.get(3)?,
                tod_s: row.get(4)?,
                lat: row.get(5)?,
                lon: row.get(6)?,
                alt_ft: row.get(7)?,
                squawk: row.get(8)?,
            })
        })?;
        for point in found {
            reference.push(point?);
        }
    }
    drop(conn);

    let index = TrackIndex::open(path)?;
    let (thinned, total, path) = index.track_thinned_with_path(icao24, THIN_CHECK_LIMIT)?;
    let equal = thinned == reference && total == points;
    println!(
        "aircraft={icao24:06x} points={points} kept={}",
        thinned.len()
    );
    println!("thin_fast_equals_fallback={equal}");
    println!("thin_path={path:?}");
    println!("lowest_seq={lowest:?} highest_seq={highest:?}");

    if backward != 0 {
        return Err(
            format!("backward_pairs={backward}: rowid does not follow (icao24, seq)").into(),
        );
    }
    if !equal {
        return Err("track_thinned differs from the reference rule".into());
    }
    if path != ThinPath::Fast {
        return Err(
            format!("thin_path={path:?}: expected Fast at limit {THIN_CHECK_LIMIT}").into(),
        );
    }
    Ok(())
}

/// The DuckDB version of the bundled library, read through a separate read-only connection.
fn duckdb_version(path: &Path) -> TestResult<String> {
    let config = Config::default().access_mode(AccessMode::ReadOnly)?;
    let conn = Connection::open_with_flags(path, config)?;
    let version: String = conn.query_row("SELECT version()", (), |row| row.get(0))?;
    Ok(version)
}

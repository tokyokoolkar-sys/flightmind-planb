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

use duckdb::{AccessMode, Config, Connection};
use flightmind_core::index::read::{PageFilter, TrackIndex};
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

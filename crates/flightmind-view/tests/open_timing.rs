//! Times how long the viewer takes to open an index-only run (ADR-008). The test is ignored by
//! default. It runs only when `FM_OPEN_RUN` names a run folder with `index.duckdb` and `run.json`,
//! and `FM_OPEN_RECORDING` names the recording file that the run was made from. The test prints
//! one line per step, in milliseconds, and the number of aircraft. The peak memory is measured by
//! the caller, not by this test.
use std::error::Error;
use std::path::Path;
use std::time::{Duration, Instant};

use flightmind_view::claude::ClaudeClient;
use flightmind_view::session::Session;
use flightmind_view::store::open_run;

/// Milliseconds since `started`, as a float.
fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

#[test]
#[ignore = "needs FM_OPEN_RUN and FM_OPEN_RECORDING"]
fn open_run_timing() -> Result<(), Box<dyn Error>> {
    let (Ok(run), Ok(recording)) = (
        std::env::var("FM_OPEN_RUN"),
        std::env::var("FM_OPEN_RECORDING"),
    ) else {
        return Ok(());
    };
    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    let run_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(Path::new(&run).join("run.json"))?)?;
    println!("run={run}");
    println!("recording={recording}");
    println!("index_rows={}", run_json["index_output"]["rows"]);

    // Opening the index backend, with the recording linked as `--recording` does at startup.
    let started = Instant::now();
    let backend = open_run(Path::new(&run), Some(Path::new(&recording)))?;
    let open_run_ms = elapsed_ms(started);

    let session = Session::new(backend, None, client);

    let started = Instant::now();
    let _summary = session.run_summary();
    let summary_ms = elapsed_ms(started);

    let started = Instant::now();
    let list = session.aircraft_list();
    let aircraft_ms = elapsed_ms(started);
    let aircraft = list.as_array().map_or(0, Vec::len);
    let first_icao = list
        .as_array()
        .and_then(|entries| entries.first())
        .and_then(|entry| entry["icao24"].as_str())
        .map(str::to_owned);

    let started = Instant::now();
    if let Some(icao24) = first_icao {
        session.track(&icao24).map_err(|failure| failure.message)?;
    }
    let first_track_ms = elapsed_ms(started);

    let total_ms = open_run_ms + summary_ms + aircraft_ms + first_track_ms;
    println!("open_run_ms={open_run_ms:.3}");
    println!("summary_ms={summary_ms:.3}");
    println!("aircraft_ms={aircraft_ms:.3}");
    println!("first_track_ms={first_track_ms:.3}");
    println!("total_ms={total_ms:.3}");
    println!("aircraft={aircraft}");
    Ok(())
}

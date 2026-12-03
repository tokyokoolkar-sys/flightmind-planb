//! Opens a real run folder and prints its emergency squawk tags. The test is ignored by default
//! because the run is not in the repo. Run it with:
//! `FLIGHTMIND_VIEW_RUN_DIR=<run folder> cargo test --release -p flightmind-view --test real_run_tags -- --ignored --nocapture`
use std::error::Error;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use flightmind_view::claude::ClaudeClient;
use flightmind_view::index::{RawRef, RunIndex};
use flightmind_view::session::Session;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
#[ignore = "needs FLIGHTMIND_VIEW_RUN_DIR"]
fn real_run_tags_are_printed() -> TestResult {
    let run_dir = PathBuf::from(std::env::var("FLIGHTMIND_VIEW_RUN_DIR")?);

    let started = Instant::now();
    let index = RunIndex::open(&run_dir)?;
    let index_open_ms = started.elapsed().as_millis();

    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    let session = Session::new(index, None, client);
    let index = session
        .envelope_index()
        .ok_or("this run is not an envelope run")?;

    println!("index_open_ms={index_open_ms}");
    println!("aircraft={}", index.aircraft.len());
    println!("tagged_aircraft={}", index.tagged_aircraft());
    println!("tag_records_unlisted={}", index.tag_records_unlisted);
    for plane in &index.aircraft {
        let tags = index.tags_of(&plane.icao24);
        if tags.is_empty() {
            continue;
        }
        let callsign = plane.callsign.as_deref().unwrap_or("-");
        for tag in tags {
            let first = RawRef {
                recording: index.recording.clone(),
                key: tag.first,
            };
            let last = RawRef {
                recording: index.recording.clone(),
                key: tag.last,
            };
            println!(
                "{} {} {}={} first={} last={}",
                plane.icao24,
                callsign,
                tag.kind.id(),
                tag.records,
                first,
                last
            );
        }
    }
    Ok(())
}

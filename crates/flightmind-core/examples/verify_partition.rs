//! Checks that a clean file and a quarantine file hold every frame of an input file, each frame
//! exactly once and in input order (ADR-001 delta D3).
//!
//! Usage: `verify_partition <input> <clean> <quarantine>`. Prints `ok frames=<N>` and exits 0 when
//! the partition holds. Prints the error and exits 1 when it does not. Exits 2 on bad arguments.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use flightmind_core::testkit::verify::verify_partition;

const USAGE: &str = "usage: verify_partition <input> <clean> <quarantine>";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, clean, quarantine] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match verify_partition(Path::new(input), Path::new(clean), Path::new(quarantine)) {
        Ok(report) => {
            println!("ok frames={}", report.frames);
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("{err}");
            ExitCode::FAILURE
        }
    }
}

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use flightmind_core::clean::{load_registry, run_clean, run_decode, CleanOptions, PipelineError};

/// Exit code for a run that stopped on a file-level fault. The outputs exist, but `run.json`
/// has `complete` set to false.
const EXIT_INCOMPLETE: u8 = 3;

/// FlightMind command-line interface.
#[derive(Parser)]
#[command(
    name = "flightmind",
    version,
    about = "FlightMind command-line interface"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sort the frames of a recording into clean and quarantined outputs.
    Clean {
        /// Recording to read, in classic pcap or pcapng format.
        input: PathBuf,
        /// Output directory. Created when missing.
        #[arg(long)]
        out: PathBuf,
        /// Directory of `*.overlay.json` files to load.
        #[arg(long)]
        overlay_dir: Option<PathBuf>,
        /// Also write every envelope to this NDJSON file.
        #[arg(long)]
        envelopes: Option<PathBuf>,
        /// Replace outputs that already exist.
        #[arg(long)]
        force: bool,
    },
    /// Write every envelope of a recording to an NDJSON file, one JSON object per line.
    Decode {
        /// Recording to read, in classic pcap or pcapng format.
        input: PathBuf,
        /// NDJSON file to create. Fails when it already exists.
        #[arg(long)]
        ndjson: PathBuf,
    },
    /// Commands about the spec files.
    Spec {
        #[command(subcommand)]
        command: SpecCommand,
    },
}

#[derive(Subcommand)]
enum SpecCommand {
    /// Load the specs and print the spec revision and the number of overlays loaded.
    Check {
        /// Directory of `*.overlay.json` files to load.
        #[arg(long)]
        overlay_dir: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("flightmind: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

/// Runs the command and returns its exit code: 0 completed, 3 stopped on a file-level fault.
fn execute(cli: Cli) -> Result<u8, PipelineError> {
    match cli.command {
        Command::Clean {
            input,
            out,
            overlay_dir,
            envelopes,
            force,
        } => {
            let opts = CleanOptions {
                force,
                overlay_dir,
                envelopes,
            };
            let summary = run_clean(&input, &out, &opts)?;
            println!("{}", to_json(&summary)?);
            if summary.complete {
                Ok(0)
            } else {
                eprintln!(
                    "flightmind: run stopped at a file-level fault; see stop_fault in run.json"
                );
                Ok(EXIT_INCOMPLETE)
            }
        }
        Command::Decode { input, ndjson } => {
            let summary = run_decode(&input, &ndjson)?;
            if summary.complete {
                Ok(0)
            } else {
                eprintln!(
                    "flightmind: run stopped at a file-level fault; the NDJSON file is incomplete"
                );
                Ok(EXIT_INCOMPLETE)
            }
        }
        Command::Spec {
            command: SpecCommand::Check { overlay_dir },
        } => {
            let registry = load_registry(overlay_dir.as_deref())?;
            let spec_rev = registry
                .get(21)
                .map(|spec| spec.spec_rev.clone())
                .unwrap_or_default();
            println!("spec_rev: {spec_rev}");
            println!("overlays: {}", registry.overlays().len());
            Ok(0)
        }
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, PipelineError> {
    serde_json::to_string_pretty(value)
        .map_err(|err| PipelineError::Internal(format!("serialisation failed: {err}")))
}

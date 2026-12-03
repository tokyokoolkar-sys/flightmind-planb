use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use flightmind_core::clean::{
    load_registry, run_clean, run_decode, run_extract, CleanOptions, FrameRange, PipelineError,
    RegionEnd, RunSummary,
};

/// Exit code for a run that stopped on a file-level fault. The outputs exist, but `run.json`
/// has `complete` set to false.
const EXIT_INCOMPLETE: u8 = 3;

/// Exit code for a run that completed while a byte budget refused some lines (ADR-001 addendum 8).
const EXIT_BUDGET: u8 = 4;

/// Largest default for `--threads`. A machine with more logical processors still uses this many.
const DEFAULT_THREADS_MAX: usize = 16;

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
        /// Largest size of faults.jsonl in bytes. Default 1073741824 (1 GB).
        #[arg(long, value_name = "BYTES")]
        max_fault_bytes: Option<u64>,
        /// Largest size of envelopes.ndjson in bytes. Default 8589934592 (8 GiB).
        #[arg(long, value_name = "BYTES")]
        max_envelope_bytes: Option<u64>,
        /// Also write the track index to this DuckDB file (feature index).
        #[arg(long)]
        index: Option<PathBuf>,
        /// Worker threads that decode frames, 1 to 64. Default: logical processors, at most 16.
        /// The outputs are the same for every value.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=64))]
        threads: Option<u16>,
    },
    /// Sort only the frames from `--first-frame` to `--last-frame` of a recording into clean and
    /// quarantined outputs.
    Extract {
        /// Recording to read, in classic pcap or pcapng format.
        input: PathBuf,
        /// Output directory. Created when missing.
        #[arg(long)]
        out: PathBuf,
        /// First frame index to decode, counted from 0.
        #[arg(long, value_name = "N")]
        first_frame: u64,
        /// Last frame index to decode, inclusive. Without it the region runs to the end of the file.
        #[arg(long, value_name = "N")]
        last_frame: Option<u64>,
        /// Directory of `*.overlay.json` files to load.
        #[arg(long)]
        overlay_dir: Option<PathBuf>,
        /// Also write every envelope to this NDJSON file.
        #[arg(long)]
        envelopes: Option<PathBuf>,
        /// Replace outputs that already exist.
        #[arg(long)]
        force: bool,
        /// Largest size of faults.jsonl in bytes. Default 1073741824 (1 GB).
        #[arg(long, value_name = "BYTES")]
        max_fault_bytes: Option<u64>,
        /// Largest size of envelopes.ndjson in bytes. Default 8589934592 (8 GiB).
        #[arg(long, value_name = "BYTES")]
        max_envelope_bytes: Option<u64>,
        /// Also write the track index to this DuckDB file (feature index).
        #[arg(long)]
        index: Option<PathBuf>,
        /// Worker threads that decode frames, 1 to 64. Default: logical processors, at most 16.
        /// The outputs are the same for every value.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=64))]
        threads: Option<u16>,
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

/// Runs the command and returns its exit code: 0 completed, 3 stopped on a file-level fault,
/// 4 completed with a byte budget reached.
fn execute(cli: Cli) -> Result<u8, PipelineError> {
    match cli.command {
        Command::Clean {
            input,
            out,
            overlay_dir,
            envelopes,
            force,
            max_fault_bytes,
            max_envelope_bytes,
            threads,
            index,
        } => {
            let opts = CleanOptions {
                force,
                overlay_dir,
                envelopes,
                max_fault_bytes,
                max_envelope_bytes,
                threads: threads.map(usize::from).unwrap_or_else(default_threads),
                index,
            };
            let summary = run_clean(&input, &out, &opts)?;
            println!("{}", to_json(&summary)?);
            if summary.complete {
                Ok(budget_exit(&summary, opts.envelopes.as_deref()))
            } else {
                eprintln!(
                    "flightmind: run stopped at a file-level fault; see stop_fault in run.json"
                );
                Ok(EXIT_INCOMPLETE)
            }
        }
        Command::Extract {
            input,
            out,
            first_frame,
            last_frame,
            overlay_dir,
            envelopes,
            force,
            max_fault_bytes,
            max_envelope_bytes,
            threads,
            index,
        } => {
            let opts = CleanOptions {
                force,
                overlay_dir,
                envelopes,
                max_fault_bytes,
                max_envelope_bytes,
                threads: threads.map(usize::from).unwrap_or_else(default_threads),
                index,
            };
            let range = FrameRange {
                first: first_frame,
                last: last_frame,
            };
            let summary = run_extract(&input, &out, &opts, range)?;
            println!("{}", to_json(&summary)?);
            if summary.complete {
                if let Some(region) = &summary.region {
                    let ends_early = region.ended_at == RegionEnd::Eof
                        && region.last_frame_requested.is_some_and(|requested| {
                            region.last_frame.is_none_or(|last| requested > last)
                        });
                    if let (true, Some(requested)) = (ends_early, region.last_frame_requested) {
                        eprintln!(
                            "flightmind: region ends at frame {}, before --last-frame {requested}",
                            region.last_frame.unwrap_or(0)
                        );
                    }
                }
                Ok(budget_exit(&summary, opts.envelopes.as_deref()))
            } else {
                eprintln!(
                    "flightmind: run stopped at a file-level fault; see stop_fault in run.json"
                );
                Ok(EXIT_INCOMPLETE)
            }
        }
        Command::Decode { input, ndjson } => {
            let summary = run_decode(&input, &ndjson)?;
            // Decode has no byte budget, so a complete run exits 0.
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

/// The exit code of a complete run: 4 when a byte budget refused a line, else 0. Each budget that
/// refused a line is named on stderr. `envelopes` is the `--envelopes` path, named by its file name.
fn budget_exit(summary: &RunSummary, envelopes: Option<&Path>) -> u8 {
    let mut code = 0;
    if let Some(frame) = summary.faults_output.budget_reached_at_frame {
        eprintln!(
            "flightmind: faults.jsonl reached its byte budget of {} bytes at frame {frame}; some envelopes were not written",
            summary.faults_output.max_bytes
        );
        code = EXIT_BUDGET;
    }
    if let (Some(output), Some(path)) = (&summary.envelopes_output, envelopes) {
        if let Some(frame) = output.budget_reached_at_frame {
            let name = path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy();
            eprintln!(
                "flightmind: {name} reached its byte budget of {} bytes at frame {frame}; some envelopes were not written",
                output.max_bytes
            );
            code = EXIT_BUDGET;
        }
    }
    code
}

/// The default worker thread count: the logical processors, at most `DEFAULT_THREADS_MAX`.
/// Uses 1 when the processor count cannot be read.
fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(DEFAULT_THREADS_MAX)
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, PipelineError> {
    serde_json::to_string_pretty(value)
        .map_err(|err| PipelineError::Internal(format!("serialisation failed: {err}")))
}

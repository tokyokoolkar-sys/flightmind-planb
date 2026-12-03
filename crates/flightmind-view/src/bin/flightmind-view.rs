//! `flightmind-view-serve <RUN_DIR> [--recording PCAP] [--port N] [--ui-dir DIR]`: serves the
//! trajectory view for one run folder written by `flightmind clean` or `flightmind extract`
//! (ADR-002 step 4). A run folder with only `index.duckdb` needs `--recording` with the recording
//! file the run was made from, to show records.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use flightmind_view::claude::{api_key_from_env, ClaudeClient};
use flightmind_view::server::{serve, ViewState};
use flightmind_view::store::open_run;

/// Usage line, printed on a usage error and by `--help`.
const USAGE: &str =
    "usage: flightmind-view-serve <RUN_DIR> [--recording PCAP] [--port N] [--ui-dir DIR]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("flightmind-view-serve: {message}");
            ExitCode::from(2)
        }
    }
}

/// Parses the arguments, opens the run, and serves it until the process stops.
fn run() -> Result<(), String> {
    let mut run_dir: Option<PathBuf> = None;
    let mut recording: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut ui_dir = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/ui/dist"));

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                let value = args.next().ok_or("--port needs a number")?;
                port = value
                    .parse()
                    .map_err(|_| "--port must be a number from 0 to 65535".to_string())?;
            }
            "--ui-dir" => {
                let value = args.next().ok_or("--ui-dir needs a folder")?;
                ui_dir = PathBuf::from(value);
            }
            "--recording" => {
                let value = args.next().ok_or("--recording needs a file")?;
                recording = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            other => {
                if run_dir.is_some() {
                    return Err("only one run folder can be given".to_string());
                }
                run_dir = Some(PathBuf::from(other));
            }
        }
    }
    let run_dir = run_dir.ok_or_else(|| USAGE.to_string())?;

    let backend = open_run(&run_dir, recording.as_deref()).map_err(|err| err.to_string())?;
    if let Some(source) = backend.needs_recording() {
        eprintln!(
            "flightmind-view-serve: records need the recording file {source}; start with --recording <PCAP>"
        );
    }
    let key = api_key_from_env();
    if key.is_none() {
        eprintln!(
            "flightmind-view-serve: ANTHROPIC_API_KEY is not set; questions will return an error"
        );
    }

    let token = session_token()?;
    let server = tiny_http::Server::http(("127.0.0.1", port)).map_err(|err| err.to_string())?;
    let bound = server
        .server_addr()
        .to_ip()
        .map(|addr| addr.port())
        .ok_or_else(|| "the server has no IP port".to_string())?;

    let state = Arc::new(ViewState::new(
        backend,
        token.clone(),
        bound,
        ui_dir,
        key,
        ClaudeClient::from_env(),
    ));
    println!("flightmind-view-serve: http://127.0.0.1:{bound}/?t={token}");
    serve(server, state);
    Ok(())
}

/// A random 128-bit token, as 32 hex digits. The page sends it back on every API request.
fn session_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| format!("could not make a session token: {err}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

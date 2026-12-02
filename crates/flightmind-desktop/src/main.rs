//! `flightmind-view`: the FlightMind viewer as a desktop window (ADR-003). Double-click it to
//! choose a run folder, or pass a run folder as the first argument.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use flightmind_desktop::Desktop;
use flightmind_view::session::Failure;
use serde_json::Value;
use tauri::{Manager, State, WebviewWindow};

/// Usage line, shown by `--help` and on a usage error.
const USAGE: &str = "usage: flightmind-view [RUN_DIR]";

/// The result of reading the command line.
enum Parsed {
    /// Start the window, opening `RUN_DIR` first when one is given.
    Run(Option<PathBuf>),
    /// Show the usage line and stop.
    Help,
}

/// Reads the command line: at most one run folder, and `--help`.
fn parse_args(args: &[OsString]) -> Result<Parsed, String> {
    let mut dir: Option<PathBuf> = None;
    for arg in args {
        let text = arg.to_string_lossy();
        if text == "--help" || text == "-h" {
            return Ok(Parsed::Help);
        }
        if text.starts_with("--") {
            return Err(format!("unknown option {text}\n{USAGE}"));
        }
        if dir.is_some() {
            return Err(format!("only one run folder can be given\n{USAGE}"));
        }
        dir = Some(PathBuf::from(arg));
    }
    Ok(Parsed::Run(dir))
}

/// Shows a message box with the given text. The window is not open yet when this runs.
fn show(level: rfd::MessageLevel, text: &str) {
    rfd::MessageDialog::new()
        .set_title("FlightMind View")
        .set_description(text)
        .set_level(level)
        .show();
}

/// The run summary of the startup folder, or of the open run, or nothing.
#[tauri::command(async)]
fn current_or_startup_run(desktop: State<'_, Desktop>) -> Result<Option<Value>, Failure> {
    desktop.current_or_startup_run()
}

/// Shows the folder dialog and opens the chosen run. Cancelling keeps the current state.
#[tauri::command(async)]
fn choose_run(
    window: WebviewWindow,
    desktop: State<'_, Desktop>,
) -> Result<Option<Value>, Failure> {
    let picked = rfd::FileDialog::new()
        .set_title("Choose a run folder")
        .set_parent(&window)
        .pick_folder();
    match picked {
        None => Ok(None),
        Some(dir) => desktop.open_dir(&dir).map(Some),
    }
}

/// The run summary of the open run.
#[tauri::command]
fn run_summary(desktop: State<'_, Desktop>) -> Result<Value, Failure> {
    desktop.run_summary()
}

/// The aircraft list of the open run.
#[tauri::command]
fn aircraft(desktop: State<'_, Desktop>) -> Result<Value, Failure> {
    desktop.aircraft()
}

/// The track of one aircraft in the open run.
#[tauri::command]
fn track(desktop: State<'_, Desktop>, icao24: String) -> Result<Value, Failure> {
    desktop.track(&icao24)
}

/// One envelope line of the open run, by raw_ref.
#[tauri::command]
fn record(desktop: State<'_, Desktop>, raw_ref: String) -> Result<Value, Failure> {
    desktop.record(&raw_ref)
}

/// Asks one question. The usage line is appended to `ask-usage.log` in the app's log folder.
#[tauri::command(async)]
fn ask(
    app: tauri::AppHandle,
    desktop: State<'_, Desktop>,
    question: String,
    icao24: Option<String>,
) -> Result<Value, Failure> {
    let mut log = usage_log(&app);
    desktop.ask(&question, icao24.as_deref(), log.as_mut())
}

/// The usage log file, opened for appending. When it cannot be opened, the lines are discarded and
/// the question still runs.
fn usage_log(app: &tauri::AppHandle) -> Box<dyn Write> {
    let file = app.path().app_log_dir().ok().and_then(|dir| {
        std::fs::create_dir_all(&dir).ok()?;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("ask-usage.log"))
            .ok()
    });
    match file {
        Some(file) => Box::new(file),
        None => Box::new(io::sink()),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let startup = match parse_args(&args) {
        Ok(Parsed::Run(dir)) => dir,
        Ok(Parsed::Help) => {
            show(rfd::MessageLevel::Info, USAGE);
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            show(rfd::MessageLevel::Error, &message);
            return ExitCode::from(2);
        }
    };
    let result = tauri::Builder::default()
        .manage(Desktop::new(startup))
        .invoke_handler(tauri::generate_handler![
            current_or_startup_run,
            choose_run,
            run_summary,
            aircraft,
            track,
            record,
            ask
        ])
        .run(tauri::generate_context!());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            show(rfd::MessageLevel::Error, &err.to_string());
            ExitCode::from(1)
        }
    }
}

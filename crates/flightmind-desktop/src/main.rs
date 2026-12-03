//! `flightmind-view`: the FlightMind viewer as a desktop window (ADR-003). Double-click it to
//! choose a run folder, or pass a run folder as the first argument. An index-only run needs its
//! recording file, which is given with `--recording` or asked for in a file dialog.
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
const USAGE: &str = "usage: flightmind-view [RUN_DIR] [--recording PCAP]";

/// The option that names the recording file.
const RECORDING_OPTION: &str = "--recording";

/// What the command line asks for at startup.
struct Startup {
    /// The run folder to open first, if one is given.
    dir: Option<PathBuf>,
    /// The recording file to link to that run, if one is given.
    recording: Option<PathBuf>,
}

/// The result of reading the command line.
enum Parsed {
    /// Start the window, opening the run folder first when one is given.
    Run(Startup),
    /// Show the usage line and stop.
    Help,
}

/// Stores `value` in `slot`. Fails when the option was already given.
fn set_once(slot: &mut Option<PathBuf>, value: PathBuf, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} can be given only once\n{USAGE}"));
    }
    *slot = Some(value);
    Ok(())
}

/// Reads the command line: at most one run folder, an optional `--recording PCAP` (or
/// `--recording=PCAP`), and `--help`.
fn parse_args(args: &[OsString]) -> Result<Parsed, String> {
    let mut dir: Option<PathBuf> = None;
    let mut recording: Option<PathBuf> = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let text = arg.to_string_lossy();
        if text == "--help" || text == "-h" {
            return Ok(Parsed::Help);
        }
        if text == RECORDING_OPTION {
            let Some(value) = rest.next() else {
                return Err(format!("{RECORDING_OPTION} needs a file name\n{USAGE}"));
            };
            set_once(&mut recording, PathBuf::from(value), RECORDING_OPTION)?;
        } else if let Some(value) = text.strip_prefix("--recording=") {
            if value.is_empty() {
                return Err(format!("{RECORDING_OPTION} needs a file name\n{USAGE}"));
            }
            set_once(&mut recording, PathBuf::from(value), RECORDING_OPTION)?;
        } else if text.starts_with("--") {
            return Err(format!("unknown option {text}\n{USAGE}"));
        } else {
            if dir.is_some() {
                return Err(format!("only one run folder can be given\n{USAGE}"));
            }
            dir = Some(PathBuf::from(arg));
        }
    }
    if recording.is_some() && dir.is_none() {
        return Err(format!(
            "{RECORDING_OPTION} needs a run folder to link to\n{USAGE}"
        ));
    }
    Ok(Parsed::Run(Startup { dir, recording }))
}

/// Shows a message box with the given text. The window is not open yet when this runs.
fn show(level: rfd::MessageLevel, text: &str) {
    rfd::MessageDialog::new()
        .set_title("FlightMind View")
        .set_description(text)
        .set_level(level)
        .show();
}

/// Asks for the recording file of the open run, when the run is an index without its recording.
/// A cancelled dialog keeps the run open with the records unavailable. A file that does not
/// match the run is reported in a message box, and the run stays open.
fn locate_recording(window: &WebviewWindow, desktop: &Desktop) {
    let Some(source) = desktop.needs_recording() else {
        return;
    };
    let picked = rfd::FileDialog::new()
        .set_title(format!("Locate the recording {source}"))
        .set_parent(window)
        .pick_file();
    if let Some(path) = picked {
        if let Err(failure) = desktop.link_recording(&path) {
            show(rfd::MessageLevel::Error, &failure.message);
        }
    }
}

/// The run summary of the startup folder, or of the open run, or nothing. When this call opens
/// the startup folder and the run needs a recording, the recording dialog is shown.
#[tauri::command(async)]
fn current_or_startup_run(
    window: WebviewWindow,
    desktop: State<'_, Desktop>,
) -> Result<Option<Value>, Failure> {
    let was_open = desktop.is_open();
    let summary = desktop.current_or_startup_run()?;
    if !was_open && summary.is_some() {
        locate_recording(&window, &desktop);
    }
    Ok(summary)
}

/// Shows the folder dialog and opens the chosen run. Cancelling keeps the current state. An
/// index-only run then asks for its recording file.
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
        Some(dir) => {
            let summary = desktop.open_dir(&dir, None)?;
            locate_recording(&window, &desktop);
            Ok(Some(summary))
        }
    }
}

/// The run summary of the open run.
#[tauri::command(async)]
fn run_summary(desktop: State<'_, Desktop>) -> Result<Value, Failure> {
    desktop.run_summary()
}

/// The aircraft list of the open run.
#[tauri::command(async)]
fn aircraft(desktop: State<'_, Desktop>) -> Result<Value, Failure> {
    desktop.aircraft()
}

/// The track of one aircraft in the open run.
#[tauri::command(async)]
fn track(desktop: State<'_, Desktop>, icao24: String) -> Result<Value, Failure> {
    desktop.track(&icao24)
}

/// One envelope line of the open run, by raw_ref.
#[tauri::command(async)]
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
        Ok(Parsed::Run(startup)) => startup,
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
        .manage(Desktop::new_with_recording(startup.dir, startup.recording))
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

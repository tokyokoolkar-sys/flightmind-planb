//! The desktop state of the FlightMind viewer (ADR-003). It holds the run that is open in the
//! window and passes each command to `flightmind_view::session`. The window calls these methods
//! through Tauri commands, so no HTTP server or port is involved.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use flightmind_view::claude::{api_key_from_env, ApiKey, ClaudeClient};
use flightmind_view::session::{AskLimiter, Failure, Session};
use flightmind_view::store::open_run;
use serde_json::Value;

/// The state shared by every command of the window.
pub struct Desktop {
    startup_dir: Option<PathBuf>,
    startup_recording: Option<PathBuf>,
    session: RwLock<Option<Arc<Session>>>,
    opening: AtomicBool,
    limiter: AskLimiter,
}

/// Holds the "opening" flag. The flag clears when the guard is dropped.
pub struct OpeningGuard<'a> {
    opening: &'a AtomicBool,
}

impl Drop for OpeningGuard<'_> {
    fn drop(&mut self) {
        self.opening.store(false, Ordering::SeqCst);
    }
}

/// The failure for a state lock that was poisoned by an earlier panic.
fn broken() -> Failure {
    Failure {
        status: 500,
        message: "the view state is broken; restart the app".to_string(),
    }
}

/// The failure for a command that needs an open run.
fn no_run() -> Failure {
    Failure {
        status: 409,
        message: "no run is open; choose a run folder".to_string(),
    }
}

impl Desktop {
    /// State with no run open. `startup_dir`, when given, is opened by the first call to
    /// [`Desktop::current_or_startup_run`].
    pub fn new(startup_dir: Option<PathBuf>) -> Desktop {
        Desktop::new_with_recording(startup_dir, None)
    }

    /// State with no run open, like [`Desktop::new`]. The startup folder is opened with
    /// `startup_recording` linked to it, when given.
    pub fn new_with_recording(
        startup_dir: Option<PathBuf>,
        startup_recording: Option<PathBuf>,
    ) -> Desktop {
        Desktop {
            startup_dir,
            startup_recording,
            session: RwLock::new(None),
            opening: AtomicBool::new(false),
            limiter: AskLimiter::new(),
        }
    }

    /// Marks a run as opening. A second caller gets 409 until the guard is dropped.
    pub fn begin_opening(&self) -> Result<OpeningGuard<'_>, Failure> {
        if self.opening.swap(true, Ordering::SeqCst) {
            return Err(Failure {
                status: 409,
                message: "a run is already opening; wait for it to finish".to_string(),
            });
        }
        Ok(OpeningGuard {
            opening: &self.opening,
        })
    }

    /// True when a run is open.
    pub fn is_open(&self) -> bool {
        self.session.read().ok().is_some_and(|slot| slot.is_some())
    }

    /// Opens the run in `dir` with the key from the environment and the Claude client from the
    /// environment. `recording`, when given, is linked to an index-only run. This is the only
    /// place where the desktop app reads the key.
    pub fn open_dir(&self, dir: &Path, recording: Option<PathBuf>) -> Result<Value, Failure> {
        self.open_run_with(dir, recording, api_key_from_env(), ClaudeClient::from_env())
    }

    /// Opens the run in `dir` with the given key and client and no recording. On failure the
    /// previous run stays open.
    pub fn open_dir_with(
        &self,
        dir: &Path,
        key: Option<ApiKey>,
        client: ClaudeClient,
    ) -> Result<Value, Failure> {
        self.open_run_with(dir, None, key, client)
    }

    /// Opens the run in `dir` through `open_run`, with the given recording, key and client. A
    /// folder with `index.duckdb` is read from the index, and any other folder from its envelopes.
    fn open_run_with(
        &self,
        dir: &Path,
        recording: Option<PathBuf>,
        key: Option<ApiKey>,
        client: ClaudeClient,
    ) -> Result<Value, Failure> {
        let _guard = self.begin_opening()?;
        let backend = open_run(dir, recording.as_deref()).map_err(|err| Failure {
            status: 422,
            message: err.to_string(),
        })?;
        let session = Arc::new(Session::new(backend, key, client));
        let summary = session.run_summary();
        let mut slot = self.session.write().map_err(|_| broken())?;
        *slot = Some(session);
        Ok(summary)
    }

    /// The run summary of the open run, or the startup folder's run when none is open. Returns
    /// `None` when neither exists. A failed startup open is reported and the folder is kept, so a
    /// later call can try again.
    pub fn current_or_startup_run(&self) -> Result<Option<Value>, Failure> {
        let existing = {
            let slot = self.session.read().map_err(|_| broken())?;
            slot.clone()
        };
        if let Some(session) = existing {
            return Ok(Some(session.run_summary()));
        }
        match &self.startup_dir {
            Some(dir) => {
                let summary = self.open_dir(dir, None)?;
                if let Some(recording) = &self.startup_recording {
                    // A recording that does not match keeps the run open. It is reported on
                    // stderr here, and the window then asks for the recording file.
                    if let Err(failure) = self.link_recording(recording) {
                        eprintln!("{}", failure.message);
                    }
                }
                Ok(Some(summary))
            }
            None => Ok(None),
        }
    }

    /// The open run, without holding the lock during the work that follows.
    fn current(&self) -> Result<Arc<Session>, Failure> {
        let slot = self.session.read().map_err(|_| broken())?;
        slot.clone().ok_or_else(no_run)
    }

    /// The recording id the open run needs and does not have yet, or None when none is needed.
    pub fn needs_recording(&self) -> Option<String> {
        self.current()
            .ok()
            .and_then(|session| session.needs_recording())
    }

    /// Links the recording file at `path` to the open run. A file that does not match the run
    /// fails, and the run stays open.
    pub fn link_recording(&self, path: &Path) -> Result<(), Failure> {
        self.current()?.link_recording(path)
    }

    /// The run summary of the open run.
    pub fn run_summary(&self) -> Result<Value, Failure> {
        Ok(self.current()?.run_summary())
    }

    /// The aircraft list of the open run.
    pub fn aircraft(&self) -> Result<Value, Failure> {
        Ok(self.current()?.aircraft_list())
    }

    /// The track of one aircraft in the open run.
    pub fn track(&self, icao24: &str) -> Result<Value, Failure> {
        self.current()?.track(icao24)
    }

    /// One envelope line of the open run, by raw_ref.
    pub fn record(&self, raw_ref: &str) -> Result<Value, Failure> {
        self.current()?.record(raw_ref)
    }

    /// Asks one question about the open run. The usage line goes to `log`.
    pub fn ask(
        &self,
        question: &str,
        icao24: Option<&str>,
        log: &mut dyn Write,
    ) -> Result<Value, Failure> {
        self.current()?.ask(&self.limiter, question, icao24, log)
    }
}

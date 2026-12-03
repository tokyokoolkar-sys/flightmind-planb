//! The HTTP-free logic of one view session: the run summary, the aircraft list, one track, one
//! record and one question. The browser server in `server.rs` calls these methods after it has
//! read the request. A desktop shell can call them directly. A run is read either from its
//! envelope file or from its index file; see [`Backend`].
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::claude::{ApiKey, ClaudeClient};
use crate::detect::AircraftTag;
use crate::evidence::{error_answer, render, AskAnswer};
use crate::index::{Aircraft, RawRef, RunIndex};
use crate::prompt::thin;
use crate::store::Backend;

/// Longest question accepted, in characters.
const MAX_QUESTION_CHARS: usize = 500;

/// Length of the window in which questions are counted.
const ASK_WINDOW: Duration = Duration::from_secs(60);

/// Most model calls allowed in one window.
const ASKS_PER_WINDOW: usize = 5;

/// Most track points sent for one aircraft. Thinning keeps at most this many plus the four
/// extreme points, so the reply has at most 20,000 points.
pub(crate) const TRACK_RESPONSE_POINTS: usize = 19_996;

/// A request that failed: the HTTP status to report and the message to show.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Failure {
    /// The HTTP status code, for example 404.
    pub status: u16,
    /// The message to show the user.
    pub message: String,
}

/// Builds a [`Failure`] with `status` and `message`.
pub(crate) fn fail(status: u16, message: impl Into<String>) -> Failure {
    Failure {
        status,
        message: message.into(),
    }
}

/// Counts questions in a sliding window of [`ASK_WINDOW`], so the model is called at most
/// [`ASKS_PER_WINDOW`] times in that window.
pub struct AskLimiter {
    asks: Mutex<VecDeque<Instant>>,
}

impl AskLimiter {
    /// A limiter with no questions counted yet.
    pub fn new() -> AskLimiter {
        AskLimiter {
            asks: Mutex::new(VecDeque::new()),
        }
    }

    /// Takes one slot in the question window. False when the window is full or its lock is
    /// poisoned.
    pub fn take_slot(&self) -> bool {
        let now = Instant::now();
        let Ok(mut asks) = self.asks.lock() else {
            return false;
        };
        while let Some(front) = asks.front() {
            if now.saturating_duration_since(*front) >= ASK_WINDOW {
                asks.pop_front();
            } else {
                break;
            }
        }
        if asks.len() >= ASKS_PER_WINDOW {
            return false;
        }
        asks.push_back(now);
        true
    }
}

impl Default for AskLimiter {
    fn default() -> AskLimiter {
        AskLimiter::new()
    }
}

/// One view session: the loaded run, the API key and the Claude client. It does no HTTP.
pub struct Session {
    backend: Backend,
    key: Option<ApiKey>,
    client: ClaudeClient,
}

impl Session {
    /// A session over a run. `backend` is a [`RunIndex`] or an [`crate::store::IndexStore`].
    /// `key` is the Claude API key, or None when it is not set.
    pub fn new(backend: impl Into<Backend>, key: Option<ApiKey>, client: ClaudeClient) -> Session {
        Session {
            backend: backend.into(),
            key,
            client,
        }
    }

    /// The envelope index of the run, or None when the run is read from its index file.
    pub fn envelope_index(&self) -> Option<&RunIndex> {
        match &self.backend {
            Backend::Envelopes(index) => Some(index),
            Backend::Index(_) => None,
        }
    }

    /// True when a Claude API key is set.
    pub fn key_present(&self) -> bool {
        self.key.is_some()
    }

    /// Links the recording file at `path`, which the index-file run needs to read records. A run
    /// with envelopes refuses it with 409.
    pub fn link_recording(&self, path: &Path) -> Result<(), Failure> {
        self.backend.link_recording(path)
    }

    /// The recording's id when an index-file run needs a recording that is not linked, else None.
    pub fn needs_recording(&self) -> Option<String> {
        self.backend.needs_recording()
    }

    /// The run summary the page shows first.
    pub fn run_summary(&self) -> Value {
        match &self.backend {
            Backend::Envelopes(index) => envelope_run_summary(index, self.key_present()),
            Backend::Index(store) => store.run_summary(self.key_present()),
        }
    }

    /// One entry per aircraft. Aircraft with at least one tag come first, then the rest. Each group
    /// keeps the index's order (most points first, then ICAO24).
    pub fn aircraft_list(&self) -> Value {
        match &self.backend {
            Backend::Envelopes(index) => envelope_aircraft_list(index),
            Backend::Index(store) => store.aircraft_list(),
        }
    }

    /// The track of one aircraft, thinned to at most [`TRACK_RESPONSE_POINTS`] plus extremes.
    /// Fails with 404 when the run has no aircraft with `icao24`.
    pub fn track(&self, icao24: &str) -> Result<Value, Failure> {
        match &self.backend {
            Backend::Envelopes(index) => envelope_track(index, icao24),
            Backend::Index(store) => store.track(icao24),
        }
    }

    /// One envelope line, by its raw_ref. Fails with 400 for a malformed raw_ref, 404 for a
    /// raw_ref from another recording or a key that is not in this run, and 500 when the line
    /// cannot be read.
    pub fn record(&self, raw_ref: &str) -> Result<Value, Failure> {
        match &self.backend {
            Backend::Envelopes(index) => envelope_record(index, raw_ref),
            Backend::Index(store) => store.record(raw_ref),
        }
    }

    /// Answers one question. `question` is trimmed and must be 1 to 500 characters. An empty
    /// `icao24` counts as None. Without a key, or when the run has no OK records, the answer
    /// is an `Ok` with the matching status and no model call is made. Log lines from the model
    /// call are written to `log`.
    pub fn ask(
        &self,
        limiter: &AskLimiter,
        question: &str,
        icao24: Option<&str>,
        log: &mut dyn Write,
    ) -> Result<Value, Failure> {
        let question = question.trim();
        if question.is_empty() || question.chars().count() > MAX_QUESTION_CHARS {
            return Err(fail(422, "the question must be 1 to 500 characters"));
        }
        let icao24 = icao24.filter(|value| !value.is_empty());
        if let Some(value) = icao24 {
            if !self.backend.has_aircraft(value) {
                return Err(fail(422, "no such aircraft in this run"));
            }
        }
        let Some(key) = self.key.as_ref() else {
            return encode(&error_answer("ANTHROPIC_API_KEY is not set"));
        };
        if self.backend.ok_records() == 0 {
            let empty: BTreeSet<String> = BTreeSet::new();
            return encode(&render(
                r#"{"status":"not_enough_evidence","claims":[]}"#,
                &empty,
            ));
        }
        if !limiter.take_slot() {
            return Err(fail(429, "Too many questions; wait a minute"));
        }
        let context = self.backend.context(icao24)?;
        let answer = match self.client.ask(key, &context.text, question, log) {
            Ok(text) => render(&text, &context.cited),
            Err(err) => error_answer(&err.to_string()),
        };
        encode(&answer)
    }
}

/// The envelope run summary: the fields the page reads from an envelope index.
fn envelope_run_summary(index: &RunIndex, key_present: bool) -> Value {
    json!({
        "recording": index.recording,
        "ok_records": index.ok_records,
        "aircraft_count": index.aircraft.len(),
        "bbox": bounding_box(index),
        "budget_reached_at_frame": index.budget_reached_at_frame,
        "duplicate_refs": index.duplicate_refs,
        "key_present": key_present,
        "tagged_aircraft": index.tagged_aircraft(),
        "tag_records_unlisted": index.tag_records_unlisted,
    })
}

/// The envelope aircraft list, tagged aircraft first.
fn envelope_aircraft_list(index: &RunIndex) -> Value {
    let entries: Vec<(bool, Value)> = index
        .aircraft
        .iter()
        .map(|plane| {
            let (min_alt, max_alt) = altitude_range(plane);
            let tags = index.tags_of(&plane.icao24);
            let entry = json!({
                "icao24": plane.icao24,
                "callsign": plane.callsign,
                "points": plane.points.len(),
                "first_tod": plane.points.first().and_then(|p| p.tod_s),
                "last_tod": plane.points.last().and_then(|p| p.tod_s),
                "min_alt_ft": min_alt,
                "max_alt_ft": max_alt,
                "tags": tags
                    .iter()
                    .map(|tag| tag_json(&index.recording, tag))
                    .collect::<Vec<Value>>(),
            });
            (!tags.is_empty(), entry)
        })
        .collect();
    let (tagged, untagged): (Vec<_>, Vec<_>) =
        entries.into_iter().partition(|(has_tag, _)| *has_tag);
    Value::Array(
        tagged
            .into_iter()
            .chain(untagged)
            .map(|(_, entry)| entry)
            .collect(),
    )
}

/// The envelope track of one aircraft.
fn envelope_track(index: &RunIndex, icao24: &str) -> Result<Value, Failure> {
    let Some(plane) = index.aircraft(icao24) else {
        return Err(fail(404, "no such aircraft in this run"));
    };
    let points: Vec<Value> = thin(&plane.points, TRACK_RESPONSE_POINTS)
        .into_iter()
        .map(|point| {
            let raw_ref = RawRef {
                recording: index.recording.clone(),
                key: point.key,
            };
            json!({
                "tod_s": point.tod_s,
                "lat": point.lat,
                "lon": point.lon,
                "alt_ft": point.alt_ft,
                "raw_ref": raw_ref.to_string(),
            })
        })
        .collect();
    Ok(json!({
        "icao24": plane.icao24,
        "callsign": plane.callsign,
        "points": points,
        "thinned_from": plane.points.len(),
    }))
}

/// The envelope line of one record.
fn envelope_record(index: &RunIndex, raw_ref: &str) -> Result<Value, Failure> {
    let Ok(parsed) = RawRef::from_str(raw_ref) else {
        return Err(fail(
            400,
            "raw_ref is not in the form recording:frame.block.record",
        ));
    };
    if parsed.recording != index.recording {
        return Err(fail(404, format!("no record {raw_ref} in this run")));
    }
    match index.read_line(parsed.key) {
        Ok(Some(envelope)) => Ok(json!({"raw_ref": raw_ref, "envelope": envelope})),
        Ok(None) => Err(fail(404, format!("no record {raw_ref} in this run"))),
        Err(_) => Err(fail(500, "the record could not be read")),
    }
}

/// The JSON form of one aircraft tag. Each raw_ref is built from `recording` and the record key.
pub(crate) fn tag_json(recording: &str, tag: &AircraftTag) -> Value {
    let raw_ref = |key| {
        RawRef {
            recording: recording.to_owned(),
            key,
        }
        .to_string()
    };
    json!({
        "tag": tag.kind.id(),
        "code": tag.kind.code(),
        "label": tag.kind.label(),
        "meaning": tag.kind.meaning(),
        "records": tag.records,
        "first_raw_ref": raw_ref(tag.first),
        "first_tod": tag.first_tod_s,
        "last_raw_ref": raw_ref(tag.last),
        "last_tod": tag.last_tod_s,
    })
}

/// The JSON form of an answer. Fails with 500 when the answer cannot be encoded.
fn encode(answer: &AskAnswer) -> Result<Value, Failure> {
    serde_json::to_value(answer).map_err(|_| fail(500, "the answer could not be encoded"))
}

/// [min lon, min lat, max lon, max lat] over every track point, or None when there are none.
fn bounding_box(index: &RunIndex) -> Option<[f64; 4]> {
    let mut bbox: Option<[f64; 4]> = None;
    for point in index.aircraft.iter().flat_map(|plane| plane.points.iter()) {
        bbox = Some(match bbox {
            None => [point.lon, point.lat, point.lon, point.lat],
            Some([min_lon, min_lat, max_lon, max_lat]) => [
                min_lon.min(point.lon),
                min_lat.min(point.lat),
                max_lon.max(point.lon),
                max_lat.max(point.lat),
            ],
        });
    }
    bbox
}

/// The lowest and highest altitude in feet over a track, if any point has one.
fn altitude_range(plane: &Aircraft) -> (Option<f64>, Option<f64>) {
    plane
        .points
        .iter()
        .filter_map(|point| point.alt_ft)
        .fold((None, None), |(low, high), alt| {
            (
                Some(low.map_or(alt, |value: f64| value.min(alt))),
                Some(high.map_or(alt, |value: f64| value.max(alt))),
            )
        })
}

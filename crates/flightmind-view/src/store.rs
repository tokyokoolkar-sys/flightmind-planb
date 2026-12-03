//! The two ways a run folder can be read by a view session. A folder with `envelopes.ndjson` is
//! read by [`RunIndex`]. A folder with `index.duckdb` and no envelope file is read by
//! [`IndexStore`]. The index store checks its counts against `run.json` when it opens, reads the
//! aircraft list and tags once, and takes one DuckDB connection per read from a small pool.
//! Records are fetched from the recording file, which must be linked first.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use flightmind_core::fetch::{FetchError, RecordingFile};
use flightmind_core::index::read::{AircraftRow, Extreme, ExtremeRow, PointRow, TrackIndex};
use flightmind_core::index::schema::{HealthCode, IndexError};
use flightmind_core::index::IndexRow;
use serde_json::{json, Value};

use crate::detect::{squawk_tag, AircraftTag};
use crate::index::{RawRef, RecordKey, RunIndex, TrackPoint, ViewError};
use crate::prompt::{build_context, build_context_from, AircraftDigest, Context};
use crate::session::{fail, tag_json, Failure, TRACK_RESPONSE_POINTS};

/// Most idle DuckDB connections kept for reuse. A read that finds none open a clone of the root.
const POOL_MAX: usize = 4;

/// Most DuckDB connections in use at once. A read that finds this many in use waits for one to
/// be given back.
const MAX_CONNECTIONS: usize = 4;

/// DuckDB worker threads for the index.
const THREADS: u32 = 8;

/// Largest value of a 24-bit ICAO address.
const MAX_ICAO24: u32 = 0xFF_FFFF;

/// Name of the index file in a run folder.
const INDEX_FILE: &str = "index.duckdb";

/// Name of the run summary in a run folder.
const RUN_FILE: &str = "run.json";

/// Name of the envelope file in a run folder.
const ENVELOPES_FILE: &str = "envelopes.ndjson";

/// Refusal for a `run.json` whose `overlays` is not a non-negative integer.
const OVERLAYS_MESSAGE: &str = "run.json does not record a usable overlays count";

/// Refusal for a record of a run that used overlays. Such a record cannot be decoded again from
/// the recording, because the viewer decodes with the built-in specs only.
const OVERLAY_RECORD_MESSAGE: &str =
    "this run used overlays; its records cannot be re-decoded from the recording";

/// The reading side of a view session: the envelope index or the track index.
pub enum Backend {
    /// A run folder with `envelopes.ndjson`.
    Envelopes(RunIndex),
    /// A run folder with `index.duckdb` and no `envelopes.ndjson`.
    Index(Box<IndexStore>),
}

impl From<RunIndex> for Backend {
    fn from(index: RunIndex) -> Backend {
        Backend::Envelopes(index)
    }
}

impl From<IndexStore> for Backend {
    fn from(store: IndexStore) -> Backend {
        Backend::Index(Box::new(store))
    }
}

impl Backend {
    /// True when the run has an aircraft with this lowercase 6-digit ICAO address.
    pub fn has_aircraft(&self, icao24: &str) -> bool {
        match self {
            Backend::Envelopes(index) => index.aircraft(icao24).is_some(),
            Backend::Index(store) => store.plane(icao24).is_some(),
        }
    }

    /// The number of OK records in the run.
    pub fn ok_records(&self) -> u64 {
        match self {
            Backend::Envelopes(index) => index.ok_records,
            Backend::Index(store) => store.ok_records,
        }
    }

    /// The context for a question. `selected` is the aircraft whose track is sent, or None.
    pub fn context(&self, selected: Option<&str>) -> Result<Context, Failure> {
        match self {
            Backend::Envelopes(index) => Ok(build_context(index, selected)),
            Backend::Index(store) => store.context(selected),
        }
    }

    /// The recording file name when records need a recording that is not linked yet, else None.
    pub fn needs_recording(&self) -> Option<String> {
        match self {
            Backend::Envelopes(_) => None,
            Backend::Index(store) => store.needs_recording(),
        }
    }

    /// Links the recording file at `path` to the run. A run with envelopes needs no recording,
    /// so it refuses one with 409.
    pub fn link_recording(&self, path: &Path) -> Result<(), Failure> {
        match self {
            Backend::Envelopes(_) => {
                Err(fail(409, "this run has envelopes; no recording is needed"))
            }
            Backend::Index(store) => store.link(path),
        }
    }
}

/// Opens the run folder `dir`. When the folder has `index.duckdb`, the index is used, and
/// `recording` is linked to it if given. Otherwise a folder with `envelopes.ndjson` is read by the
/// envelope index, which takes no recording. A folder with neither file fails with `NoRun`.
pub fn open_run(dir: &Path, recording: Option<&Path>) -> Result<Backend, ViewError> {
    if dir.join(INDEX_FILE).is_file() {
        let store = IndexStore::open(dir)?;
        if let Some(path) = recording {
            store
                .link(path)
                .map_err(|failure| ViewError::Recording(failure.message))?;
        }
        return Ok(Backend::Index(Box::new(store)));
    }
    if dir.join(ENVELOPES_FILE).is_file() {
        if recording.is_some() {
            return Err(ViewError::Recording(
                "this run has envelopes; no recording is needed".to_owned(),
            ));
        }
        return Ok(Backend::Envelopes(RunIndex::open(dir)?));
    }
    Err(ViewError::NoRun {
        dir: dir.to_path_buf(),
    })
}

/// One aircraft as the index lists it. `raw` is the 24-bit address and `icao24` its text form.
struct IndexedAircraft {
    raw: u32,
    icao24: String,
    callsign: Option<String>,
    points: u64,
    first_tod: Option<f64>,
    last_tod: Option<f64>,
    min_alt_ft: Option<f64>,
    max_alt_ft: Option<f64>,
    tags: Vec<AircraftTag>,
}

/// A run folder whose records are read from `index.duckdb`.
pub struct IndexStore {
    /// Path of the index file, for error messages.
    path: PathBuf,
    /// Connection that makes the clones handed out by the pool.
    root: Mutex<TrackIndex>,
    /// Idle connections, at most `POOL_MAX`.
    pool: Mutex<Vec<TrackIndex>>,
    /// Limits the connections in use to `MAX_CONNECTIONS`.
    gate: Gate,
    /// The `source_file` of the index, which is the recording id in every raw_ref.
    recording: String,
    /// Size of the recording in bytes, as the run recorded it.
    input_bytes: u64,
    /// Spec revision the run recorded.
    spec_rev: String,
    /// OK records of the run, from `records_by_status` in `run.json`.
    ok_records: u64,
    /// `overlays` from `run.json`: the number of overlay files the run loaded. A run with any
    /// cannot be linked to a recording, because the viewer decodes with the built-in specs only.
    overlays: u64,
    /// `envelopes_output.budget_reached_at_frame` from `run.json`, if the run wrote one.
    budget_reached_at_frame: Option<u64>,
    /// Bounding box of every track point.
    bbox: Option<[f64; 4]>,
    /// Tagged records whose aircraft is not listed.
    tag_records_unlisted: u64,
    /// Aircraft in the envelope index's order: most points first, then ICAO24 ascending.
    aircraft: Vec<IndexedAircraft>,
    /// Digests for the question context. Built on a question, then kept. A failed build is not
    /// kept, so the next question tries again.
    digests: Mutex<Option<Arc<Vec<AircraftDigest>>>>,
    /// The recording file, once linked.
    linked: RwLock<Option<Arc<RecordingFile>>>,
}

impl IndexStore {
    /// Opens the index in `dir` and checks it against `run.json`. The index's row count and the
    /// sum of the OK, RECOVERED and QUARANTINED counts must both equal the index's row count, and
    /// `index_output.rows` must match too. Otherwise the index is refused with `IndexMismatch`.
    /// `overlays` in `run.json` must be a non-negative integer, or the run is refused with
    /// `RunFile`.
    pub fn open(dir: &Path) -> Result<IndexStore, ViewError> {
        let run_path = dir.join(RUN_FILE);
        if !run_path.is_file() {
            return Err(ViewError::MissingFile { path: run_path });
        }
        let run_text = std::fs::read_to_string(&run_path)?;
        let run: Value = serde_json::from_str(&run_text).map_err(|_| ViewError::BadRunJson {
            path: run_path.clone(),
        })?;

        let path = dir.join(INDEX_FILE);
        let root = TrackIndex::open_with_threads(&path, THREADS).map_err(index_error)?;
        let meta = root.meta().clone();

        let count = |name: &str| {
            run.pointer(&format!("/records_by_status/{name}"))
                .and_then(Value::as_u64)
        };
        let ok = count("OK");
        let recovered = count("RECOVERED");
        let quarantined = count("QUARANTINED");
        let index_rows = run.pointer("/index_output/rows").and_then(Value::as_u64);
        let total = [ok, recovered, quarantined]
            .into_iter()
            .try_fold(0u64, |sum, part| sum.checked_add(part?));
        if index_rows != Some(meta.rows) || total != Some(meta.rows) {
            return Err(ViewError::IndexMismatch);
        }

        let overlays = run
            .pointer("/overlays")
            .and_then(Value::as_u64)
            .ok_or_else(|| ViewError::RunFile(OVERLAYS_MESSAGE.to_owned()))?;
        let budget_reached_at_frame = run
            .pointer("/envelopes_output/budget_reached_at_frame")
            .and_then(Value::as_u64);
        let aircraft_rows = root.aircraft().map_err(index_error)?;
        let bbox = root.bbox().map_err(index_error)?;
        let tag_records_unlisted = root.tag_records_unlisted().map_err(index_error)?;

        let mut tags_by_icao: HashMap<u32, Vec<AircraftTag>> = HashMap::new();
        for span in root.tag_spans().map_err(index_error)? {
            let Some(kind) = squawk_tag(&span.squawk) else {
                continue;
            };
            let first = &span.first;
            let last = &span.last;
            tags_by_icao
                .entry(span.icao24)
                .or_default()
                .push(AircraftTag {
                    kind,
                    records: span.records,
                    first: key_at(first.frame_index, first.block_index, first.record_index),
                    first_tod_s: first.tod_s,
                    last: key_at(last.frame_index, last.block_index, last.record_index),
                    last_tod_s: last.tod_s,
                });
        }
        for tags in tags_by_icao.values_mut() {
            tags.sort_by_key(|tag| tag.kind);
        }

        let mut aircraft: Vec<IndexedAircraft> = Vec::with_capacity(aircraft_rows.len());
        for row in aircraft_rows {
            let tags = tags_by_icao.remove(&row.icao24).unwrap_or_default();
            aircraft.push(indexed(row, tags));
        }
        aircraft.sort_by(|a, b| {
            b.points
                .cmp(&a.points)
                .then_with(|| a.icao24.cmp(&b.icao24))
        });

        Ok(IndexStore {
            path,
            root: Mutex::new(root),
            pool: Mutex::new(Vec::new()),
            gate: Gate::new(),
            recording: meta.source_file,
            input_bytes: meta.input_bytes,
            spec_rev: meta.spec_rev,
            ok_records: ok.unwrap_or(0),
            overlays,
            budget_reached_at_frame,
            bbox,
            tag_records_unlisted,
            aircraft,
            digests: Mutex::new(None),
            linked: RwLock::new(None),
        })
    }

    /// Links the recording file at `path`. It must be the file the run was made from, with the
    /// run's size and spec revision. A file that fails the check leaves the run unlinked.
    pub fn link(&self, path: &Path) -> Result<(), Failure> {
        if self.overlays > 0 {
            return Err(fail(422, OVERLAY_RECORD_MESSAGE));
        }
        let file = RecordingFile::open(path, &self.recording, self.input_bytes, &self.spec_rev)
            .map_err(link_failure)?;
        let mut slot = self
            .linked
            .write()
            .map_err(|_| fail(500, "the recording link is unavailable"))?;
        *slot = Some(Arc::new(file));
        Ok(())
    }

    /// The recording's id when a recording must be linked before records can be read, else None.
    /// A run with overlays never needs one, because its records cannot be read from a recording.
    pub fn needs_recording(&self) -> Option<String> {
        if self.overlays > 0 {
            return None;
        }
        match self.linked.read() {
            Ok(slot) if slot.is_some() => None,
            _ => Some(self.recording.clone()),
        }
    }

    /// The run summary's index-specific values, in the same shape as the envelope run summary.
    pub fn run_summary(&self, key_present: bool) -> Value {
        json!({
            "recording": self.recording,
            "ok_records": self.ok_records,
            "aircraft_count": self.aircraft.len(),
            "bbox": self.bbox,
            "budget_reached_at_frame": self.budget_reached_at_frame,
            "duplicate_refs": 0,
            "key_present": key_present,
            "tagged_aircraft": self.aircraft.iter().filter(|plane| !plane.tags.is_empty()).count(),
            "tag_records_unlisted": self.tag_records_unlisted,
        })
    }

    /// One entry per aircraft. Tagged aircraft come first, then the rest, each in the index's
    /// order.
    pub fn aircraft_list(&self) -> Value {
        let (tagged, untagged): (Vec<&IndexedAircraft>, Vec<&IndexedAircraft>) = self
            .aircraft
            .iter()
            .partition(|plane| !plane.tags.is_empty());
        Value::Array(
            tagged
                .into_iter()
                .chain(untagged)
                .map(|plane| self.entry(plane))
                .collect(),
        )
    }

    /// The track of one aircraft, thinned as the envelope path thins it. Fails with 404 when the
    /// run has no aircraft with `icao24`.
    pub fn track(&self, icao24: &str) -> Result<Value, Failure> {
        let Some(plane) = self.plane(icao24) else {
            return Err(fail(404, "no such aircraft in this run"));
        };
        let limit = u64::try_from(TRACK_RESPONSE_POINTS).unwrap_or(u64::MAX);
        let (points, total) = self
            .with_connection(|conn| conn.track_thinned(plane.raw, limit))
            .map_err(index_failure)?;
        let points: Vec<Value> = points
            .iter()
            .map(|point| point_json(&self.recording, point))
            .collect();
        Ok(json!({
            "icao24": plane.icao24,
            "callsign": plane.callsign,
            "points": points,
            "thinned_from": total,
        }))
    }

    /// One envelope line, by its raw_ref. The line is read from the linked recording file and
    /// checked against the index row. Fails with 409 for every raw_ref when the run used overlays,
    /// 400 for a malformed raw_ref, 404 for a raw_ref from another recording or with no row, 409
    /// when no recording is linked, and 500 when the
    /// line cannot be read or does not match the row.
    pub fn record(&self, raw_ref: &str) -> Result<Value, Failure> {
        if self.overlays > 0 {
            return Err(fail(409, OVERLAY_RECORD_MESSAGE));
        }
        let Ok(parsed) = RawRef::from_str(raw_ref) else {
            return Err(fail(
                400,
                "raw_ref is not in the form recording:frame.block.record",
            ));
        };
        if parsed.recording != self.recording {
            return Err(fail(404, format!("no record {raw_ref} in this run")));
        }
        let key = parsed.key;
        let row = self
            .with_connection(|conn| conn.record_at(key.frame, key.block, key.record))
            .map_err(index_failure)?;
        let Some(row) = row else {
            return Err(fail(404, format!("no record {raw_ref} in this run")));
        };
        let Some(file) = self.linked_file()? else {
            return Err(fail(409, "link the recording first"));
        };
        let line = file
            .envelope_line(
                row.frame_index,
                row.frame_file_offset,
                row.block_index,
                row.record_index,
            )
            .map_err(read_failure)?;
        let mismatch = || {
            fail(
                500,
                format!("the recording file does not match the index at {raw_ref}"),
            )
        };
        let Some(line) = line else {
            return Err(mismatch());
        };
        let envelope: Value = serde_json::from_slice(&line).map_err(|_| mismatch())?;
        if !line_matches_row(&envelope, &row) {
            return Err(mismatch());
        }
        Ok(json!({"raw_ref": raw_ref, "envelope": envelope}))
    }

    /// The context for a question. `selected` is the aircraft whose track is sent, or None.
    pub fn context(&self, selected: Option<&str>) -> Result<Context, Failure> {
        let digests = self.digests()?;
        let track = |icao24: &str, limit: usize| -> Result<Vec<TrackPoint>, String> {
            let plane = self
                .plane(icao24)
                .ok_or_else(|| format!("no aircraft {icao24} in the index"))?;
            let limit = u64::try_from(limit).unwrap_or(u64::MAX);
            let (points, _) = self
                .with_connection(|conn| conn.track_thinned(plane.raw, limit))
                .map_err(|err| err.to_string())?;
            Ok(points.into_iter().map(track_point).collect())
        };
        build_context_from(
            &self.recording,
            self.ok_records,
            digests.as_slice(),
            selected,
            &track,
        )
        .map_err(|message| fail(500, message))
    }

    /// The aircraft with this ICAO24 text, or None.
    fn plane(&self, icao24: &str) -> Option<&IndexedAircraft> {
        self.aircraft.iter().find(|plane| plane.icao24 == icao24)
    }

    /// One entry of the aircraft list. The keys match the envelope path.
    fn entry(&self, plane: &IndexedAircraft) -> Value {
        json!({
            "icao24": plane.icao24,
            "callsign": plane.callsign,
            "points": plane.points,
            "first_tod": plane.first_tod,
            "last_tod": plane.last_tod,
            "min_alt_ft": plane.min_alt_ft,
            "max_alt_ft": plane.max_alt_ft,
            "tags": plane
                .tags
                .iter()
                .map(|tag| tag_json(&self.recording, tag))
                .collect::<Vec<Value>>(),
        })
    }

    /// The digests of every aircraft, in the envelope index's order. Built on the first call that
    /// finds none kept. Only a success is kept, so a failed build is tried again on the next call.
    /// The cache lock is not held while the digests are built.
    fn digests(&self) -> Result<Arc<Vec<AircraftDigest>>, Failure> {
        let cache_broken = || fail(500, "the digest cache is unavailable");
        let kept = self
            .digests
            .lock()
            .map_err(|_| cache_broken())?
            .as_ref()
            .map(Arc::clone);
        if let Some(digests) = kept {
            return Ok(digests);
        }
        let built = self
            .compute_digests()
            .map(Arc::new)
            .map_err(|err| fail(500, err.to_string()))?;
        let mut slot = self.digests.lock().map_err(|_| cache_broken())?;
        let kept = slot.get_or_insert(built);
        Ok(Arc::clone(kept))
    }

    /// Builds the digests from the index's extremes and first emergency squawks.
    fn compute_digests(&self) -> Result<Vec<AircraftDigest>, IndexError> {
        let extremes = self.with_connection(|conn| conn.extremes())?;
        let firsts = self.with_connection(|conn| conn.squawk_firsts())?;
        let extremes: HashMap<u32, ExtremeRow> =
            extremes.into_iter().map(|row| (row.icao24, row)).collect();
        let mut squawks: HashMap<u32, Vec<(String, RecordKey)>> = HashMap::new();
        for item in firsts {
            let first = &item.first;
            squawks.entry(item.icao24).or_default().push((
                item.squawk,
                key_at(first.frame_index, first.block_index, first.record_index),
            ));
        }
        Ok(self
            .aircraft
            .iter()
            .map(|plane| {
                let row = extremes.get(&plane.raw);
                AircraftDigest {
                    icao24: plane.icao24.clone(),
                    callsign: plane.callsign.clone(),
                    points: plane.points,
                    first_tod: plane.first_tod,
                    last_tod: plane.last_tod,
                    lowest: row.and_then(|row| row.lowest.as_ref()).map(extreme_point),
                    highest: row.and_then(|row| row.highest.as_ref()).map(extreme_point),
                    squawks: squawks.get(&plane.raw).cloned().unwrap_or_default(),
                }
            })
            .collect())
    }

    /// Runs `read` on one connection. At most `MAX_CONNECTIONS` reads hold a connection at once;
    /// a read that finds the limit waits for one. The connection is taken from the pool, or cloned
    /// from the root when the pool is empty. It goes back to the pool after `read`, whether `read`
    /// succeeded or failed, and the slot is released after that.
    fn with_connection<T>(
        &self,
        read: impl FnOnce(&TrackIndex) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        let _slot = self.gate.acquire();
        let idle = self.pool.lock().ok().and_then(|mut pool| pool.pop());
        let conn = match idle {
            Some(conn) => conn,
            None => self.root_clone()?,
        };
        let result = read(&conn);
        if let Ok(mut pool) = self.pool.lock() {
            if pool.len() < POOL_MAX {
                pool.push(conn);
            }
        }
        result
    }

    /// A new connection cloned from the root.
    fn root_clone(&self) -> Result<TrackIndex, IndexError> {
        let root = self.root.lock().map_err(|_| IndexError::Db {
            path: self.path.clone(),
            message: "the index connection lock is poisoned".to_owned(),
        })?;
        root.try_clone()
    }

    /// The linked recording file, or None when none is linked.
    fn linked_file(&self) -> Result<Option<Arc<RecordingFile>>, Failure> {
        let slot = self
            .linked
            .read()
            .map_err(|_| fail(500, "the recording link is unavailable"))?;
        Ok(slot.as_ref().map(Arc::clone))
    }
}

/// Counts the DuckDB connections in use. `acquire` waits while `MAX_CONNECTIONS` are in use.
struct Gate {
    in_use: Mutex<usize>,
    freed: Condvar,
}

/// One connection in use. Dropping it gives the connection's slot back and wakes one waiter.
struct Slot<'a> {
    gate: &'a Gate,
}

impl Gate {
    fn new() -> Gate {
        Gate {
            in_use: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// Waits until fewer than `MAX_CONNECTIONS` are in use, then takes one slot. A poisoned lock
    /// is read anyway, because the count is only a number.
    fn acquire(&self) -> Slot<'_> {
        let mut in_use = self.in_use.lock().unwrap_or_else(PoisonError::into_inner);
        while *in_use >= MAX_CONNECTIONS {
            in_use = self
                .freed
                .wait(in_use)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *in_use = in_use.saturating_add(1);
        Slot { gate: self }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut in_use = self
            .gate
            .in_use
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *in_use = in_use.saturating_sub(1);
        self.gate.freed.notify_one();
    }
}

/// The position of an envelope line, from I131 when both coordinates are numbers, otherwise from
/// I130. This is the rule of `position` in `flightmind-core`'s `index/row.rs`.
fn line_position(line: &Value) -> Option<(f64, f64)> {
    let item = |name: &str| {
        let lat = line
            .pointer(&format!("/asterix/items/{name}/LAT/value"))
            .and_then(Value::as_f64)?;
        let lon = line
            .pointer(&format!("/asterix/items/{name}/LON/value"))
            .and_then(Value::as_f64)?;
        Some((lat, lon))
    };
    item("I131").or_else(|| item("I130"))
}

/// Builds the aircraft entry from one row of the `aircraft` table and its tags.
fn indexed(row: AircraftRow, tags: Vec<AircraftTag>) -> IndexedAircraft {
    IndexedAircraft {
        raw: row.icao24,
        icao24: format!("{:06x}", row.icao24),
        callsign: row.callsign,
        points: row.points,
        first_tod: row.first_tod,
        last_tod: row.last_tod,
        min_alt_ft: row.min_alt_ft,
        max_alt_ft: row.max_alt_ft,
        tags,
    }
}

/// The record key of a row position.
fn key_at(frame: u64, block: u32, record: u32) -> RecordKey {
    RecordKey {
        frame,
        block,
        record,
    }
}

/// The position and altitude of an extreme point.
fn extreme_point(extreme: &Extreme) -> (RecordKey, f64) {
    (
        key_at(
            extreme.frame_index,
            extreme.block_index,
            extreme.record_index,
        ),
        extreme.alt_ft,
    )
}

/// A track point for the question context, from one row of `track_points`.
fn track_point(point: PointRow) -> TrackPoint {
    TrackPoint {
        key: key_at(point.frame_index, point.block_index, point.record_index),
        tod_s: point.tod_s,
        lat: point.lat,
        lon: point.lon,
        alt_ft: point.alt_ft,
        squawk: point.squawk,
    }
}

/// The JSON form of one track point. Its raw_ref names the record it came from.
fn point_json(recording: &str, point: &PointRow) -> Value {
    let raw_ref = RawRef {
        recording: recording.to_owned(),
        key: key_at(point.frame_index, point.block_index, point.record_index),
    }
    .to_string();
    json!({
        "tod_s": point.tod_s,
        "lat": point.lat,
        "lon": point.lon,
        "alt_ft": point.alt_ft,
        "raw_ref": raw_ref,
    })
}

/// The envelope health status name for an index health code.
fn health_name(code: HealthCode) -> &'static str {
    match code {
        HealthCode::Ok => "OK",
        HealthCode::Recovered => "RECOVERED",
        HealthCode::Quarantined => "QUARANTINED",
    }
}

/// True when an envelope line matches the index row it was read for. The line's
/// `provenance.pcap_ts_ns` must equal the row's `pcap_ts_ns`, which identifies the frame in the
/// recording. The line must also match the row's health status, time of day, ICAO24, SAC, SIC and
/// position (I131, else I130). `provenance.frame_index` is not compared: the viewer sets it to the
/// requested index, so it always matches.
fn line_matches_row(line: &Value, row: &IndexRow) -> bool {
    let ts_ok = line
        .pointer("/provenance/pcap_ts_ns")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<u64>().ok())
        == Some(row.pcap_ts_ns);
    let status_ok =
        line.pointer("/health/status").and_then(Value::as_str) == Some(health_name(row.status));
    let tod_ok = line.pointer("/asterix/tod_seconds").and_then(Value::as_f64) == row.tod_s;
    let icao_ok = line
        .pointer("/asterix/items/I080/raw")
        .and_then(Value::as_u64)
        .and_then(|raw| u32::try_from(raw).ok())
        .filter(|raw| *raw <= MAX_ICAO24)
        == row.icao24;
    let sac_ok = line
        .pointer("/asterix/sac")
        .and_then(Value::as_u64)
        .and_then(|sac| u8::try_from(sac).ok())
        == row.sac;
    let sic_ok = line
        .pointer("/asterix/sic")
        .and_then(Value::as_u64)
        .and_then(|sic| u8::try_from(sic).ok())
        == row.sic;
    let position_ok = line_position(line) == row.lat.zip(row.lon);
    ts_ok && status_ok && tod_ok && icao_ok && sac_ok && sic_ok && position_ok
}

/// The error for an index failure at open.
fn index_error(err: IndexError) -> ViewError {
    ViewError::Index(err.to_string())
}

/// The 500 reply for an index failure during a request.
fn index_failure(err: IndexError) -> Failure {
    fail(500, ViewError::Index(err.to_string()).to_string())
}

/// The reply for a recording file that does not match the run. A wrong size or spec revision is
/// the caller's file, so it gets 422. Other failures get 500.
fn link_failure(err: FetchError) -> Failure {
    let status = match err {
        FetchError::WrongSize { .. } | FetchError::SpecMismatch { .. } => 422,
        FetchError::PrefixTooLarge | FetchError::Frame(_) | FetchError::Io(_) => 500,
    };
    fail(status, fetch_message(&err))
}

/// The 500 reply for a recording file that cannot be read for one record.
fn read_failure(err: FetchError) -> Failure {
    fail(500, fetch_message(&err))
}

/// The text for a recording file error.
fn fetch_message(err: &FetchError) -> String {
    match err {
        FetchError::WrongSize { .. } => {
            "the file is not the recording of this run (size)".to_owned()
        }
        FetchError::SpecMismatch { .. } => {
            "the spec revision of this build does not match the run".to_owned()
        }
        FetchError::PrefixTooLarge => "the recording file header is too large to read".to_owned(),
        FetchError::Frame(text) => format!("the recording frame could not be read: {text}"),
        FetchError::Io(err) => format!("the recording file could not be read: {err}"),
    }
}

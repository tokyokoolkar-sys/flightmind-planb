//! Record index over a run folder. A run folder holds `run.json` and `envelopes.ndjson`, with one
//! JSON envelope per line. `RunIndex::open` scans the envelope file once and keeps, for each
//! record, its key and the byte offset of its line. It also builds one track per aircraft.
//! Full envelope lines are read back from the file on demand.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde_json::Value;

use crate::detect::{squawk_tag, summarize, AircraftTag, TaggedRecord};

/// Longest envelope line accepted, in bytes, not counting the line end.
const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Most keyed records a run may hold. `RunIndex::open` refuses a run that goes over this.
const MAX_RECORDS: u64 = 5_000_000;
/// Longest raw_ref text that `RawRef::from_str` accepts, in bytes.
const MAX_RAW_REF_BYTES: usize = 512;
/// Largest value of a 24-bit ICAO address.
const MAX_ICAO24: u32 = 0xFF_FFFF;

/// Errors from opening a run folder, reading envelope lines or parsing a raw_ref.
#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    /// A file the run folder must contain is missing. `path` is the missing file.
    #[error("{} not found; run flightmind clean <input> --out <dir> --envelopes <dir>\\envelopes.ndjson", path.display())]
    MissingFile {
        /// The missing file.
        path: PathBuf,
    },
    /// `run.json` exists but is not valid JSON.
    #[error("run.json at {} is not valid JSON", path.display())]
    BadRunJson {
        /// Path of the unreadable `run.json`.
        path: PathBuf,
    },
    /// `run.json` is valid JSON but a value the viewer needs is missing or unusable. The text names
    /// the value.
    #[error("{0}")]
    RunFile(String),
    /// An envelope line is not valid JSON, is over 1 MiB, or has a malformed provenance field.
    /// `line_number` is 1-based. `read_line` cannot know the line number, so it reports 0.
    #[error("envelopes.ndjson line {line_number} is not valid JSON, is over 1 MiB, or has a malformed provenance field")]
    BadLine {
        /// 1-based line number, or 0 when the number is unknown.
        line_number: u64,
    },
    /// Keyed envelopes name more than one source recording.
    #[error("envelopes.ndjson holds lines from more than one source recording")]
    MixedRecordings,
    /// The run has more keyed records than the limit allows.
    #[error(
        "{records} records is over the 5,000,000 limit; cut a frame range with flightmind extract"
    )]
    TooLarge {
        /// Record count at the point the limit was passed.
        records: u64,
    },
    /// The text is not a valid raw_ref in the form `recording:frame.block.record`.
    #[error("not a valid raw_ref: {0}")]
    BadRawRef(String),
    /// The run folder holds neither `index.duckdb` nor `envelopes.ndjson`. `dir` is the folder.
    #[error("{}: neither index.duckdb nor envelopes.ndjson was found", dir.display())]
    NoRun {
        /// The run folder that was opened.
        dir: PathBuf,
    },
    /// `index.duckdb` does not match the counts in `run.json` of the same folder.
    #[error("index.duckdb does not belong to this run")]
    IndexMismatch,
    /// The track index could not be opened or read. The text is the index error.
    #[error("{0}")]
    Index(String),
    /// The recording file could not be linked to the run. The text says why.
    #[error("{0}")]
    Recording(String),
    /// Reading a file failed.
    #[error("could not read the run folder: {0}")]
    Io(#[from] io::Error),
}

/// Position of one record in a recording: frame, block within the frame, record within the block.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordKey {
    /// Frame index in the recording.
    pub frame: u64,
    /// Block index within the frame.
    pub block: u32,
    /// Record index within the block.
    pub record: u32,
}

/// A citation to one record, written as `recording:frame.block.record`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRef {
    /// Recording id, the `source_file` of the envelope (for example a pcap file name).
    pub recording: String,
    /// Position of the record in that recording.
    pub key: RecordKey,
}

impl fmt::Display for RawRef {
    /// Writes `recording:frame.block.record`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}.{}.{}",
            self.recording, self.key.frame, self.key.block, self.key.record
        )
    }
}

impl FromStr for RawRef {
    type Err = ViewError;

    /// Parses `recording:frame.block.record`. The text is split on the last `:`, so a recording
    /// id may contain `:`. Each number part must be decimal digits only.
    fn from_str(text: &str) -> Result<Self, ViewError> {
        let bad = || ViewError::BadRawRef(text.to_owned());
        if text.len() > MAX_RAW_REF_BYTES {
            return Err(bad());
        }
        let (recording, tail) = text.rsplit_once(':').ok_or_else(bad)?;
        if recording.is_empty() {
            return Err(bad());
        }
        let parts: Vec<&str> = tail.split('.').collect();
        let (frame, block, record) = match parts.as_slice() {
            [frame, block, record] => (*frame, *block, *record),
            _ => return Err(bad()),
        };
        Ok(RawRef {
            recording: recording.to_owned(),
            key: RecordKey {
                frame: parse_digits::<u64>(frame).ok_or_else(bad)?,
                block: parse_digits::<u32>(block).ok_or_else(bad)?,
                record: parse_digits::<u32>(record).ok_or_else(bad)?,
            },
        })
    }
}

/// Parses a part that must be decimal digits only. Rejects signs, spaces and empty text.
fn parse_digits<T: FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<T>().ok()
}

/// One position report of an aircraft, taken from one record.
#[derive(Clone, Debug, PartialEq)]
pub struct TrackPoint {
    /// Record the point comes from.
    pub key: RecordKey,
    /// Time of day in seconds (`asterix.tod_seconds`), if present.
    pub tod_s: Option<f64>,
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Altitude in feet, from the flight level in I145 (value times 100), if present.
    pub alt_ft: Option<f64>,
    /// Mode 3/A squawk code, four octal digits, if present.
    pub squawk: Option<String>,
}

/// One aircraft and its track.
#[derive(Clone, Debug, PartialEq)]
pub struct Aircraft {
    /// 24-bit ICAO address as 6 lowercase hex digits.
    pub icao24: String,
    /// Last non-empty callsign seen, with trailing spaces removed.
    pub callsign: Option<String>,
    /// Track points, sorted by record key, with one point per key.
    pub points: Vec<TrackPoint>,
}

/// An index over one run folder. It holds keys, byte offsets and tracks. Full lines are read
/// from `envelopes_path` when asked for.
#[derive(Debug)]
pub struct RunIndex {
    /// Recording id from the first keyed envelope. Empty when the run has no keyed envelope.
    pub recording: String,
    /// Path of the envelope file that the offsets refer to.
    pub envelopes_path: PathBuf,
    /// Keys with their line offsets, sorted by key, one entry per key.
    records: Vec<(RecordKey, u64)>,
    /// Aircraft with at least one track point. Most points first, then ICAO address ascending.
    pub aircraft: Vec<Aircraft>,
    /// `envelopes_output.budget_reached_at_frame` from `run.json`, if it is a number.
    pub budget_reached_at_frame: Option<u64>,
    /// Keyed lines whose key had already appeared earlier in the file.
    pub duplicate_refs: u64,
    /// Keyed lines with `health.status` equal to `OK`. Duplicates count each time they appear.
    pub ok_records: u64,
    /// Tagged records whose aircraft is not in the list: no ICAO24, or no track point.
    pub tag_records_unlisted: u64,
    /// Tags of each listed aircraft, keyed by ICAO24. Only aircraft with at least one tag appear.
    tags: BTreeMap<String, Vec<AircraftTag>>,
}

impl RunIndex {
    /// Opens the run folder at `run_dir` and indexes its `envelopes.ndjson` in one pass.
    ///
    /// Fails with `MissingFile` when `run.json` or `envelopes.ndjson` is absent, with `BadLine`
    /// on a line that is not JSON or is over 1 MiB, and with `TooLarge` when the run has more
    /// than 5,000,000 keyed records.
    pub fn open(run_dir: &Path) -> Result<RunIndex, ViewError> {
        let run_path = run_dir.join("run.json");
        let envelopes_path = run_dir.join("envelopes.ndjson");
        for path in [&run_path, &envelopes_path] {
            if !path.is_file() {
                return Err(ViewError::MissingFile {
                    path: path.to_path_buf(),
                });
            }
        }

        let run_text = std::fs::read_to_string(&run_path)?;
        let run: Value = serde_json::from_str(&run_text).map_err(|_| ViewError::BadRunJson {
            path: run_path.clone(),
        })?;
        let budget_reached_at_frame = run
            .pointer("/envelopes_output/budget_reached_at_frame")
            .and_then(Value::as_u64);

        let mut scan = Scan::default();
        let mut reader = BufReader::new(File::open(&envelopes_path)?);
        let mut buf = String::new();
        let mut offset: u64 = 0;
        let mut line_number: u64 = 0;
        loop {
            let line_start = offset;
            let next_line = line_number.saturating_add(1);
            let read = read_line_capped(&mut reader, &mut buf).map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    ViewError::BadLine {
                        line_number: next_line,
                    }
                } else {
                    ViewError::Io(e)
                }
            })?;
            if read == 0 {
                break;
            }
            line_number = next_line;
            offset = add_offset(offset, read)?;

            let text = buf.trim_end_matches(['\r', '\n']);
            if text.is_empty() {
                // A blank line is fine only as the last line of the file.
                if reader.fill_buf()?.is_empty() {
                    break;
                }
                return Err(ViewError::BadLine { line_number });
            }
            if text.len() > MAX_LINE_BYTES {
                return Err(ViewError::BadLine { line_number });
            }
            let value: Value =
                serde_json::from_str(text).map_err(|_| ViewError::BadLine { line_number })?;
            scan.add(&value, line_number, line_start)?;
        }

        let mut records = scan.records;
        records.sort_by_key(|(key, _)| *key);
        let mut duplicate_refs: u64 = 0;
        // The sort is stable, so the first line of each key in the file is the one kept.
        records.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                duplicate_refs = duplicate_refs.saturating_add(1);
            }
            same
        });

        let mut aircraft: Vec<Aircraft> = scan.aircraft.into_values().collect();
        for plane in &mut aircraft {
            plane.points.sort_by_key(|point| point.key);
            plane.points.dedup_by_key(|point| point.key);
        }
        aircraft.sort_by(|a, b| {
            b.points
                .len()
                .cmp(&a.points.len())
                .then_with(|| a.icao24.cmp(&b.icao24))
        });

        let mut tags: BTreeMap<String, Vec<AircraftTag>> = BTreeMap::new();
        let mut tag_records_unlisted = scan.tag_records_unlisted;
        for (icao24, tagged) in scan.tags {
            if aircraft.iter().any(|plane| plane.icao24 == icao24) {
                tags.insert(icao24, summarize(tagged));
            } else {
                let count = u64::try_from(tagged.len()).unwrap_or(u64::MAX);
                tag_records_unlisted = tag_records_unlisted.saturating_add(count);
            }
        }

        Ok(RunIndex {
            recording: scan.recording.unwrap_or_default(),
            envelopes_path,
            records,
            aircraft,
            budget_reached_at_frame,
            duplicate_refs,
            ok_records: scan.ok_records,
            tag_records_unlisted,
            tags,
        })
    }

    /// Returns the keyed records as `(key, line offset)`, sorted by key, one entry per key.
    pub fn records(&self) -> &[(RecordKey, u64)] {
        &self.records
    }

    /// Returns the byte offset of the line for `key`, or `None` when the key is not indexed.
    pub fn offset_of(&self, key: RecordKey) -> Option<u64> {
        let index = self.records.binary_search_by_key(&key, |(k, _)| *k).ok()?;
        self.records.get(index).map(|(_, offset)| *offset)
    }

    /// Reads the envelope line for `key` from the file and parses it as JSON.
    ///
    /// Returns `Ok(None)` when the key is not indexed. A line that does not parse gives
    /// `BadLine { line_number: 0 }`. This method re-reads one line and does not know its line
    /// number, so 0 means unknown.
    pub fn read_line(&self, key: RecordKey) -> Result<Option<Value>, ViewError> {
        let Some(offset) = self.offset_of(key) else {
            return Ok(None);
        };
        let mut file = File::open(&self.envelopes_path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(file);
        let mut buf = String::new();
        read_line_capped(&mut reader, &mut buf).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidData {
                ViewError::BadLine { line_number: 0 }
            } else {
                ViewError::Io(e)
            }
        })?;
        let text = buf.trim_end_matches(['\r', '\n']);
        if text.len() > MAX_LINE_BYTES {
            return Err(ViewError::BadLine { line_number: 0 });
        }
        serde_json::from_str::<Value>(text)
            .map(Some)
            .map_err(|_| ViewError::BadLine { line_number: 0 })
    }

    /// Returns the aircraft with this lowercase 6-digit ICAO address, or `None`.
    pub fn aircraft(&self, icao24: &str) -> Option<&Aircraft> {
        self.aircraft.iter().find(|plane| plane.icao24 == icao24)
    }

    /// Returns the tags of the aircraft with this lowercase 6-digit ICAO address, in kind order.
    /// Returns an empty slice when the aircraft has no tags or is not in the list.
    pub fn tags_of(&self, icao24: &str) -> &[AircraftTag] {
        match self.tags.get(icao24) {
            Some(tags) => tags.as_slice(),
            None => &[],
        }
    }

    /// Returns how many listed aircraft have at least one tag.
    pub fn tagged_aircraft(&self) -> usize {
        self.tags.len()
    }
}

/// Accumulates the index while the envelope file is scanned line by line.
#[derive(Default)]
struct Scan {
    recording: Option<String>,
    records: Vec<(RecordKey, u64)>,
    ok_records: u64,
    aircraft: BTreeMap<String, Aircraft>,
    /// Tagged records by ICAO24, in file order. Duplicate lines are kept here and dropped later by
    /// `summarize`.
    tags: BTreeMap<String, Vec<TaggedRecord>>,
    /// Tagged lines with no ICAO24. Duplicate lines count each time, as `ok_records` does.
    tag_records_unlisted: u64,
}

impl Scan {
    /// Adds one parsed envelope line that starts at byte `line_start`.
    fn add(&mut self, value: &Value, line_number: u64, line_start: u64) -> Result<(), ViewError> {
        let Some((key, source)) = record_key(value, line_number)? else {
            return Ok(());
        };
        if self.recording.is_none() {
            self.recording = Some(source);
        } else if self.recording.as_deref() != Some(source.as_str()) {
            return Err(ViewError::MixedRecordings);
        }
        let count = u64::try_from(self.records.len()).unwrap_or(u64::MAX);
        if count >= MAX_RECORDS {
            return Err(ViewError::TooLarge {
                records: MAX_RECORDS.saturating_add(1),
            });
        }

        let is_ok = value.pointer("/health/status").and_then(Value::as_str) == Some("OK");
        if is_ok {
            self.ok_records = self.ok_records.saturating_add(1);
        }
        self.records.push((key, line_start));
        let is_cat21 = value.pointer("/asterix/category").and_then(Value::as_u64) == Some(21);
        if is_ok && is_cat21 {
            add_track(&mut self.aircraft, value, key);
        }
        let status = value.pointer("/health/status").and_then(Value::as_str);
        if is_cat21 && matches!(status, Some("OK" | "RECOVERED")) {
            self.add_tag(value, key);
        }
        Ok(())
    }

    /// Tags one category 21 line whose squawk is 7500, 7600 or 7700. The tag goes to the aircraft
    /// named by its ICAO24, whether or not the aircraft has a track point. A line with no ICAO24
    /// counts in `tag_records_unlisted`.
    fn add_tag(&mut self, value: &Value, key: RecordKey) {
        let Some(kind) = value
            .pointer("/asterix/items/I070/MODE3A/value")
            .and_then(Value::as_str)
            .and_then(squawk_tag)
        else {
            return;
        };
        let Some(icao24) = icao24_of(value) else {
            self.tag_records_unlisted = self.tag_records_unlisted.saturating_add(1);
            return;
        };
        let tod_s = value
            .pointer("/asterix/tod_seconds")
            .and_then(Value::as_f64);
        self.tags
            .entry(icao24)
            .or_default()
            .push(TaggedRecord { kind, key, tod_s });
    }
}

/// Reads the ICAO24 of a line from I080 `raw`, as 6 lowercase hex digits. Returns `None` when the
/// value is missing, not a number, or over 24 bits.
fn icao24_of(value: &Value) -> Option<String> {
    value
        .pointer("/asterix/items/I080/raw")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v <= MAX_ICAO24)
        .map(|v| format!("{v:06x}"))
}

/// Reads the record key and the source file from a line's provenance. Returns `None` when the
/// line has no record position (a fault-only line). Returns `BadLine` when a position field is
/// present but malformed.
fn record_key(value: &Value, line_number: u64) -> Result<Option<(RecordKey, String)>, ViewError> {
    let bad = || ViewError::BadLine { line_number };
    let block_raw = value
        .pointer("/provenance/block_index_in_frame")
        .filter(|v| !v.is_null());
    let record_raw = value
        .pointer("/provenance/record_index_in_block")
        .filter(|v| !v.is_null());
    let (Some(block_raw), Some(record_raw)) = (block_raw, record_raw) else {
        return Ok(None);
    };
    let frame = value
        .pointer("/provenance/frame_index")
        .and_then(Value::as_u64)
        .ok_or_else(bad)?;
    let block = block_raw
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(bad)?;
    let record = record_raw
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(bad)?;
    let source = value
        .pointer("/provenance/source_file")
        .and_then(Value::as_str)
        .ok_or_else(bad)?;
    Ok(Some((
        RecordKey {
            frame,
            block,
            record,
        },
        source.to_owned(),
    )))
}

/// Adds a track point, and a callsign when present, from one OK category 21 line.
///
/// A point creates its aircraft. A line with no position only updates the callsign of an
/// aircraft that already exists.
fn add_track(aircraft: &mut BTreeMap<String, Aircraft>, value: &Value, key: RecordKey) {
    let Some(icao24) = icao24_of(value) else {
        return;
    };
    let callsign = value
        .pointer("/asterix/items/I170/value")
        .and_then(Value::as_str)
        .map(str::trim_end)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let position = position_pair(
        value,
        "/asterix/items/I131/LAT/value",
        "/asterix/items/I131/LON/value",
    )
    .or_else(|| {
        position_pair(
            value,
            "/asterix/items/I130/LAT/value",
            "/asterix/items/I130/LON/value",
        )
    });

    let plane = match position {
        Some((lat, lon)) => {
            let point = TrackPoint {
                key,
                tod_s: value
                    .pointer("/asterix/tod_seconds")
                    .and_then(Value::as_f64),
                lat,
                lon,
                alt_ft: value
                    .pointer("/asterix/items/I145/value")
                    .and_then(Value::as_f64)
                    .map(|flight_level| flight_level * 100.0),
                squawk: value
                    .pointer("/asterix/items/I070/MODE3A/value")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            };
            let plane = aircraft.entry(icao24.clone()).or_insert_with(|| Aircraft {
                icao24: icao24.clone(),
                callsign: None,
                points: Vec::new(),
            });
            plane.points.push(point);
            plane
        }
        None => match aircraft.get_mut(&icao24) {
            Some(plane) => plane,
            None => return,
        },
    };
    if let Some(callsign) = callsign {
        plane.callsign = Some(callsign);
    }
}

/// Returns (lat, lon) when both paths hold numbers.
fn position_pair(value: &Value, lat_path: &str, lon_path: &str) -> Option<(f64, f64)> {
    let lat = value.pointer(lat_path)?.as_f64()?;
    let lon = value.pointer(lon_path)?.as_f64()?;
    Some((lat, lon))
}

/// Reads one line into `buf`, reading at most `MAX_LINE_BYTES` plus the line end. A longer line
/// is cut short, so the caller sees it as over the limit. Returns the bytes read; 0 at end of file.
fn read_line_capped<R: BufRead>(reader: &mut R, buf: &mut String) -> io::Result<usize> {
    buf.clear();
    let cap = (MAX_LINE_BYTES as u64).saturating_add(2);
    reader.by_ref().take(cap).read_line(buf)
}

/// Adds `read` bytes to `offset`, failing if the total would not fit in u64.
fn add_offset(offset: u64, read: usize) -> Result<u64, ViewError> {
    u64::try_from(read)
        .ok()
        .and_then(|n| offset.checked_add(n))
        .ok_or_else(|| io::Error::other("envelope offset overflows u64").into())
}

//! Builds the text context that is sent to the model, from a run index. The context lists every
//! aircraft in the recording and, when one aircraft is selected, its thinned track. Every raw_ref
//! written in the text is returned in `Context::cited`, so an answer can be checked against it.
use std::collections::BTreeSet;

use crate::index::{Aircraft, RawRef, RecordKey, RunIndex, TrackPoint};

/// Most track points kept for the selected aircraft. A longer track is thinned to this many.
pub const MAX_TRACK_POINTS: usize = 400;
/// Largest context text, in bytes.
pub const MAX_PROMPT_CHARS: usize = 150_000;
/// Most distinct squawk codes listed for one aircraft.
pub const MAX_SQUAWKS_PER_AIRCRAFT: usize = 4;

/// Milliseconds in one day. A time of day is wrapped to this range.
const MS_PER_DAY: u64 = 86_400_000;

/// The text sent to the model, and the raw_refs that appear in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// The context text, one item per line. Every line ends with a newline.
    pub text: String,
    /// Every raw_ref written in `text`, in the form `recording:frame.block.record`.
    pub cited: BTreeSet<String>,
}

/// One output line and the raw_refs written on it. `text` includes the line end.
struct Line {
    text: String,
    refs: Vec<String>,
}

impl Line {
    /// Makes a line from its text, which must not include the line end.
    fn new(text: String, refs: Vec<String>) -> Line {
        Line {
            text: format!("{text}\n"),
            refs,
        }
    }
}

/// Builds the context for `index`.
///
/// When `selected` names an aircraft, the text ends with that aircraft's track, thinned to at
/// most `MAX_TRACK_POINTS` points. When `selected` names no aircraft, the text says `SELECTED none`.
/// When `selected` is `None`, the text has no selected section.
///
/// When the text is over `MAX_PROMPT_CHARS`, aircraft lines are removed from the bottom of the
/// list, never the selected aircraft's line, and an `AIRCRAFT_SHOWN` line gives the count shown.
pub fn build_context(index: &RunIndex, selected: Option<&str>) -> Context {
    let recording = index.recording.as_str();
    let recording_text = if recording.is_empty() { "-" } else { recording };
    let header = [
        Line::new(format!("RECORDING {recording_text}"), Vec::new()),
        Line::new(
            format!(
                "OK_RECORDS {} AIRCRAFT {}",
                index.ok_records,
                index.aircraft.len()
            ),
            Vec::new(),
        ),
    ];
    let aircraft_lines: Vec<Line> = index
        .aircraft
        .iter()
        .map(|plane| aircraft_line(recording, plane))
        .collect();
    let selected_pos =
        selected.and_then(|icao| index.aircraft.iter().position(|plane| plane.icao24 == icao));
    let selected_lines = match (
        selected,
        selected_pos.and_then(|pos| index.aircraft.get(pos)),
    ) {
        (None, _) => Vec::new(),
        (Some(_), None) => vec![Line::new("SELECTED none".to_owned(), Vec::new())],
        (Some(_), Some(plane)) => selected_section(recording, plane),
    };

    // Remove aircraft lines from the bottom until the text fits. The selected line stays.
    let total_aircraft = aircraft_lines.len();
    let fixed_bytes = byte_len(header.iter().chain(selected_lines.iter()));
    let mut aircraft_bytes = byte_len(aircraft_lines.iter());
    let mut shown = total_aircraft;
    let mut kept = vec![true; total_aircraft];
    for (position, line) in aircraft_lines.iter().enumerate().rev() {
        let shown_bytes = shown_line_bytes(shown, total_aircraft);
        if fixed_bytes
            .saturating_add(aircraft_bytes)
            .saturating_add(shown_bytes)
            <= MAX_PROMPT_CHARS
        {
            break;
        }
        if Some(position) == selected_pos {
            continue;
        }
        if let Some(flag) = kept.get_mut(position) {
            *flag = false;
        }
        aircraft_bytes = aircraft_bytes.saturating_sub(line.text.len());
        shown = shown.saturating_sub(1);
    }

    let mut text = String::new();
    let mut cited = BTreeSet::new();
    for line in &header {
        push_line(&mut text, &mut cited, line);
    }
    if shown < total_aircraft {
        let shown_line = Line::new(
            format!("AIRCRAFT_SHOWN {shown} OF {total_aircraft}"),
            Vec::new(),
        );
        push_line(&mut text, &mut cited, &shown_line);
    }
    for (line, keep) in aircraft_lines.iter().zip(kept.iter()) {
        if *keep {
            push_line(&mut text, &mut cited, line);
        }
    }
    for line in &selected_lines {
        push_line(&mut text, &mut cited, line);
    }
    Context { text, cited }
}

/// Appends a line to the text and adds its raw_refs to the cited set.
fn push_line(text: &mut String, cited: &mut BTreeSet<String>, line: &Line) {
    text.push_str(&line.text);
    cited.extend(line.refs.iter().cloned());
}

/// Sums the byte lengths of the lines.
fn byte_len<'a>(lines: impl Iterator<Item = &'a Line>) -> usize {
    lines.map(|line| line.text.len()).sum()
}

/// Bytes of the `AIRCRAFT_SHOWN` line, or 0 when every aircraft is shown.
fn shown_line_bytes(shown: usize, total: usize) -> usize {
    if shown < total {
        format!("AIRCRAFT_SHOWN {shown} OF {total}\n").len()
    } else {
        0
    }
}

/// Builds the one-line summary of an aircraft.
fn aircraft_line(recording: &str, plane: &Aircraft) -> Line {
    let points = plane.points.as_slice();
    let icao = plane.icao24.as_str();
    let callsign = plane.callsign.as_deref().unwrap_or("-");
    let first = format_time(points.first().and_then(|p| p.tod_s));
    let last = format_time(points.last().and_then(|p| p.tod_s));
    let lowest = extreme_index(points, false).and_then(|i| points.get(i));
    let highest = extreme_index(points, true).and_then(|i| points.get(i));
    let lowest_ref = lowest.map(|p| ref_of(recording, p.key));
    let highest_ref = highest.map(|p| ref_of(recording, p.key));

    let mut refs: Vec<String> = Vec::new();
    let mut codes: Vec<&str> = Vec::new();
    let mut squawk_items: Vec<String> = Vec::new();
    for point in points {
        let Some(code) = point.squawk.as_deref() else {
            continue;
        };
        if codes.contains(&code) {
            continue;
        }
        if codes.len() >= MAX_SQUAWKS_PER_AIRCRAFT {
            break;
        }
        codes.push(code);
        let raw = ref_of(recording, point.key);
        squawk_items.push(format!("{code}@{raw}"));
        refs.push(raw);
    }
    let squawks = if squawk_items.is_empty() {
        "-".to_owned()
    } else {
        squawk_items.join(",")
    };
    let count = points.len();
    let lowest_alt = format_alt(lowest.and_then(|p| p.alt_ft));
    let highest_alt = format_alt(highest.and_then(|p| p.alt_ft));
    let lowest_at = lowest_ref.as_deref().unwrap_or("-");
    let highest_at = highest_ref.as_deref().unwrap_or("-");
    let text = format!(
        "AIRCRAFT {icao} {callsign} points={count} first={first} last={last} \
         min_alt_ft={lowest_alt} @{lowest_at} max_alt_ft={highest_alt} @{highest_at} \
         squawks={squawks}"
    );
    refs.extend(lowest_ref);
    refs.extend(highest_ref);
    Line::new(text, refs)
}

/// Builds the selected section: the `SELECTED` line, an optional `TRACK_POINTS_SENT` line, and
/// the track block. The track is halved in size until the block fits in `MAX_PROMPT_CHARS`.
fn selected_section(recording: &str, plane: &Aircraft) -> Vec<Line> {
    let mut limit = MAX_TRACK_POINTS;
    let mut track = track_lines(recording, plane, limit);
    while byte_len(track.iter()) > MAX_PROMPT_CHARS && limit > 1 {
        limit = limit.checked_div(2).unwrap_or(1);
        track = track_lines(recording, plane, limit);
    }
    let icao = plane.icao24.as_str();
    let callsign = plane.callsign.as_deref().unwrap_or("-");
    let mut lines = vec![Line::new(format!("SELECTED {icao} {callsign}"), Vec::new())];
    if limit < MAX_TRACK_POINTS {
        let kept = track.len().saturating_sub(1);
        lines.push(Line::new(format!("TRACK_POINTS_SENT {kept}"), Vec::new()));
    }
    lines.extend(track);
    lines
}

/// Builds the track block for one aircraft: a header line, then one line per kept point.
fn track_lines(recording: &str, plane: &Aircraft, limit: usize) -> Vec<Line> {
    let points = plane.points.as_slice();
    let header = format!(
        "TRACK time lat lon alt_ft raw_ref thinned_from={}",
        points.len()
    );
    let mut lines = vec![Line::new(header, Vec::new())];
    for point in thin(points, limit) {
        let raw = ref_of(recording, point.key);
        let time = format_time(point.tod_s);
        let lat = format_coord(point.lat);
        let lon = format_coord(point.lon);
        let alt = format_alt(point.alt_ft);
        let text = format!("{time} {lat} {lon} {alt} {raw}");
        lines.push(Line::new(text, vec![raw]));
    }
    lines
}

/// Picks at most about `limit` points from a track, always keeping the first, the last, the
/// lowest and the highest point. Points are returned in their existing key order.
pub fn thin(points: &[TrackPoint], limit: usize) -> Vec<&TrackPoint> {
    let limit = limit.max(1);
    let count = points.len();
    if count <= limit {
        return points.iter().collect();
    }
    let stride = count.div_ceil(limit);
    // `step_by` starts at point 0, which is the first point.
    let mut keep: BTreeSet<usize> = (0..count).step_by(stride).collect();
    keep.insert(count.saturating_sub(1));
    keep.extend(extreme_index(points, false));
    keep.extend(extreme_index(points, true));
    keep.into_iter().filter_map(|i| points.get(i)).collect()
}

/// Returns the index of the lowest (or highest) point that has an altitude. The first such point
/// wins a tie. Points without an altitude are skipped.
fn extreme_index(points: &[TrackPoint], want_highest: bool) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (position, point) in points.iter().enumerate() {
        let Some(alt) = point.alt_ft.filter(|v| v.is_finite()) else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((_, current)) => {
                if want_highest {
                    alt > current
                } else {
                    alt < current
                }
            }
        };
        if replace {
            best = Some((position, alt));
        }
    }
    best.map(|(position, _)| position)
}

/// Writes a raw_ref for one record of a recording.
fn ref_of(recording: &str, key: RecordKey) -> String {
    RawRef {
        recording: recording.to_owned(),
        key,
    }
    .to_string()
}

/// Writes a time of day as `HH:MM:SS.sssZ`. Returns `-` when the time is missing or negative.
fn format_time(tod_s: Option<f64>) -> String {
    let Some(seconds) = tod_s.filter(|s| s.is_finite() && *s >= 0.0) else {
        return "-".to_owned();
    };
    let total_ms = (seconds * 1000.0).round() as u64;
    let day_ms = total_ms.checked_rem(MS_PER_DAY).unwrap_or(0);
    let hours = day_ms.checked_div(3_600_000).unwrap_or(0);
    let minutes = day_ms
        .checked_div(60_000)
        .unwrap_or(0)
        .checked_rem(60)
        .unwrap_or(0);
    let secs = day_ms
        .checked_div(1_000)
        .unwrap_or(0)
        .checked_rem(60)
        .unwrap_or(0);
    let millis = day_ms.checked_rem(1_000).unwrap_or(0);
    format!("{hours:02}:{minutes:02}:{secs:02}.{millis:03}Z")
}

/// Writes an altitude in feet with no decimals. Returns `-` when the altitude is missing.
fn format_alt(alt_ft: Option<f64>) -> String {
    match alt_ft.filter(|v| v.is_finite()) {
        Some(value) => {
            let rounded = value.round();
            // A value between -0.5 and 0 would print as "-0". Print it as "0" instead.
            let rounded = if rounded == 0.0 { 0.0 } else { rounded };
            format!("{rounded:.0}")
        }
        None => "-".to_owned(),
    }
}

/// Writes a latitude or longitude with 5 decimals.
fn format_coord(value: f64) -> String {
    format!("{value:.5}")
}

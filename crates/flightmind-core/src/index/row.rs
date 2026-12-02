//! One row of the `records` table, made from one envelope.

use serde_json::{Map, Value as Json};

use crate::envelope::Envelope;
use crate::frame::Frame;

use super::schema::HealthCode;

/// The largest ICAO 24-bit aircraft address.
const MAX_ICAO24: u32 = 0xFF_FFFF;

/// I145 gives a flight level. Multiplying by this gives feet.
const FLIGHT_LEVEL_TO_FEET: f64 = 100.0;

#[derive(Debug, Clone, PartialEq)]
pub struct IndexRow {
    pub seq: u64,
    pub frame_index: u64,
    pub block_index: u32,
    pub record_index: u32,
    pub frame_file_offset: u64,
    pub pcap_ts_ns: u64,
    pub status: HealthCode,
    pub category: Option<u8>,
    pub sac: Option<u8>,
    pub sic: Option<u8>,
    pub tod_s: Option<f64>,
    pub icao24: Option<u32>,
    pub callsign: Option<String>,
    pub squawk: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub alt_ft: Option<f64>,
}

impl IndexRow {
    /// The row of one record envelope. Returns None for a block-level fault, which has no record
    /// index and so no row.
    pub fn from_envelope(seq: u64, frame: &Frame, env: &Envelope) -> Option<IndexRow> {
        let block_index = env.provenance.block_index_in_frame?;
        let record_index = env.provenance.record_index_in_block?;
        let items = &env.asterix.items;
        let (lat, lon) = position(items);
        Some(IndexRow {
            seq,
            frame_index: frame.index,
            block_index,
            record_index,
            frame_file_offset: frame.file_offset,
            // The envelope writes `frame.ts_ns` as this decimal string, so the fallback is the
            // same value.
            pcap_ts_ns: env
                .provenance
                .pcap_ts_ns
                .parse::<u64>()
                .unwrap_or(frame.ts_ns),
            status: HealthCode::from(env.health.status),
            category: env.asterix.category,
            sac: env.asterix.sac,
            sic: env.asterix.sic,
            tod_s: env.asterix.tod_seconds,
            icao24: item_value(items, "I080", "/raw")
                .and_then(Json::as_u64)
                .and_then(|raw| u32::try_from(raw).ok())
                .filter(|raw| *raw <= MAX_ICAO24),
            callsign: item_value(items, "I170", "/value")
                .and_then(Json::as_str)
                .map(str::trim_end)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            squawk: item_value(items, "I070", "/MODE3A/value")
                .and_then(Json::as_str)
                .map(str::to_owned),
            lat,
            lon,
            alt_ft: item_value(items, "I145", "/value")
                .and_then(Json::as_f64)
                .map(|flight_level| flight_level * FLIGHT_LEVEL_TO_FEET),
        })
    }
}

/// The value at `path` inside the item `name`, or None when either is missing.
fn item_value<'a>(items: &'a Map<String, Json>, name: &str, path: &str) -> Option<&'a Json> {
    items.get(name)?.pointer(path)
}

/// The latitude and longitude of one item, when both are numbers.
fn position_of_item(items: &Map<String, Json>, item: &str) -> Option<(f64, f64)> {
    let lat = item_value(items, item, "/LAT/value").and_then(Json::as_f64)?;
    let lon = item_value(items, item, "/LON/value").and_then(Json::as_f64)?;
    Some((lat, lon))
}

/// The position from I131 when it is complete, otherwise from I130. Both None when neither is.
fn position(items: &Map<String, Json>) -> (Option<f64>, Option<f64>) {
    match position_of_item(items, "I131").or_else(|| position_of_item(items, "I130")) {
        Some((lat, lon)) => (Some(lat), Some(lon)),
        None => (None, None),
    }
}

//! The layout of the index file: its version, its SQL, the health codes and the errors.
//!
//! The index is a DuckDB file written beside `envelopes.ndjson`. Each record of the envelope file
//! has one row in `records`. The rest of the tables are built from `records` when the index is
//! finished.

use std::path::{Path, PathBuf};

use crate::envelope::HealthStatus;

/// Version of the index layout. A reader refuses a file whose `index_meta.schema_version` is not
/// this value.
pub const INDEX_SCHEMA_VERSION: &str = "1.0.0";

/// Creates the tables that every index has. No value is written in this text: values are bound
/// when rows are inserted.
pub const DDL_CREATE: &str = "CREATE TABLE index_meta (schema_version VARCHAR NOT NULL, source_file VARCHAR NOT NULL, input_bytes UBIGINT NOT NULL, spec_rev VARCHAR NOT NULL, rows UBIGINT NOT NULL, complete BOOLEAN NOT NULL, finished BOOLEAN NOT NULL);
CREATE TABLE records (seq UBIGINT NOT NULL, frame_index UBIGINT NOT NULL, block_index UINTEGER NOT NULL, record_index UINTEGER NOT NULL, frame_file_offset UBIGINT NOT NULL, pcap_ts_ns UBIGINT NOT NULL, status UTINYINT NOT NULL, category UTINYINT, sac UTINYINT, sic UTINYINT, tod_s DOUBLE, icao24 UINTEGER, callsign VARCHAR, squawk VARCHAR, lat DOUBLE, lon DOUBLE, alt_ft DOUBLE);";

/// Builds the derived tables from `records`: `track_points`, `aircraft` and `tag_summary`. It has
/// no bound values, so it runs as a batch. The final `index_meta` update is in
/// [`DDL_FINISH_META`], because that statement takes bound values.
///
/// Status codes: 0 is OK, 1 is RECOVERED, 2 is QUARANTINED (see [`HealthCode`]). Category 21 is
/// ADS-B. Squawks 7500, 7600 and 7700 are the emergency codes.
pub const DDL_FINISH: &str = "CREATE TABLE track_points AS
SELECT seq, frame_index, block_index, record_index, icao24, tod_s, lat, lon, alt_ft, squawk
FROM records
WHERE status = 0 AND category = 21 AND icao24 IS NOT NULL AND lat IS NOT NULL AND lon IS NOT NULL
ORDER BY icao24, seq;
CREATE TABLE aircraft AS
WITH points AS (
    SELECT icao24,
           count(*) AS points,
           min(seq) AS first_seq,
           arg_min(tod_s, seq) AS first_tod,
           arg_max(tod_s, seq) AS last_tod,
           min(alt_ft) AS min_alt_ft,
           max(alt_ft) AS max_alt_ft
    FROM track_points
    GROUP BY icao24
),
named AS (
    SELECT p.icao24, arg_max(r.callsign, r.seq) AS callsign
    FROM points p
    JOIN records r ON r.icao24 = p.icao24 AND r.seq >= p.first_seq
    WHERE r.status = 0 AND r.category = 21 AND r.callsign IS NOT NULL
    GROUP BY p.icao24
),
tags AS (
    SELECT icao24,
           count(*) FILTER (WHERE squawk = '7500') AS squawk_7500,
           count(*) FILTER (WHERE squawk = '7600') AS squawk_7600,
           count(*) FILTER (WHERE squawk = '7700') AS squawk_7700
    FROM records
    WHERE category = 21 AND status IN (0, 1) AND icao24 IS NOT NULL
    GROUP BY icao24
)
SELECT p.icao24,
       p.points::UBIGINT AS points,
       p.first_tod,
       p.last_tod,
       p.min_alt_ft,
       p.max_alt_ft,
       n.callsign,
       COALESCE(t.squawk_7500, 0)::UBIGINT AS squawk_7500,
       COALESCE(t.squawk_7600, 0)::UBIGINT AS squawk_7600,
       COALESCE(t.squawk_7700, 0)::UBIGINT AS squawk_7700
FROM points p
LEFT JOIN named n ON n.icao24 = p.icao24
LEFT JOIN tags t ON t.icao24 = p.icao24
ORDER BY p.icao24;
CREATE TABLE tag_summary AS
SELECT count(*)::UBIGINT AS tag_records_unlisted
FROM records r
WHERE r.category = 21 AND r.status IN (0, 1) AND r.squawk IN ('7500', '7600', '7700')
  AND NOT EXISTS (SELECT 1 FROM aircraft a WHERE a.icao24 = r.icao24);";

/// Marks the index finished. Parameters: `rows` then `complete`.
pub const DDL_FINISH_META: &str = "UPDATE index_meta SET rows = ?, complete = ?, finished = true";

/// The health of a record as the index stores it, in the `status` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HealthCode {
    Ok = 0,
    Recovered = 1,
    Quarantined = 2,
}

impl From<HealthStatus> for HealthCode {
    fn from(status: HealthStatus) -> HealthCode {
        match status {
            HealthStatus::Ok => HealthCode::Ok,
            HealthStatus::Recovered => HealthCode::Recovered,
            HealthStatus::Quarantined => HealthCode::Quarantined,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("{}: {message}", path.display())]
    Db { path: PathBuf, message: String },
    #[error("{} already exists (use --force to replace it)", path.display())]
    Exists { path: PathBuf },
    #[error("{}: schema {found} is not {}", path.display(), INDEX_SCHEMA_VERSION)]
    SchemaMismatch { path: PathBuf, found: String },
    #[error("{} is not finished", path.display())]
    Incomplete { path: PathBuf },
    #[error("limit {0} is out of range")]
    BadLimit(u32),
    #[error("{0}")]
    BadFilter(String),
}

/// The citation of one record, in the form `<recording_file_id>:<frame>.<block>.<record>`.
pub fn raw_ref(source_file: &str, frame: u64, block: u32, record: u32) -> String {
    format!("{source_file}:{frame}.{block}.{record}")
}

/// Builds the error for a DuckDB failure on the file at `path`.
pub(crate) fn db_error(path: &Path, err: duckdb::Error) -> IndexError {
    IndexError::Db {
        path: path.to_path_buf(),
        message: err.to_string(),
    }
}

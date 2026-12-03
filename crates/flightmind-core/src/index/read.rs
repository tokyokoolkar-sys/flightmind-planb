//! Read side of the index. [`TrackIndex::open`] opens a finished index read-only. The queries
//! return the aircraft list, one aircraft's track, and filtered pages of records.
//!
//! Caller values are always bound as parameters. The SQL text holds only fixed statements and
//! `?` placeholders.

use std::path::{Path, PathBuf};

use duckdb::{params_from_iter, AccessMode, Config, Connection, Row, ToSql};

use super::row::IndexRow;
use super::schema::{db_error, HealthCode, IndexError, INDEX_SCHEMA_VERSION};

/// Largest page for [`TrackIndex::page`].
const PAGE_LIMIT_MAX: u32 = 1_000;

/// Largest page for [`TrackIndex::track_page`].
const TRACK_LIMIT_MAX: u32 = 50_000;

/// DuckDB memory limit for the reader.
const MAX_MEMORY: &str = "192MB";

/// DuckDB worker threads for the reader.
const THREADS: i64 = 4;

/// Columns of `records`, in the order [`read_record`] reads them.
const RECORD_SELECT: &str = "SELECT seq, frame_index, block_index, record_index, frame_file_offset, pcap_ts_ns, status, category, sac, sic, tod_s, icao24, callsign, squawk, lat, lon, alt_ft FROM records";

/// Columns of `track_points`, in the order [`read_point`] reads them.
const TRACK_SELECT: &str = "SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk FROM track_points WHERE icao24 = ?";

/// Tagged aircraft first, then by point count, then by address.
const AIRCRAFT_SELECT: &str = "SELECT icao24, points, first_tod, last_tod, min_alt_ft, max_alt_ft, callsign, squawk_7500, squawk_7600, squawk_7700 FROM aircraft ORDER BY (squawk_7500 > 0 OR squawk_7600 > 0 OR squawk_7700 > 0) DESC, points DESC, icao24 ASC";

/// What the `index_meta` table says about the file.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexMeta {
    pub schema_version: String,
    pub source_file: String,
    pub input_bytes: u64,
    pub spec_rev: String,
    pub rows: u64,
    pub complete: bool,
}

/// One aircraft from the `aircraft` table.
#[derive(Debug, Clone, PartialEq)]
pub struct AircraftRow {
    pub icao24: u32,
    pub callsign: Option<String>,
    pub points: u64,
    pub first_tod: Option<f64>,
    pub last_tod: Option<f64>,
    pub min_alt_ft: Option<f64>,
    pub max_alt_ft: Option<f64>,
    pub squawk_7500: u64,
    pub squawk_7600: u64,
    pub squawk_7700: u64,
}

/// One point of a track, from the `track_points` table.
#[derive(Debug, Clone, PartialEq)]
pub struct PointRow {
    pub seq: u64,
    pub frame_index: u64,
    pub block_index: u32,
    pub record_index: u32,
    pub tod_s: Option<f64>,
    pub lat: f64,
    pub lon: f64,
    pub alt_ft: Option<f64>,
    pub squawk: Option<String>,
}

/// Conditions for [`TrackIndex::page`]. Each field that is None or empty adds no condition.
/// `tod_from` and `tod_to` are inclusive.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PageFilter {
    pub icao24: Option<u32>,
    pub status: Option<HealthCode>,
    pub squawks: Vec<String>,
    pub tod_from: Option<f64>,
    pub tod_to: Option<f64>,
}

/// One page of records. `next_after_seq` is the value to pass as `after_seq` for the next page,
/// and is None when the page is short.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub rows: Vec<IndexRow>,
    pub next_after_seq: Option<u64>,
}

/// A finished index file opened for reading.
pub struct TrackIndex {
    conn: Connection,
    path: PathBuf,
    meta: IndexMeta,
}

impl TrackIndex {
    /// Opens the finished index at `path` read-only. Fails with [`IndexError::SchemaMismatch`]
    /// when the schema version is not [`INDEX_SCHEMA_VERSION`], and with [`IndexError::Incomplete`]
    /// when the file is not marked finished.
    pub fn open(path: &Path) -> Result<TrackIndex, IndexError> {
        if !path.is_file() {
            return Err(IndexError::Db {
                path: path.to_path_buf(),
                message: "no index file at this path".to_owned(),
            });
        }
        let config = Config::default()
            .access_mode(AccessMode::ReadOnly)
            .and_then(|config| config.max_memory(MAX_MEMORY))
            .and_then(|config| config.threads(THREADS))
            .and_then(|config| config.enable_external_access(false))
            .and_then(|config| config.enable_autoload_extension(false))
            .map_err(|err| db_error(path, err))?;
        let conn = Connection::open_with_flags(path, config).map_err(|err| db_error(path, err))?;
        let (meta, finished) = read_meta(&conn, path)?;
        if meta.schema_version != INDEX_SCHEMA_VERSION {
            return Err(IndexError::SchemaMismatch {
                path: path.to_path_buf(),
                found: meta.schema_version,
            });
        }
        if !finished {
            return Err(IndexError::Incomplete {
                path: path.to_path_buf(),
            });
        }
        Ok(TrackIndex {
            conn,
            path: path.to_path_buf(),
            meta,
        })
    }

    /// The `index_meta` values read when the index was opened.
    pub fn meta(&self) -> &IndexMeta {
        &self.meta
    }

    /// Every aircraft. Tagged aircraft come first, then the aircraft with more points, then the
    /// lower address.
    pub fn aircraft(&self) -> Result<Vec<AircraftRow>, IndexError> {
        query_rows(&self.conn, &self.path, AIRCRAFT_SELECT, Vec::new(), |row| {
            read_aircraft(row, &self.path)
        })
    }

    /// Up to `limit` track points of one aircraft with `seq` above `after_seq`, in seq order.
    /// `limit` must be 1 to 50,000.
    pub fn track_page(
        &self,
        icao24: u32,
        after_seq: Option<u64>,
        limit: u32,
    ) -> Result<Vec<PointRow>, IndexError> {
        check_limit(limit, TRACK_LIMIT_MAX)?;
        let mut sql = TRACK_SELECT.to_owned();
        let mut params: Vec<Box<dyn ToSql>> = vec![Box::new(icao24)];
        if let Some(after) = after_seq {
            sql.push_str(" AND seq > ?");
            params.push(Box::new(after));
        }
        sql.push_str(" ORDER BY seq ASC LIMIT ?");
        params.push(Box::new(limit));
        query_rows(&self.conn, &self.path, &sql, params, |row| {
            read_point(row, &self.path)
        })
    }

    /// One page of records that match `filter`, with `seq` above `after_seq`, in seq order.
    /// `limit` must be 1 to 1,000. Each squawk must be four digits from 0 to 7, and `tod_from`
    /// must not be above `tod_to`.
    pub fn page(
        &self,
        filter: &PageFilter,
        after_seq: Option<u64>,
        limit: u32,
    ) -> Result<Page, IndexError> {
        check_limit(limit, PAGE_LIMIT_MAX)?;
        check_filter(filter)?;
        let mut clauses: Vec<String> = Vec::new();
        let mut params: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(icao24) = filter.icao24 {
            clauses.push("icao24 = ?".to_owned());
            params.push(Box::new(icao24));
        }
        if let Some(status) = filter.status {
            clauses.push("status = ?".to_owned());
            params.push(Box::new(status as u8));
        }
        if !filter.squawks.is_empty() {
            clauses.push(format!(
                "squawk IN ({})",
                placeholders(filter.squawks.len())
            ));
            params.extend(
                filter
                    .squawks
                    .iter()
                    .map(|squawk| -> Box<dyn ToSql> { Box::new(squawk.clone()) }),
            );
        }
        if let Some(from) = filter.tod_from {
            clauses.push("tod_s >= ?".to_owned());
            params.push(Box::new(from));
        }
        if let Some(to) = filter.tod_to {
            clauses.push("tod_s <= ?".to_owned());
            params.push(Box::new(to));
        }
        if let Some(after) = after_seq {
            clauses.push("seq > ?".to_owned());
            params.push(Box::new(after));
        }
        let mut sql = RECORD_SELECT.to_owned();
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY seq ASC LIMIT ?");
        params.push(Box::new(limit));
        let rows = query_rows(&self.conn, &self.path, &sql, params, |row| {
            read_record(row, &self.path)
        })?;
        let next_after_seq = if rows.len() == limit as usize {
            rows.last().map(|row| row.seq)
        } else {
            None
        };
        Ok(Page {
            rows,
            next_after_seq,
        })
    }

    /// Count of records that are OK (status 0) and ADS-B (category 21).
    pub fn ok_records(&self) -> Result<u64, IndexError> {
        self.conn
            .query_row(
                "SELECT count(*)::UBIGINT FROM records WHERE status = 0 AND category = 21",
                (),
                |row| row.get::<_, u64>(0),
            )
            .map_err(|err| db_error(&self.path, err))
    }

    /// Count of records that carry an emergency squawk but belong to no aircraft in the
    /// `aircraft` table, as written by the writer in `tag_summary`.
    pub fn tag_records_unlisted(&self) -> Result<u64, IndexError> {
        self.conn
            .query_row("SELECT tag_records_unlisted FROM tag_summary", (), |row| {
                row.get::<_, u64>(0)
            })
            .map_err(|err| db_error(&self.path, err))
    }
}

/// Reads the `index_meta` row. The second value is the `finished` flag, which [`IndexMeta`]
/// does not hold.
fn read_meta(conn: &Connection, path: &Path) -> Result<(IndexMeta, bool), IndexError> {
    let (schema_version, source_file, input_bytes, spec_rev, rows, complete, finished): (
        String,
        String,
        u64,
        String,
        u64,
        bool,
        bool,
    ) = conn
        .query_row(
            "SELECT schema_version, source_file, input_bytes, spec_rev, rows, complete, finished FROM index_meta",
            (),
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .map_err(|err| db_error(path, err))?;
    let meta = IndexMeta {
        schema_version,
        source_file,
        input_bytes,
        spec_rev,
        rows,
        complete,
    };
    Ok((meta, finished))
}

fn check_limit(limit: u32, max: u32) -> Result<(), IndexError> {
    if limit == 0 || limit > max {
        return Err(IndexError::BadLimit(limit));
    }
    Ok(())
}

fn check_filter(filter: &PageFilter) -> Result<(), IndexError> {
    for squawk in &filter.squawks {
        let valid = squawk.len() == 4 && squawk.bytes().all(|b| (b'0'..=b'7').contains(&b));
        if !valid {
            return Err(IndexError::BadFilter(format!(
                "squawk {squawk:?} must be four digits from 0 to 7"
            )));
        }
    }
    if let (Some(from), Some(to)) = (filter.tod_from, filter.tod_to) {
        if from.is_nan() || to.is_nan() || from > to {
            return Err(IndexError::BadFilter(format!(
                "tod_from {from} must not be above tod_to {to}"
            )));
        }
    }
    Ok(())
}

/// `count` placeholders separated by commas, for an IN list. The values are bound separately.
fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// Runs `sql` with `params` and maps each row. Rows are read one at a time, so only the mapped
/// rows are held in memory.
fn query_rows<T>(
    conn: &Connection,
    path: &Path,
    sql: &str,
    params: Vec<Box<dyn ToSql>>,
    map: impl Fn(&Row<'_>) -> Result<T, IndexError>,
) -> Result<Vec<T>, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    let mut stmt = conn.prepare(sql).map_err(db)?;
    let mut rows = stmt.query(params_from_iter(params)).map_err(db)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(db)? {
        out.push(map(row)?);
    }
    Ok(out)
}

fn read_record(row: &Row<'_>, path: &Path) -> Result<IndexRow, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    let status: u8 = row.get(6).map_err(db)?;
    Ok(IndexRow {
        seq: row.get(0).map_err(db)?,
        frame_index: row.get(1).map_err(db)?,
        block_index: row.get(2).map_err(db)?,
        record_index: row.get(3).map_err(db)?,
        frame_file_offset: row.get(4).map_err(db)?,
        pcap_ts_ns: row.get(5).map_err(db)?,
        status: health_code(status, path)?,
        category: row.get(7).map_err(db)?,
        sac: row.get(8).map_err(db)?,
        sic: row.get(9).map_err(db)?,
        tod_s: row.get(10).map_err(db)?,
        icao24: row.get(11).map_err(db)?,
        callsign: row.get(12).map_err(db)?,
        squawk: row.get(13).map_err(db)?,
        lat: row.get(14).map_err(db)?,
        lon: row.get(15).map_err(db)?,
        alt_ft: row.get(16).map_err(db)?,
    })
}

fn read_point(row: &Row<'_>, path: &Path) -> Result<PointRow, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    Ok(PointRow {
        seq: row.get(0).map_err(db)?,
        frame_index: row.get(1).map_err(db)?,
        block_index: row.get(2).map_err(db)?,
        record_index: row.get(3).map_err(db)?,
        tod_s: row.get(4).map_err(db)?,
        lat: row.get(5).map_err(db)?,
        lon: row.get(6).map_err(db)?,
        alt_ft: row.get(7).map_err(db)?,
        squawk: row.get(8).map_err(db)?,
    })
}

fn read_aircraft(row: &Row<'_>, path: &Path) -> Result<AircraftRow, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    Ok(AircraftRow {
        icao24: row.get(0).map_err(db)?,
        points: row.get(1).map_err(db)?,
        first_tod: row.get(2).map_err(db)?,
        last_tod: row.get(3).map_err(db)?,
        min_alt_ft: row.get(4).map_err(db)?,
        max_alt_ft: row.get(5).map_err(db)?,
        callsign: row.get(6).map_err(db)?,
        squawk_7500: row.get(7).map_err(db)?,
        squawk_7600: row.get(8).map_err(db)?,
        squawk_7700: row.get(9).map_err(db)?,
    })
}

/// Turns a stored status code back into a [`HealthCode`]. Any other code means the file does not
/// match this reader.
fn health_code(code: u8, path: &Path) -> Result<HealthCode, IndexError> {
    match code {
        0 => Ok(HealthCode::Ok),
        1 => Ok(HealthCode::Recovered),
        2 => Ok(HealthCode::Quarantined),
        other => Err(IndexError::Db {
            path: path.to_path_buf(),
            message: format!("unknown status code {other}"),
        }),
    }
}

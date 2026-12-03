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

/// DuckDB worker threads that [`TrackIndex::open`] asks for.
const DEFAULT_THREADS: u32 = 4;

/// Extent of one aircraft's track: point count, first and last rowid, and the seq of the lowest
/// and highest altitude point (the lowest or highest is None when no point has a finite altitude).
const THIN_EXTENT: &str = "SELECT n, first_row, last_row, lo.seq, (-hi.nseq)::UBIGINT FROM (SELECT count(*)::UBIGINT AS n, min(rowid) AS first_row, max(rowid) AS last_row, min({'alt': alt_ft, 'seq': seq}) FILTER (WHERE isfinite(alt_ft)) AS lo, max({'alt': alt_ft, 'nseq': -(seq::BIGINT)}) FILTER (WHERE isfinite(alt_ft)) AS hi FROM track_points WHERE icao24 = ?)";

/// The keep set of the thinned track, selected by rowid. Valid only when rowid follows
/// (icao24, seq). Parameters: icao24, first rowid, stride, last rowid, lowest seq, highest seq.
const THIN_KEEP_FAST: &str = "SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk, rowid FROM track_points WHERE icao24 = ? AND ((rowid - ?) % ? = 0 OR rowid = ? OR seq = ? OR seq = ?) ORDER BY seq";

/// The same keep set, selected by the position of each point in seq order. It does not depend on
/// rowid. Parameters: icao24, stride, last position, lowest seq, highest seq.
const THIN_KEEP_SLOW: &str = "SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk FROM (SELECT seq, frame_index, block_index, record_index, tod_s, lat, lon, alt_ft, squawk, row_number() OVER (PARTITION BY icao24 ORDER BY seq) - 1 AS pos FROM track_points WHERE icao24 = ?) WHERE pos % ? = 0 OR pos = ? OR seq = ? OR seq = ? ORDER BY seq";

/// Bounding box of every track point: min lon, min lat, max lon, max lat.
const BBOX_SELECT: &str = "SELECT min(lon), min(lat), max(lon), max(lat) FROM track_points";

/// Records with an emergency squawk, first and last per aircraft and squawk. Each span is a
/// struct of seq, frame, block, record and time of day.
const TAG_SPANS_SELECT: &str = "WITH spans AS (SELECT icao24, squawk, count(*)::UBIGINT AS records, min({'seq': seq, 'f': frame_index, 'b': block_index, 'r': record_index, 't': tod_s}) AS first_ref, max({'seq': seq, 'f': frame_index, 'b': block_index, 'r': record_index, 't': tod_s}) AS last_ref FROM records WHERE category = 21 AND status IN (0, 1) AND icao24 IS NOT NULL AND squawk IN ('7500', '7600', '7700') GROUP BY icao24, squawk) SELECT icao24, squawk, records, first_ref.seq, first_ref.f, first_ref.b, first_ref.r, first_ref.t, last_ref.seq, last_ref.f, last_ref.b, last_ref.r, last_ref.t FROM spans ORDER BY icao24, squawk";

/// Lowest and highest altitude point per aircraft. Ties pick the lowest seq for both.
const EXTREMES_SELECT: &str = "SELECT icao24, lo_alt, lo_seq, lo_f, lo_b, lo_r, hi_alt, hi_seq, hi_f, hi_b, hi_r FROM (SELECT icao24, lo.alt AS lo_alt, lo.seq::UBIGINT AS lo_seq, lo.f AS lo_f, lo.b AS lo_b, lo.r AS lo_r, hi.alt AS hi_alt, (-hi.nseq)::UBIGINT AS hi_seq, hi.f AS hi_f, hi.b AS hi_b, hi.r AS hi_r FROM (SELECT icao24, min({'alt': alt_ft, 'seq': seq, 'f': frame_index, 'b': block_index, 'r': record_index}) FILTER (WHERE isfinite(alt_ft)) AS lo, max({'alt': alt_ft, 'nseq': -(seq::BIGINT), 'f': frame_index, 'b': block_index, 'r': record_index}) FILTER (WHERE isfinite(alt_ft)) AS hi FROM track_points GROUP BY icao24)) ORDER BY icao24";

/// The first track point of each squawk code of each aircraft. The track is the `track_points`
/// table, which holds the same points as the viewer's track. Each squawk is ranked by the key of
/// its first point (frame, block, record), and only the first `?` distinct squawks per aircraft
/// are kept. The struct order in `first_ref` makes `min` compare frame, block, record first. The
/// result is ordered by aircraft, then by that key. Parameter: the number of squawks per aircraft.
const SQUAWK_FIRSTS_SELECT: &str = "WITH firsts AS (SELECT icao24, squawk, min({'f': frame_index, 'b': block_index, 'r': record_index, 'seq': seq, 't': tod_s}) AS first_ref FROM track_points WHERE squawk IS NOT NULL GROUP BY icao24, squawk), ranked AS (SELECT icao24, squawk, first_ref, row_number() OVER (PARTITION BY icao24 ORDER BY first_ref.f, first_ref.b, first_ref.r) AS rank_in_aircraft FROM firsts) SELECT icao24, squawk, first_ref.seq, first_ref.f, first_ref.b, first_ref.r, first_ref.t FROM ranked WHERE rank_in_aircraft <= ? ORDER BY icao24, first_ref.f, first_ref.b, first_ref.r";

/// Most distinct squawk codes kept per aircraft by [`TrackIndex::squawk_firsts`]. This is the
/// viewer's `MAX_SQUAWKS_PER_AIRCRAFT` in `prompt.rs`. The two must stay equal.
const SQUAWKS_PER_AIRCRAFT: i64 = 4;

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

/// The position of one record in the index, as seq and file coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct SpanRef {
    pub seq: u64,
    pub frame_index: u64,
    pub block_index: u32,
    pub record_index: u32,
    pub tod_s: Option<f64>,
}

/// The records of one aircraft that carry one emergency squawk, with the first and last of them.
#[derive(Debug, Clone, PartialEq)]
pub struct TagSpan {
    pub icao24: u32,
    pub squawk: String,
    pub records: u64,
    pub first: SpanRef,
    pub last: SpanRef,
}

/// The lowest or highest altitude point of one aircraft.
#[derive(Debug, Clone, PartialEq)]
pub struct Extreme {
    pub alt_ft: f64,
    pub seq: u64,
    pub frame_index: u64,
    pub block_index: u32,
    pub record_index: u32,
}

/// The lowest and highest altitude points of one aircraft. Each is None when the aircraft has no
/// point with a finite altitude.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtremeRow {
    pub icao24: u32,
    pub lowest: Option<Extreme>,
    pub highest: Option<Extreme>,
}

/// The first track point that carries one squawk code of one aircraft.
#[derive(Debug, Clone, PartialEq)]
pub struct SquawkFirst {
    pub icao24: u32,
    pub squawk: String,
    pub first: SpanRef,
}

/// Which read produced a thinned track from [`TrackIndex::track_thinned_with_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThinPath {
    /// The aircraft has no more points than the limit, so every point is returned.
    Unlimited,
    /// The keep set was read by rowid, and it passed the rowid guard.
    Fast,
    /// The window query was used, because the rowid guard failed.
    Fallback,
}

/// The numbers that [`TrackIndex::track_thinned`] needs before it reads the keep set.
struct ThinExtent {
    n: u64,
    first_row: i64,
    last_row: i64,
    lo_seq: Option<u64>,
    hi_seq: Option<u64>,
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
        TrackIndex::open_with_threads(path, DEFAULT_THREADS)
    }

    /// Opens the finished index at `path` read-only, like [`TrackIndex::open`], with `threads`
    /// DuckDB worker threads. The same errors apply.
    pub fn open_with_threads(path: &Path, threads: u32) -> Result<TrackIndex, IndexError> {
        if !path.is_file() {
            return Err(IndexError::Db {
                path: path.to_path_buf(),
                message: "no index file at this path".to_owned(),
            });
        }
        let config = Config::default()
            .access_mode(AccessMode::ReadOnly)
            .and_then(|config| config.max_memory(MAX_MEMORY))
            .and_then(|config| config.threads(i64::from(threads)))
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

    /// A second handle on the same database, for use on another thread. It shares the settings
    /// of this handle.
    pub fn try_clone(&self) -> Result<TrackIndex, IndexError> {
        let conn = self
            .conn
            .try_clone()
            .map_err(|err| db_error(&self.path, err))?;
        Ok(TrackIndex {
            conn,
            path: self.path.clone(),
            meta: self.meta.clone(),
        })
    }

    /// The record with this key, or None when no record has it. Two records with one key are an
    /// error.
    pub fn record_at(
        &self,
        frame_index: u64,
        block_index: u32,
        record_index: u32,
    ) -> Result<Option<IndexRow>, IndexError> {
        let mut sql = RECORD_SELECT.to_owned();
        sql.push_str(" WHERE frame_index = ? AND block_index = ? AND record_index = ? LIMIT 2");
        let params: Vec<Box<dyn ToSql>> = vec![
            Box::new(frame_index),
            Box::new(block_index),
            Box::new(record_index),
        ];
        let mut rows = query_rows(&self.conn, &self.path, &sql, params, |row| {
            read_record(row, &self.path)
        })?;
        if rows.len() > 1 {
            return Err(IndexError::Db {
                path: self.path.clone(),
                message: "two rows for key".to_owned(),
            });
        }
        Ok(rows.pop())
    }

    /// The bounding box of every track point, as `[min_lon, min_lat, max_lon, max_lat]`. None
    /// when the index has no track points.
    pub fn bbox(&self) -> Result<Option<[f64; 4]>, IndexError> {
        let (min_lon, min_lat, max_lon, max_lat): (
            Option<f64>,
            Option<f64>,
            Option<f64>,
            Option<f64>,
        ) = self
            .conn
            .query_row(BBOX_SELECT, (), |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|err| db_error(&self.path, err))?;
        Ok(match (min_lon, min_lat, max_lon, max_lat) {
            (Some(a), Some(b), Some(c), Some(d)) => Some([a, b, c, d]),
            _ => None,
        })
    }

    /// First and last record of each emergency squawk (7500, 7600, 7700) of each aircraft.
    pub fn tag_spans(&self) -> Result<Vec<TagSpan>, IndexError> {
        query_rows(
            &self.conn,
            &self.path,
            TAG_SPANS_SELECT,
            Vec::new(),
            |row| {
                let db = |err: duckdb::Error| db_error(&self.path, err);
                Ok(TagSpan {
                    icao24: row.get(0).map_err(db)?,
                    squawk: row.get(1).map_err(db)?,
                    records: row.get(2).map_err(db)?,
                    first: read_span(row, [3, 4, 5, 6, 7], &self.path)?,
                    last: read_span(row, [8, 9, 10, 11, 12], &self.path)?,
                })
            },
        )
    }

    /// Up to about `limit` points of one aircraft, in seq order, with the total point count. The
    /// points kept are those of the viewer's `prompt::thin`: every `stride`-th point from the
    /// first, the last point, and the first lowest and first highest altitude point. An aircraft
    /// with no points gives an empty vector and a count of 0.
    pub fn track_thinned(
        &self,
        icao24: u32,
        limit: u64,
    ) -> Result<(Vec<PointRow>, u64), IndexError> {
        let (points, total, _) = self.track_thinned_with_path(icao24, limit)?;
        Ok((points, total))
    }

    /// The same result as [`TrackIndex::track_thinned`], and the path that found it: see
    /// [`ThinPath`].
    pub fn track_thinned_with_path(
        &self,
        icao24: u32,
        limit: u64,
    ) -> Result<(Vec<PointRow>, u64, ThinPath), IndexError> {
        let limit = limit.max(1);
        let extent = self.thin_extent(icao24)?;
        if extent.n == 0 {
            return Ok((Vec::new(), 0, ThinPath::Unlimited));
        }
        if extent.n <= limit {
            let mut sql = TRACK_SELECT.to_owned();
            sql.push_str(" ORDER BY seq ASC");
            let params: Vec<Box<dyn ToSql>> = vec![Box::new(icao24)];
            let points = query_rows(&self.conn, &self.path, &sql, params, |row| {
                read_point(row, &self.path)
            })?;
            return Ok((points, extent.n, ThinPath::Unlimited));
        }
        let stride = extent.n.div_ceil(limit);
        let (points, path) = match self.thin_fast(icao24, &extent, stride)? {
            Some(points) => (points, ThinPath::Fast),
            None => (
                self.thin_fallback(icao24, &extent, stride)?,
                ThinPath::Fallback,
            ),
        };
        Ok((points, extent.n, path))
    }

    /// The lowest and highest altitude point of every aircraft, in address order.
    pub fn extremes(&self) -> Result<Vec<ExtremeRow>, IndexError> {
        query_rows(&self.conn, &self.path, EXTREMES_SELECT, Vec::new(), |row| {
            let db = |err: duckdb::Error| db_error(&self.path, err);
            Ok(ExtremeRow {
                icao24: row.get(0).map_err(db)?,
                lowest: read_extreme(row, [1, 2, 3, 4, 5], &self.path)?,
                highest: read_extreme(row, [6, 7, 8, 9, 10], &self.path)?,
            })
        })
    }

    /// The first track point of each distinct squawk code of each aircraft, for the squawk list
    /// of the question context. Every code counts, not only the emergency codes. Only track
    /// points count: OK, category 21, with an ICAO24 and a position. At most four codes per
    /// aircraft are listed, in the order of their first point (frame, block, record). Results are
    /// grouped by aircraft in ICAO24 order.
    pub fn squawk_firsts(&self) -> Result<Vec<SquawkFirst>, IndexError> {
        let params: Vec<Box<dyn ToSql>> = vec![Box::new(SQUAWKS_PER_AIRCRAFT)];
        query_rows(
            &self.conn,
            &self.path,
            SQUAWK_FIRSTS_SELECT,
            params,
            |row| {
                let db = |err: duckdb::Error| db_error(&self.path, err);
                Ok(SquawkFirst {
                    icao24: row.get(0).map_err(db)?,
                    squawk: row.get(1).map_err(db)?,
                    first: read_span(row, [2, 3, 4, 5, 6], &self.path)?,
                })
            },
        )
    }

    /// The count, rowid range and altitude extremes of one aircraft's track.
    fn thin_extent(&self, icao24: u32) -> Result<ThinExtent, IndexError> {
        let (n, first_row, last_row, lo_seq, hi_seq): (
            u64,
            Option<i64>,
            Option<i64>,
            Option<u64>,
            Option<u64>,
        ) = self
            .conn
            .query_row(THIN_EXTENT, (icao24,), |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|err| db_error(&self.path, err))?;
        Ok(ThinExtent {
            n,
            first_row: first_row.unwrap_or(0),
            last_row: last_row.unwrap_or(0),
            lo_seq,
            hi_seq,
        })
    }

    /// The keep set read by rowid. The result is None when the rowid check fails, and the caller
    /// must use [`TrackIndex::thin_fallback`]. The check: the block of rowids is contiguous, the
    /// rowids rise with seq, the lowest and highest altitude points are in the result, and the
    /// result has exactly the number of points the rule keeps.
    fn thin_fast(
        &self,
        icao24: u32,
        extent: &ThinExtent,
        stride: u64,
    ) -> Result<Option<Vec<PointRow>>, IndexError> {
        let n = to_i64(extent.n, &self.path)?;
        let stride = to_i64(stride, &self.path)?;
        let params: Vec<Box<dyn ToSql>> = vec![
            Box::new(icao24),
            Box::new(extent.first_row),
            Box::new(stride),
            Box::new(extent.last_row),
            Box::new(extent.lo_seq),
            Box::new(extent.hi_seq),
        ];
        let keyed = query_rows(&self.conn, &self.path, THIN_KEEP_FAST, params, |row| {
            let rowid: i64 = row.get(9).map_err(|err| db_error(&self.path, err))?;
            Ok((read_point(row, &self.path)?, rowid))
        })?;

        let last_position = n.saturating_sub(1);
        let contiguous = extent.last_row.saturating_sub(extent.first_row) == last_position;
        let rising = keyed.windows(2).all(|pair| match pair {
            [a, b] => a.1 < b.1,
            _ => true,
        });
        if !contiguous || !rising {
            return Ok(None);
        }

        // Positions of the lowest and highest altitude points, from their rowids.
        let mut extra = vec![last_position];
        for seq in [extent.lo_seq, extent.hi_seq].into_iter().flatten() {
            match keyed.iter().find(|(point, _)| point.seq == seq) {
                Some((_, rowid)) => extra.push(rowid.saturating_sub(extent.first_row)),
                None => return Ok(None),
            }
        }
        extra.sort_unstable();
        extra.dedup();

        let Some(multiples) = last_position.checked_div(stride) else {
            return Ok(None);
        };
        let multiples = multiples.saturating_add(1);
        let off_stride = extra
            .iter()
            .filter(|pos| pos.checked_rem(stride) != Some(0))
            .count();
        let expected = multiples.saturating_add(i64::try_from(off_stride).unwrap_or(i64::MAX));
        if i64::try_from(keyed.len()).ok() != Some(expected) {
            return Ok(None);
        }
        let all_kept = keyed.iter().all(|(_, rowid)| {
            let pos = rowid.saturating_sub(extent.first_row);
            pos.checked_rem(stride) == Some(0) || pos == last_position || extra.contains(&pos)
        });
        if !all_kept {
            return Ok(None);
        }
        Ok(Some(keyed.into_iter().map(|(point, _)| point).collect()))
    }

    /// The same keep set as [`TrackIndex::thin_fast`], found by the position of each point in seq
    /// order. It does not rely on rowid.
    fn thin_fallback(
        &self,
        icao24: u32,
        extent: &ThinExtent,
        stride: u64,
    ) -> Result<Vec<PointRow>, IndexError> {
        let stride = to_i64(stride, &self.path)?;
        let last_position = to_i64(extent.n.saturating_sub(1), &self.path)?;
        let params: Vec<Box<dyn ToSql>> = vec![
            Box::new(icao24),
            Box::new(stride),
            Box::new(last_position),
            Box::new(extent.lo_seq),
            Box::new(extent.hi_seq),
        ];
        query_rows(&self.conn, &self.path, THIN_KEEP_SLOW, params, |row| {
            read_point(row, &self.path)
        })
    }
}

/// A row position as a DuckDB BIGINT. Fails for a value above `i64::MAX`.
fn to_i64(value: u64, path: &Path) -> Result<i64, IndexError> {
    i64::try_from(value).map_err(|_| IndexError::Db {
        path: path.to_path_buf(),
        message: format!("{value} is too large for a row position"),
    })
}

/// Reads one span struct from five consecutive columns: seq, frame, block, record, tod.
fn read_span(row: &Row<'_>, cols: [usize; 5], path: &Path) -> Result<SpanRef, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    let [seq, frame, block, record, tod] = cols;
    Ok(SpanRef {
        seq: row.get(seq).map_err(db)?,
        frame_index: row.get(frame).map_err(db)?,
        block_index: row.get(block).map_err(db)?,
        record_index: row.get(record).map_err(db)?,
        tod_s: row.get(tod).map_err(db)?,
    })
}

/// Reads one extreme from five columns: altitude, seq, frame, block, record. Returns None when
/// the altitude is NULL, which means the aircraft has no finite altitude.
fn read_extreme(
    row: &Row<'_>,
    cols: [usize; 5],
    path: &Path,
) -> Result<Option<Extreme>, IndexError> {
    let db = |err: duckdb::Error| db_error(path, err);
    let [alt, seq, frame, block, record] = cols;
    let alt: Option<f64> = row.get(alt).map_err(db)?;
    let seq: Option<u64> = row.get(seq).map_err(db)?;
    let frame: Option<u64> = row.get(frame).map_err(db)?;
    let block: Option<u32> = row.get(block).map_err(db)?;
    let record: Option<u32> = row.get(record).map_err(db)?;
    Ok(match (alt, seq, frame, block, record) {
        (Some(alt_ft), Some(seq), Some(frame_index), Some(block_index), Some(record_index)) => {
            Some(Extreme {
                alt_ft,
                seq,
                frame_index,
                block_index,
                record_index,
            })
        }
        _ => None,
    })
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

#[cfg(test)]
mod thinned_plan_tests {
    //! The rowid fast path and the position fallback of `track_thinned` must keep the same points.
    //! They are private, so this test sits inside the module.

    use std::error::Error;
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::index::write::IndexWriter;

    fn row(seq: u64, icao24: u32, alt_ft: Option<f64>) -> IndexRow {
        IndexRow {
            seq,
            frame_index: seq,
            block_index: 0,
            record_index: 0,
            frame_file_offset: 0,
            pcap_ts_ns: 0,
            status: HealthCode::Ok,
            category: Some(21),
            sac: None,
            sic: None,
            tod_s: Some(seq as f64),
            icao24: Some(icao24),
            callsign: None,
            squawk: None,
            lat: Some(50.0),
            lon: Some(-1.0),
            alt_ft,
        }
    }

    /// Aircraft 0x3FF, then aircraft 0x400 with 50 points, interleaved by seq. Aircraft 0x400
    /// has its lowest altitude first at point 7 and its highest first at point 4, and a missing
    /// and a NaN altitude.
    fn fixture() -> Vec<IndexRow> {
        let mut rows = Vec::new();
        let mut k: u64 = 0;
        for seq in 0..60_u64 {
            if seq % 6 == 5 {
                rows.push(row(seq, 0x3FF, Some(seq as f64)));
            } else {
                let alt = match k {
                    3 => None,
                    9 => Some(f64::NAN),
                    _ => Some((k.saturating_mul(37).saturating_add(5) % 11) as f64 * 100.0),
                };
                rows.push(row(seq, 0x400, alt));
                k = k.saturating_add(1);
            }
        }
        rows
    }

    #[test]
    fn track_thinned_guard_and_fallback_agree() -> Result<(), Box<dyn Error>> {
        let dir = std::env::temp_dir().join(format!("fm-thin-plan-{}", std::process::id()));
        fs::create_dir_all(&dir)?;
        let outcome = check_plan(&dir.join("index.duckdb"));
        let _ = fs::remove_dir_all(&dir);
        outcome
    }

    fn check_plan(path: &Path) -> Result<(), Box<dyn Error>> {
        let mut writer = IndexWriter::create(path, "input.pcap", 0, "rev-1")?;
        for record in fixture() {
            writer.append(record)?;
        }
        writer.finish(true)?;

        let index = TrackIndex::open(path)?;
        for limit in [1_u64, 7, 19] {
            let extent = index.thin_extent(0x400)?;
            let stride = extent.n.div_ceil(limit);
            let Some(fast) = index.thin_fast(0x400, &extent, stride)? else {
                return Err(
                    format!("the rowid guard failed on the fixture at limit {limit}").into(),
                );
            };
            let slow = index.thin_fallback(0x400, &extent, stride)?;
            // Compared as Debug text: a NaN altitude is not equal to itself under PartialEq.
            let as_text = |points: &[PointRow]| {
                points
                    .iter()
                    .map(|point| format!("{point:?}"))
                    .collect::<Vec<_>>()
            };
            if as_text(&fast) != as_text(&slow) {
                return Err(format!("fast path and fallback differ at limit {limit}").into());
            }
        }
        Ok(())
    }
}

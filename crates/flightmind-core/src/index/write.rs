//! Writes an index file. Rows go into `<name>.partial` as they are appended. [`IndexWriter::finish`]
//! builds the derived tables, closes the file and renames it to `<name>`, so a file with the final
//! name is always finished.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use duckdb::{params, Config, Connection};
use serde::{Deserialize, Serialize};

use crate::sink::envelopes::partial_path_of;

use super::row::IndexRow;
use super::schema::{
    db_error, IndexError, DDL_CREATE, DDL_FINISH, DDL_FINISH_META, INDEX_SCHEMA_VERSION,
};

/// Rows held in memory before they are written to `records` in one appender batch.
const BATCH_ROWS: usize = 122_880;

/// DuckDB memory limit for the writer.
const MAX_MEMORY: &str = "192MB";

/// DuckDB worker threads for the writer.
const THREADS: i64 = 2;

/// A CHECKPOINT runs after every this many batch flushes, so the write-ahead log stays small.
const CHECKPOINT_EVERY_FLUSHES: u64 = 16;

/// What [`IndexWriter::finish`] reports about the finished file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexOutput {
    pub schema_version: String,
    pub rows: u64,
    pub aircraft: u64,
}

pub struct IndexWriter {
    conn: Connection,
    final_path: PathBuf,
    partial_path: PathBuf,
    /// Rows not yet written to the file.
    batch: Vec<IndexRow>,
    /// Rows appended so far, written or not.
    rows: u64,
    /// Batches written so far. Drives the periodic CHECKPOINT.
    flushes: u64,
}

impl IndexWriter {
    /// Creates `<final_path>.partial` with the index tables and the `index_meta` row. Fails with
    /// [`IndexError::Exists`] when `final_path` already exists. A leftover `.partial` or
    /// `.partial.wal` from a cancelled run is removed first.
    pub fn create(
        final_path: &Path,
        source_file: &str,
        input_bytes: u64,
        spec_rev: &str,
    ) -> Result<IndexWriter, IndexError> {
        if final_path.exists() {
            return Err(IndexError::Exists {
                path: final_path.to_path_buf(),
            });
        }
        for leftover in partial_paths(final_path) {
            match fs::remove_file(&leftover) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(IndexError::Db {
                        path: leftover,
                        message: err.to_string(),
                    })
                }
            }
        }
        let partial_path = partial_path_of(final_path);
        let config = Config::default()
            .max_memory(MAX_MEMORY)
            .and_then(|config| config.threads(THREADS))
            .map_err(|err| db_error(&partial_path, err))?;
        let conn = Connection::open_with_flags(&partial_path, config)
            .map_err(|err| db_error(&partial_path, err))?;
        conn.execute_batch(DDL_CREATE)
            .map_err(|err| db_error(&partial_path, err))?;
        conn.execute(
            "INSERT INTO index_meta (schema_version, source_file, input_bytes, spec_rev, rows, complete, finished) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                INDEX_SCHEMA_VERSION,
                source_file,
                input_bytes,
                spec_rev,
                0_u64,
                false,
                false,
            ),
        )
        .map_err(|err| db_error(&partial_path, err))?;
        Ok(IndexWriter {
            conn,
            final_path: final_path.to_path_buf(),
            partial_path,
            batch: Vec::with_capacity(BATCH_ROWS),
            rows: 0,
            flushes: 0,
        })
    }

    /// Adds one row. The batch is written when it reaches [`BATCH_ROWS`].
    pub fn append(&mut self, row: IndexRow) -> Result<(), IndexError> {
        self.batch.push(row);
        self.rows = self.rows.saturating_add(1);
        if self.batch.len() >= BATCH_ROWS {
            self.flush()?;
        }
        Ok(())
    }

    /// Rows appended so far.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// Writes the held rows, builds the derived tables and marks the index finished with
    /// `complete`. Then closes the file and renames it to the final path.
    pub fn finish(self, complete: bool) -> Result<IndexOutput, IndexError> {
        let mut this = self;
        this.flush()?;
        let rows = this.rows;
        let partial_path = this.partial_path.clone();
        this.conn
            .execute_batch(DDL_FINISH)
            .map_err(|err| db_error(&partial_path, err))?;
        this.conn
            .execute(DDL_FINISH_META, (rows, complete))
            .map_err(|err| db_error(&partial_path, err))?;
        let aircraft: i64 = this
            .conn
            .query_row("SELECT count(*) FROM aircraft", (), |row| row.get(0))
            .map_err(|err| db_error(&partial_path, err))?;
        this.conn
            .execute_batch("CHECKPOINT")
            .map_err(|err| db_error(&partial_path, err))?;
        let IndexWriter {
            conn,
            final_path,
            partial_path,
            ..
        } = this;
        conn.close()
            .map_err(|(_conn, err)| db_error(&partial_path, err))?;
        fs::rename(&partial_path, &final_path).map_err(|err| IndexError::Db {
            path: final_path.clone(),
            message: err.to_string(),
        })?;
        let aircraft = u64::try_from(aircraft).map_err(|_| IndexError::Db {
            path: final_path,
            message: format!("aircraft count {aircraft} is negative"),
        })?;
        Ok(IndexOutput {
            schema_version: INDEX_SCHEMA_VERSION.to_owned(),
            rows,
            aircraft,
        })
    }

    /// Appends the held rows to `records` through one DuckDB appender, then clears the batch.
    /// Every `CHECKPOINT_EVERY_FLUSHES` flushes, the write-ahead log is checkpointed.
    fn flush(&mut self) -> Result<(), IndexError> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let mut app = self
            .conn
            .appender("records")
            .map_err(|err| db_error(&self.partial_path, err))?;
        for row in &self.batch {
            let status = row.status as u8;
            app.append_row(params![
                row.seq,
                row.frame_index,
                row.block_index,
                row.record_index,
                row.frame_file_offset,
                row.pcap_ts_ns,
                status,
                row.category,
                row.sac,
                row.sic,
                row.tod_s,
                row.icao24,
                row.callsign,
                row.squawk,
                row.lat,
                row.lon,
                row.alt_ft,
            ])
            .map_err(|err| db_error(&self.partial_path, err))?;
        }
        app.flush()
            .map_err(|err| db_error(&self.partial_path, err))?;
        drop(app);
        self.batch.clear();
        self.flushes = self.flushes.saturating_add(1);
        if self.flushes.checked_rem(CHECKPOINT_EVERY_FLUSHES) == Some(0) {
            self.conn
                .execute_batch("CHECKPOINT")
                .map_err(|err| db_error(&self.partial_path, err))?;
        }
        Ok(())
    }
}

/// The two files a writer may leave behind: `<final>.partial` and its DuckDB write-ahead log.
pub fn partial_paths(final_path: &Path) -> [PathBuf; 2] {
    let partial = partial_path_of(final_path);
    let mut wal = partial.as_os_str().to_os_string();
    wal.push(".wal");
    [partial, PathBuf::from(wal)]
}

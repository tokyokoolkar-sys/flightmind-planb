//! The index: a DuckDB file beside `envelopes.ndjson` with one row per record, and tables built
//! from those rows. This module writes the index. Reading is in [`read`].

pub mod read;
pub mod row;
pub mod schema;
pub mod write;

pub use row::IndexRow;
pub use schema::{
    raw_ref, HealthCode, IndexError, DDL_CREATE, DDL_FINISH, DDL_FINISH_META, INDEX_SCHEMA_VERSION,
};
pub use write::{partial_paths, IndexOutput, IndexWriter};

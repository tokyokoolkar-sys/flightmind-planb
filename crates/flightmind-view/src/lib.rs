//! FlightMind view: a read-only record index over a run folder written by `flightmind clean` or
//! `flightmind extract`.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
pub mod claude;
pub mod detect;
pub mod evidence;
pub mod index;
pub mod prompt;
pub mod server;
pub mod session;
pub mod store;

pub use index::{Aircraft, RawRef, RecordKey, RunIndex, TrackPoint, ViewError};
pub use store::{open_run, Backend, IndexStore};

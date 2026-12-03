//! FlightMind core library: parsing and analysis of recorded ASTERIX CAT021 data.

#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

pub mod bits;
pub mod block;
pub mod clean;
pub mod codec;
pub mod envelope;
pub mod fault;
pub mod fetch;
pub mod flat;
pub mod frame;
#[cfg(feature = "index")]
pub mod index;
pub mod sink;
pub mod spec;
pub mod summary;
#[cfg(feature = "testkit")]
pub mod testkit;

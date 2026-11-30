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
pub mod fault;
pub mod spec;

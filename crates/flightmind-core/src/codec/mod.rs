//! Decoding of ASTERIX records into values (ADR-001, state machine B).
pub mod decode;
pub mod encode;
pub mod value;

pub use decode::decode_record;
pub use value::{DecodeCtx, Record, RecordFault, Value};

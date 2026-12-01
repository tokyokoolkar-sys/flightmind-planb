//! Chooses which envelopes go to `faults.jsonl`.
//!
//! An envelope goes there when one of its faults has error severity. Those are the faults that
//! quarantine a frame. Warnings and info faults stay out of this file and are only counted.
use crate::envelope::Envelope;
use crate::fault::Severity;

/// True when at least one fault of the envelope has error severity.
pub fn is_error_envelope(envelope: &Envelope) -> bool {
    envelope
        .health
        .faults
        .iter()
        .any(|fault| fault.code.severity() == Severity::Error)
}

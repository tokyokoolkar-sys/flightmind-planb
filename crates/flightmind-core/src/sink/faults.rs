//! Chooses which envelopes go to `faults.jsonl`.
//!
//! An envelope goes there when its health status is `RECOVERED` or `QUARANTINED` (ADR-001, output
//! files). That includes a recovered record whose only fault is a warning. Envelopes with status
//! `OK` stay out, and so do info faults and padding, which produce no envelope.
use crate::envelope::{Envelope, HealthStatus};

/// True when the envelope's health status is `RECOVERED` or `QUARANTINED`.
pub fn is_faults_envelope(envelope: &Envelope) -> bool {
    matches!(
        envelope.health.status,
        HealthStatus::Recovered | HealthStatus::Quarantined
    )
}

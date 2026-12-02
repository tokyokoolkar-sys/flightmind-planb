//! Event rules that tag single records (ADR-004). Only the emergency squawk rule exists.

use std::collections::BTreeMap;

use crate::index::RecordKey;

/// The kind of event a record was tagged with.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TagKind {
    /// Mode 3/A code 7500.
    Squawk7500,
    /// Mode 3/A code 7600.
    Squawk7600,
    /// Mode 3/A code 7700.
    Squawk7700,
}

impl TagKind {
    /// "squawk_7500" | "squawk_7600" | "squawk_7700"
    pub fn id(self) -> &'static str {
        match self {
            TagKind::Squawk7500 => "squawk_7500",
            TagKind::Squawk7600 => "squawk_7600",
            TagKind::Squawk7700 => "squawk_7700",
        }
    }

    /// "7500" | "7600" | "7700"
    pub fn code(self) -> &'static str {
        match self {
            TagKind::Squawk7500 => "7500",
            TagKind::Squawk7600 => "7600",
            TagKind::Squawk7700 => "7700",
        }
    }

    /// "Emergency squawk 7500" | "Emergency squawk 7600" | "Emergency squawk 7700"
    pub fn label(self) -> &'static str {
        match self {
            TagKind::Squawk7500 => "Emergency squawk 7500",
            TagKind::Squawk7600 => "Emergency squawk 7600",
            TagKind::Squawk7700 => "Emergency squawk 7700",
        }
    }

    /// "unlawful interference" | "radio failure" | "general emergency"
    pub fn meaning(self) -> &'static str {
        match self {
            TagKind::Squawk7500 => "unlawful interference",
            TagKind::Squawk7600 => "radio failure",
            TagKind::Squawk7700 => "general emergency",
        }
    }
}

/// The tag for a Mode 3/A code given as four octal digits. Exact string equality: "7701", "0770",
/// " 7700" and "" give None.
pub fn squawk_tag(mode3a: &str) -> Option<TagKind> {
    match mode3a {
        "7500" => Some(TagKind::Squawk7500),
        "7600" => Some(TagKind::Squawk7600),
        "7700" => Some(TagKind::Squawk7700),
        _ => None,
    }
}

/// One record that matched a rule.
#[derive(Clone, Debug, PartialEq)]
pub struct TaggedRecord {
    /// The rule that matched.
    pub kind: TagKind,
    /// Record that matched.
    pub key: RecordKey,
    /// Time of day of the record in seconds (`asterix.tod_seconds`), if present.
    pub tod_s: Option<f64>,
}

/// What one aircraft's records show for one tag kind. first and last are the smallest and largest
/// record keys; the times are those records' tod (not the min and max tod, which can wrap at
/// midnight).
#[derive(Clone, Debug, PartialEq)]
pub struct AircraftTag {
    /// The rule that matched.
    pub kind: TagKind,
    /// Number of distinct records that matched this kind.
    pub records: u64,
    /// Smallest record key among the matching records.
    pub first: RecordKey,
    /// Time of day of the record at `first`, if present.
    pub first_tod_s: Option<f64>,
    /// Largest record key among the matching records.
    pub last: RecordKey,
    /// Time of day of the record at `last`, if present.
    pub last_tod_s: Option<f64>,
}

/// Groups one aircraft's tagged records by kind. Records are stable-sorted by key and duplicate
/// keys are dropped (first one kept, the same rule RunIndex uses for lines). Result sorted by
/// kind; empty input gives an empty Vec.
pub fn summarize(mut records: Vec<TaggedRecord>) -> Vec<AircraftTag> {
    records.sort_by_key(|record| record.key);
    records.dedup_by_key(|record| record.key);

    let mut by_kind: BTreeMap<TagKind, AircraftTag> = BTreeMap::new();
    for record in records {
        match by_kind.get_mut(&record.kind) {
            Some(tag) => {
                tag.records = tag.records.saturating_add(1);
                if record.key < tag.first {
                    tag.first = record.key;
                    tag.first_tod_s = record.tod_s;
                }
                if record.key > tag.last {
                    tag.last = record.key;
                    tag.last_tod_s = record.tod_s;
                }
            }
            None => {
                by_kind.insert(
                    record.kind,
                    AircraftTag {
                        kind: record.kind,
                        records: 1,
                        first: record.key,
                        first_tod_s: record.tod_s,
                        last: record.key,
                        last_tod_s: record.tod_s,
                    },
                );
            }
        }
    }
    by_kind.into_values().collect()
}

//! Facts read from a decoded record, shared by the decoder and the envelope (ADR-001 addendum 5,
//! Part B2, and addendum 4, section 6).
use crate::codec::decode::{raw_value, select_content};
use crate::codec::value::{Record, Value};
use crate::spec::ir::{CategorySpec, Content, Rational, Variation};

/// Items that carry time of day, in the order they are tried. Each pair is the item name and the
/// source label written to `tod_source`.
const TOD_SOURCES: [(&str, &str); 3] = [("073", "I073"), ("071", "I071"), ("077", "I077")];

/// A time of day at or above one day is not usable, so the next source is tried.
const SECONDS_PER_DAY: f64 = 86_400.0;

/// The facts the envelope reports for one record.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub sac: Option<u8>,
    pub sic: Option<u8>,
    pub tod_seconds: Option<f64>,
    pub tod_source: Option<&'static str>,
}

/// Summarises a record. SAC and SIC come from I010. The time of day comes from the first source in
/// `TOD_SOURCES` that has a usable value. `spec` is the Basic spec the record was decoded with.
pub fn summarize(spec: &CategorySpec, record: &Record) -> Summary {
    let (sac, sic) = sac_sic(&record.items);
    let time_of_day = TOD_SOURCES.iter().find_map(|(name, source)| {
        time_of_day(spec, record, name).map(|seconds| (seconds, *source))
    });
    Summary {
        sac,
        sic,
        tod_seconds: time_of_day.map(|(seconds, _)| seconds),
        tod_source: time_of_day.map(|(_, source)| source),
    }
}

/// The time of day in seconds from the item `name`, when that item is an Element with a Quantity
/// content and its value is below one day.
fn time_of_day(spec: &CategorySpec, record: &Record, name: &str) -> Option<f64> {
    let raw = record.element_raw(&[name.to_string()])?;
    let item = spec.find(&[name])?;
    let Variation::Element { bit_size, content } = &item.variation else {
        return None;
    };
    let Content::Quantity { signed, lsb, .. } = select_content(content, record) else {
        return None;
    };
    quantity_value(raw, *bit_size, *signed, lsb).filter(|seconds| *seconds < SECONDS_PER_DAY)
}

/// The value of a Quantity: the raw bits, sign-extended, times the lsb. The envelope leaf and the
/// time of day both use this function, so they give the same number.
pub(crate) fn quantity_value(raw: u64, bit_size: u16, signed: bool, lsb: &Rational) -> Option<f64> {
    let value = raw_value(raw, bit_size, signed)?;
    Some((value as f64) * (lsb.num() as f64) / (lsb.den() as f64))
}

/// The SAC and SIC of a record, from its I010 item. Each is None when I010 is absent, when the
/// item has no SAC or SIC element, or when the raw value does not fit in a u8.
pub(crate) fn sac_sic(items: &[(String, Value)]) -> (Option<u8>, Option<u8>) {
    let group = items
        .iter()
        .find(|(name, _)| name == "010")
        .map(|(_, value)| value);
    let Some(Value::Group { items: fields, .. }) = group else {
        return (None, None);
    };
    (element_u8(fields, "SAC"), element_u8(fields, "SIC"))
}

/// The raw value of the named Element in `fields`, when it fits in a u8.
fn element_u8(fields: &[(String, Value)], name: &str) -> Option<u8> {
    let raw =
        fields
            .iter()
            .find(|(field, _)| field == name)
            .and_then(|(_, value)| match value {
                Value::Element { raw } => Some(*raw),
                _ => None,
            })?;
    u8::try_from(raw).ok()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::spec::SpecRegistry;

    fn cat021() -> CategorySpec {
        let registry = SpecRegistry::builtin().expect("builtin specs load");
        registry.get(21).expect("CAT021 is loaded").spec.clone()
    }

    fn record_of(items: Vec<(&str, Value)>) -> Record {
        Record {
            items: items
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
            faults: Vec::new(),
        }
    }

    #[test]
    fn time_of_day_from_i073_is_raw_times_lsb() {
        let record = record_of(vec![("073", Value::Element { raw: 460_800 })]);
        let summary = summarize(&cat021(), &record);
        assert_eq!(summary.tod_seconds, Some(3600.0));
        assert_eq!(summary.tod_source, Some("I073"));
    }

    #[test]
    fn an_i073_of_one_day_is_skipped_for_i071() {
        let record = record_of(vec![
            ("073", Value::Element { raw: 11_059_200 }),
            ("071", Value::Element { raw: 128 }),
        ]);
        let summary = summarize(&cat021(), &record);
        assert_eq!(summary.tod_seconds, Some(1.0));
        assert_eq!(summary.tod_source, Some("I071"));
    }
}

//! Writes values back into record bytes, the inverse of `decode.rs` (ADR-001, state machine B).
//!
//! The encoder writes the minimal FSPEC, the spares as stored, the extension count as stored,
//! REP, and Explicit as L = content length + 1. The last byte of a record is padded with zero bits.
use crate::bits::{presence_bit, BitError, BitWriter, FX_BIT};
use crate::codec::value::{Record, Value};
use crate::spec::ir::{
    CategorySpec, ExplicitKind, Field, FspecKind, ItemDef, RegisteredSpec, RepKind, Variation,
};
use thiserror::Error;

/// Largest block that a 16-bit LEN can describe, header included.
const MAX_BLOCK_LEN: usize = 65_535;
/// Largest Explicit content. L is one octet and counts itself, so content is at most 254 bytes.
const MAX_EXPLICIT_CONTENT: usize = 254;
/// Bytes before the records in a block: CAT and LEN.
const BLOCK_HEADER_LEN: usize = 3;

/// Why a value cannot be written. `path` is the item path, with names joined by `/`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EncodeError {
    #[error("{path}: value does not fit in {bits} bits")]
    ValueTooWide { path: String, bits: u32 },
    #[error("{path}: Explicit content is {len} bytes, the maximum is 254")]
    ExplicitTooLong { path: String, len: usize },
    #[error("block is {len} bytes, the maximum is 65535")]
    BlockTooLong { len: usize },
    /// The value does not match the spec: a missing or extra item, a wrong kind, or an empty
    /// list that cannot be written.
    #[error("{path}: {detail}")]
    Shape { path: String, detail: String },
}

/// Encodes one record of `spec`. Faults on the record are not written.
pub fn encode_record(spec: &RegisteredSpec, record: &Record) -> Result<Vec<u8>, EncodeError> {
    let mut out = Out::new(spec.re.as_ref());
    encode_items(
        &mut out,
        &spec.spec.slots,
        &spec.spec.fspec,
        &record.items,
        "",
    )?;
    out.finish()
}

/// Joins encoded records into one block: CAT, then a 16-bit LEN that counts the header, then the
/// records in order.
pub fn encode_block(cat: u8, records: &[Vec<u8>]) -> Result<Vec<u8>, EncodeError> {
    let len = records
        .iter()
        .try_fold(BLOCK_HEADER_LEN, |sum, record| {
            sum.checked_add(record.len())
        })
        .ok_or(EncodeError::BlockTooLong { len: usize::MAX })?;
    if len > MAX_BLOCK_LEN {
        return Err(EncodeError::BlockTooLong { len });
    }
    let len16 = u16::try_from(len).map_err(|_| EncodeError::BlockTooLong { len })?;
    let mut block = Vec::with_capacity(len);
    block.push(cat);
    block.extend_from_slice(&len16.to_be_bytes());
    for record in records {
        block.extend_from_slice(record);
    }
    Ok(block)
}

/// A bit writer that also counts the bits written, so the last byte can be padded.
struct Out<'s> {
    writer: BitWriter,
    bits: u64,
    /// The REF Expansion for RE items. None inside an RE, the same rule the decoder follows.
    re: Option<&'s CategorySpec>,
}

impl<'s> Out<'s> {
    fn new(re: Option<&'s CategorySpec>) -> Self {
        Out {
            writer: BitWriter::new(),
            bits: 0,
            re,
        }
    }

    fn put(&mut self, value: u64, bits: u32, path: &str) -> Result<(), EncodeError> {
        self.writer
            .write_bits(value, bits)
            .map_err(|err| match err {
                BitError::ValueTooWide { .. } => EncodeError::ValueTooWide {
                    path: path.to_string(),
                    bits,
                },
                other => shape(path, other.to_string()),
            })?;
        self.bits = self.bits.saturating_add(u64::from(bits));
        Ok(())
    }

    fn put_bytes(&mut self, bytes: &[u8], path: &str) -> Result<(), EncodeError> {
        self.writer
            .write_bytes(bytes)
            .map_err(|err| shape(path, err.to_string()))?;
        let added = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(8);
        self.bits = self.bits.saturating_add(added);
        Ok(())
    }

    /// Pads the last byte with zero bits and returns the bytes.
    fn finish(mut self) -> Result<Vec<u8>, EncodeError> {
        let used = self.bits.checked_rem(8).unwrap_or(0);
        if used != 0 {
            let pad = u32::try_from(8u64.saturating_sub(used)).unwrap_or(0);
            self.writer
                .write_bits(0, pad)
                .map_err(|err| shape("", err.to_string()))?;
        }
        self.writer
            .into_bytes()
            .map_err(|err| shape("", err.to_string()))
    }
}

fn shape(path: &str, detail: impl Into<String>) -> EncodeError {
    EncodeError::Shape {
        path: path.to_string(),
        detail: detail.into(),
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// Writes the FSPEC for the present items, then each present item in FRN order.
fn encode_items(
    out: &mut Out<'_>,
    slots: &[Option<ItemDef>],
    fspec: &FspecKind,
    items: &[(String, Value)],
    path: &str,
) -> Result<(), EncodeError> {
    let chosen = select_items(slots, items, path)?;
    let last = chosen.last().map(|(index, _, _)| *index).ok_or_else(|| {
        shape(
            path,
            "no items present; an FSPEC needs at least one presence bit",
        )
    })?;
    let present: Vec<usize> = chosen.iter().map(|(index, _, _)| *index).collect();
    write_fspec(out, fspec, &present, last, path)?;
    for &(_, item, value) in &chosen {
        let item_path = join_path(path, &item.name);
        encode_variation(out, &item.variation, value, &item_path)?;
    }
    Ok(())
}

/// The items to write as (slot index, definition, value), in FRN order. Names must be defined
/// by the slots, and each may appear once.
fn select_items<'a>(
    slots: &'a [Option<ItemDef>],
    items: &'a [(String, Value)],
    path: &str,
) -> Result<Vec<(usize, &'a ItemDef, &'a Value)>, EncodeError> {
    let mut chosen: Vec<(usize, &ItemDef, &Value)> = Vec::with_capacity(items.len());
    for (name, value) in items {
        let index = slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|item| item.name == *name))
            .ok_or_else(|| shape(path, format!("item {name} is not defined here")))?;
        let item = slots
            .get(index)
            .and_then(Option::as_ref)
            .ok_or_else(|| shape(path, format!("item {name} is not defined here")))?;
        if chosen.iter().any(|(seen, _, _)| *seen == index) {
            return Err(shape(path, format!("item {name} is given twice")));
        }
        chosen.push((index, item, value));
    }
    chosen.sort_by_key(|(index, _, _)| *index);
    Ok(chosen)
}

/// Writes the FSPEC. `Fx` writes the fewest octets that reach `last`, each with 7 presence bits
/// and FX set on all but the last. `Fixed` writes all its octets, with 8 presence bits each.
fn write_fspec(
    out: &mut Out<'_>,
    fspec: &FspecKind,
    present: &[usize],
    last: usize,
    path: &str,
) -> Result<(), EncodeError> {
    match fspec {
        FspecKind::Fx => {
            let octets = last.checked_div(7).unwrap_or(0).saturating_add(1);
            for octet in 0..octets {
                let mut byte: u8 = 0;
                for bit in 0..7usize {
                    let index = octet.saturating_mul(7).saturating_add(bit);
                    if present.contains(&index) {
                        if let Some(mask) = presence_bit(bit) {
                            byte |= mask;
                        }
                    }
                }
                if octet.saturating_add(1) < octets {
                    byte |= FX_BIT;
                }
                out.put(u64::from(byte), 8, path)?;
            }
        }
        FspecKind::Fixed { bytes } => {
            let octets = usize::from(*bytes);
            if last >= octets.saturating_mul(8) {
                return Err(shape(
                    path,
                    format!(
                        "FRN {} does not fit in the {bytes}-byte FSPEC",
                        last.saturating_add(1)
                    ),
                ));
            }
            for octet in 0..octets {
                let mut byte: u8 = 0;
                for bit in 0..8usize {
                    let index = octet.saturating_mul(8).saturating_add(bit);
                    if present.contains(&index) {
                        if let Some(mask) = presence_bit(bit) {
                            byte |= mask;
                        }
                    }
                }
                out.put(u64::from(byte), 8, path)?;
            }
        }
    }
    Ok(())
}

fn encode_variation(
    out: &mut Out<'_>,
    variation: &Variation,
    value: &Value,
    path: &str,
) -> Result<(), EncodeError> {
    match (variation, value) {
        (Variation::Element { bit_size, .. }, Value::Element { raw }) => {
            out.put(*raw, u32::from(*bit_size), path)
        }
        (Variation::Group { fields }, Value::Group { items, spares }) => {
            let mut cursor = Cursor::new(items, spares);
            encode_fields(out, fields, &mut cursor, path)?;
            cursor.finish(path)
        }
        (
            Variation::Extended { groups },
            Value::Extended {
                groups_present,
                items,
                spares,
            },
        ) => encode_extended(out, groups, *groups_present, items, spares, path),
        (Variation::Repetitive { kind, element }, Value::Repetitive { elements }) => {
            encode_repetitive(out, kind, element, elements, path)
        }
        (
            Variation::Explicit { kind },
            Value::Explicit {
                raw,
                decoded,
                overlay,
            },
        ) => {
            // An Explicit decoded by an overlay is written from raw; the encoder has no overlay specs.
            let decoded = if overlay.is_some() {
                None
            } else {
                decoded.as_deref()
            };
            encode_explicit(out, kind, raw, decoded, path)
        }
        (Variation::Compound { slots }, Value::Compound { items }) => {
            encode_items(out, slots, &FspecKind::Fx, items, path)
        }
        _ => Err(shape(
            path,
            "the value does not match the kind of item the spec defines",
        )),
    }
}

/// The items and spares of a Group or Extended still to be written, in field order.
struct Cursor<'v> {
    items: std::slice::Iter<'v, (String, Value)>,
    spares: std::slice::Iter<'v, u64>,
}

impl<'v> Cursor<'v> {
    fn new(items: &'v [(String, Value)], spares: &'v [u64]) -> Self {
        Cursor {
            items: items.iter(),
            spares: spares.iter(),
        }
    }

    /// Fails if any item or spare was not used by the fields.
    fn finish(mut self, path: &str) -> Result<(), EncodeError> {
        if self.items.next().is_some() || self.spares.next().is_some() {
            Err(shape(path, "more items or spares than the spec defines"))
        } else {
            Ok(())
        }
    }
}

/// Writes the fields of one Group, or of one Extended group, consuming from `cursor`.
fn encode_fields(
    out: &mut Out<'_>,
    fields: &[Field],
    cursor: &mut Cursor<'_>,
    path: &str,
) -> Result<(), EncodeError> {
    for field in fields {
        match field {
            Field::Spare { bits } => encode_spare(out, *bits, cursor, path)?,
            Field::Item(item) => {
                let item_path = join_path(path, &item.name);
                let (name, value) = cursor
                    .items
                    .next()
                    .ok_or_else(|| shape(path, format!("missing item {}", item.name)))?;
                if *name != item.name {
                    return Err(shape(
                        path,
                        format!("expected item {} but found {name}", item.name),
                    ));
                }
                encode_variation(out, &item.variation, value, &item_path)?;
            }
        }
    }
    Ok(())
}

/// Writes one Spare field from the stored spares. A field wider than 64 bits uses one stored
/// value per 64-bit chunk, first chunk first. A zero-width spare stores one 0 and writes nothing.
fn encode_spare(
    out: &mut Out<'_>,
    bits: u16,
    cursor: &mut Cursor<'_>,
    path: &str,
) -> Result<(), EncodeError> {
    if bits == 0 {
        let value = next_spare(cursor, path)?;
        if value != 0 {
            return Err(EncodeError::ValueTooWide {
                path: path.to_string(),
                bits: 0,
            });
        }
        return Ok(());
    }
    let mut remaining = u32::from(bits);
    while remaining > 0 {
        let width = remaining.min(64);
        let value = next_spare(cursor, path)?;
        out.put(value, width, path)?;
        remaining = remaining.saturating_sub(width);
    }
    Ok(())
}

fn next_spare(cursor: &mut Cursor<'_>, path: &str) -> Result<u64, EncodeError> {
    cursor
        .spares
        .next()
        .copied()
        .ok_or_else(|| shape(path, "missing spare value"))
}

/// Writes the first `groups_present` groups. Each group is followed by an FX bit that is 1 when
/// another present group follows.
fn encode_extended(
    out: &mut Out<'_>,
    groups: &[Vec<Field>],
    groups_present: usize,
    items: &[(String, Value)],
    spares: &[u64],
    path: &str,
) -> Result<(), EncodeError> {
    if groups_present == 0 || groups_present > groups.len() {
        return Err(shape(
            path,
            format!(
                "{groups_present} Extended groups present, the spec has {}",
                groups.len()
            ),
        ));
    }
    let mut cursor = Cursor::new(items, spares);
    for (index, group) in groups.iter().take(groups_present).enumerate() {
        encode_fields(out, group, &mut cursor, path)?;
        let fx = u64::from(index.saturating_add(1) < groups_present);
        out.put(fx, 1, path)?;
    }
    cursor.finish(path)
}

/// Writes a repetitive item. A regular count is written in `byte_size` bytes. An FX-extended
/// list has FX set after every element but the last, and needs at least one element.
fn encode_repetitive(
    out: &mut Out<'_>,
    kind: &RepKind,
    element: &Variation,
    elements: &[Value],
    path: &str,
) -> Result<(), EncodeError> {
    match kind {
        RepKind::Regular { byte_size } => {
            let count = u64::try_from(elements.len())
                .map_err(|_| shape(path, "too many elements to count"))?;
            out.put(count, u32::from(*byte_size).saturating_mul(8), path)?;
            for value in elements {
                encode_variation(out, element, value, path)?;
            }
        }
        RepKind::Fx => {
            if elements.is_empty() {
                return Err(shape(
                    path,
                    "an FX-extended repetition needs at least one element",
                ));
            }
            let last = elements.len().saturating_sub(1);
            for (index, value) in elements.iter().enumerate() {
                encode_variation(out, element, value, path)?;
                out.put(u64::from(index < last), 1, path)?;
            }
        }
    }
    Ok(())
}

/// Writes an Explicit item: L, then the content. A decoded RE is written from its items with
/// the REF spec. Otherwise the stored raw bytes are written.
fn encode_explicit(
    out: &mut Out<'_>,
    kind: &ExplicitKind,
    raw: &[u8],
    decoded: Option<&Value>,
    path: &str,
) -> Result<(), EncodeError> {
    let content: Vec<u8> = match decoded {
        None => raw.to_vec(),
        Some(Value::Compound { items }) => match (kind, out.re) {
            (ExplicitKind::ReservedExpansion, Some(re)) => {
                let mut inner = Out::new(None);
                encode_items(&mut inner, &re.slots, &re.fspec, items, path)?;
                inner.finish()?
            }
            _ => {
                return Err(shape(
                    path,
                    "decoded content needs a ReservedExpansion item and a REF spec",
                ))
            }
        },
        Some(_) => return Err(shape(path, "decoded content must be a Compound")),
    };
    if content.len() > MAX_EXPLICIT_CONTENT {
        return Err(EncodeError::ExplicitTooLong {
            path: path.to_string(),
            len: content.len(),
        });
    }
    let length = u64::try_from(content.len().saturating_add(1))
        .map_err(|_| shape(path, "Explicit length does not fit in a u64"))?;
    out.put(length, 8, path)?;
    out.put_bytes(&content, path)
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
    use crate::codec::decode::decode_record;
    use crate::codec::value::DecodeCtx;
    use crate::spec::ir::{Content, Edition, Rule, SpecKind};

    fn element(bit_size: u16) -> Variation {
        Variation::Element {
            bit_size,
            content: Rule::ContextFree(Content::Raw),
        }
    }

    fn named(name: &str, variation: Variation) -> Option<ItemDef> {
        Some(ItemDef {
            name: name.to_string(),
            variation,
        })
    }

    fn hand_spec(slots: Vec<Option<ItemDef>>) -> RegisteredSpec {
        RegisteredSpec {
            spec: CategorySpec {
                kind: SpecKind::Basic,
                category: 21,
                edition: Edition { major: 2, minor: 4 },
                fspec: FspecKind::Fx,
                slots,
            },
            re: None,
            spec_rev: "test".to_string(),
        }
    }

    fn record(items: Vec<(&str, Value)>) -> Record {
        Record {
            items: items
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
            faults: Vec::new(),
        }
    }

    fn el(raw: u64) -> Value {
        Value::Element { raw }
    }

    #[test]
    fn one_item_at_frn_1_writes_one_fspec_octet() {
        let spec = hand_spec(vec![named("A", element(8))]);
        let bytes = encode_record(&spec, &record(vec![("A", el(5))]));
        assert_eq!(bytes, Ok(vec![0x80, 5]));
    }

    #[test]
    fn an_item_at_frn_8_writes_two_fspec_octets_with_fx_on_the_first() {
        let slots = (0..8)
            .map(|i| named(&format!("S{i}"), element(8)))
            .collect();
        let spec = hand_spec(slots);
        let bytes = encode_record(&spec, &record(vec![("S7", el(9))]));
        // FRN 8 is bit 0x80 of the second octet. The first octet has no presence bits, only FX.
        assert_eq!(bytes, Ok(vec![0x01, 0x80, 9]));
    }

    #[test]
    fn an_empty_record_is_a_shape_error() {
        let spec = hand_spec(vec![named("A", element(8))]);
        let bytes = encode_record(&spec, &record(vec![]));
        assert!(matches!(bytes, Err(EncodeError::Shape { .. })));
    }

    #[test]
    fn an_element_wider_than_its_bits_names_its_path() {
        let spec = hand_spec(vec![named("E", element(4))]);
        let bytes = encode_record(&spec, &record(vec![("E", el(16))]));
        assert_eq!(
            bytes,
            Err(EncodeError::ValueTooWide {
                path: "E".to_string(),
                bits: 4
            })
        );
    }

    #[test]
    fn explicit_length_counts_the_length_octet() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let value = Value::Explicit {
            raw: vec![1, 2],
            decoded: None,
            overlay: None,
        };
        let bytes = encode_record(&spec, &record(vec![("P", value.clone())]));
        assert_eq!(bytes, Ok(vec![0x80, 3, 1, 2]));
        let (decoded, _) =
            decode_record(&spec, &DecodeCtx::none(), &bytes.unwrap(), 0).expect("the bytes decode");
        assert_eq!(decoded.items, vec![("P".to_string(), value)]);
    }

    #[test]
    fn explicit_content_limit_is_254_bytes() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let at_limit = Value::Explicit {
            raw: vec![7; 254],
            decoded: None,
            overlay: None,
        };
        let bytes = encode_record(&spec, &record(vec![("P", at_limit)])).expect("254 fits");
        assert_eq!(bytes.get(1), Some(&255));
        let over = Value::Explicit {
            raw: vec![7; 255],
            decoded: None,
            overlay: None,
        };
        assert_eq!(
            encode_record(&spec, &record(vec![("P", over)])),
            Err(EncodeError::ExplicitTooLong {
                path: "P".to_string(),
                len: 255
            })
        );
    }

    #[test]
    fn an_extended_group_gets_fx_only_when_another_group_follows() {
        let group = |name: &str, bits: u16| {
            vec![Field::Item(ItemDef {
                name: name.to_string(),
                variation: element(bits),
            })]
        };
        let spec = hand_spec(vec![named(
            "X",
            Variation::Extended {
                groups: vec![group("A", 7), group("B", 15)],
            },
        )]);
        let value = Value::Extended {
            groups_present: 2,
            items: vec![("A".to_string(), el(5)), ("B".to_string(), el(3))],
            spares: vec![],
        };
        let bytes = encode_record(&spec, &record(vec![("X", value.clone())]));
        // A: 0000101 then FX 1. B: 000000000000011 then FX 0.
        assert_eq!(bytes, Ok(vec![0x80, 0x0B, 0x00, 0x06]));
        let (decoded, _) =
            decode_record(&spec, &DecodeCtx::none(), &bytes.unwrap(), 0).expect("the bytes decode");
        assert_eq!(decoded.items, vec![("X".to_string(), value)]);
    }

    #[test]
    fn a_repetitive_fx_list_with_no_elements_is_a_shape_error() {
        let spec = hand_spec(vec![named(
            "R",
            Variation::Repetitive {
                kind: RepKind::Fx,
                element: Box::new(element(7)),
            },
        )]);
        let value = Value::Repetitive { elements: vec![] };
        let bytes = encode_record(&spec, &record(vec![("R", value)]));
        assert!(matches!(bytes, Err(EncodeError::Shape { .. })));
    }

    #[test]
    fn a_spare_wider_than_64_bits_is_written_from_two_stored_chunks() {
        let group = Variation::Group {
            fields: vec![
                Field::Spare { bits: 70 },
                Field::Item(ItemDef {
                    name: "E".to_string(),
                    variation: element(58),
                }),
            ],
        };
        let spec = hand_spec(vec![named("G", group)]);
        let value = Value::Group {
            items: vec![("E".to_string(), el(1))],
            spares: vec![u64::MAX, 42],
        };
        let bytes = encode_record(&spec, &record(vec![("G", value.clone())])).expect("encodes");
        assert_eq!(bytes.len(), 17);
        let (decoded, _) =
            decode_record(&spec, &DecodeCtx::none(), &bytes, 0).expect("the bytes decode");
        assert_eq!(decoded.get("G"), Some(&value));
    }

    #[test]
    fn a_block_counts_its_header_and_rejects_65536_bytes() {
        // CAT, LEN, then 65532 record bytes: 65535 in total, the largest block.
        let block = encode_block(21, &[vec![0u8; 65_532]]).expect("65535 bytes fit");
        assert_eq!(block.get(1..3), Some(&[0xFF, 0xFF][..]));
        assert_eq!(
            encode_block(21, &[vec![0u8; 65_533]]),
            Err(EncodeError::BlockTooLong { len: 65_536 })
        );
    }

    #[test]
    fn a_block_with_no_records_is_just_its_header() {
        assert_eq!(encode_block(21, &[]), Ok(vec![21, 0, 3]));
    }
}

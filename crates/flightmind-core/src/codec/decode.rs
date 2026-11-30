//! Decodes one record of a block into values (ADR-001, state machine B).
//!
//! A record is an FSPEC followed by the items it marks as present, in FRN order. Every read is
//! bounded by the bytes of the record body, so a bad length cannot read past it.
use crate::bits::{BitReader, FX_BIT};
use crate::codec::value::{DecodeCtx, Record, RecordFault, Value};
use crate::fault::{Action, Fault, FaultCode};
use crate::spec::ir::{
    fx_max_bytes, CategorySpec, Constraint, Content, ExplicitKind, Field, FspecKind, ItemDef,
    Rational, RegisteredSpec, RepKind, Rule, Variation,
};
use std::cmp::Ordering;

/// Bytes before the record body in a block: the category octet and the 2-octet LEN.
const BLOCK_HEADER_LEN: usize = 3;

/// Decodes the record that starts at `body[start..]`. Returns the record and the bytes it used,
/// which is at least 1. `body` is the block from byte 3 to its LEN.
// RecordFault is returned once per failed record; boxing adds an allocation for no measured gain.
#[allow(clippy::result_large_err)]
pub fn decode_record(
    spec: &RegisteredSpec,
    _ctx: &DecodeCtx,
    body: &[u8],
    start: usize,
) -> Result<(Record, usize), RecordFault> {
    let data = body.get(start..).unwrap_or(&[]);
    let mut cx = Cx {
        base: start.saturating_add(BLOCK_HEADER_LEN),
        re: spec.re.as_ref(),
        faults: Vec::new(),
        deferred: Vec::new(),
    };
    let mut reader = BitReader::new(data);
    let mut items = Vec::new();
    let flow = decode_items(
        &mut cx,
        &mut reader,
        &spec.spec.slots,
        &spec.spec.fspec,
        "",
        true,
        &mut items,
    );
    let flow = match flow {
        Ok(flow) => flow,
        Err(fault) => {
            return Err(RecordFault {
                fault,
                partial: Record {
                    items,
                    faults: cx.faults,
                },
            })
        }
    };
    if let Flow::Padding = flow {
        // The rest of the body is zero padding. It is not a record, so the whole rest is used.
        let offset = BLOCK_HEADER_LEN
            .checked_add(start)
            .and_then(|offset| u32::try_from(offset).ok());
        let remaining = body
            .len()
            .checked_sub(start)
            .and_then(|left| u32::try_from(left).ok());
        let mut fault = warning(FaultCode::WarnTrailingPadding, "", offset, None);
        fault.remaining_bytes = remaining;
        cx.faults.push(fault);
        return Ok((
            Record {
                items,
                faults: cx.faults,
            },
            data.len(),
        ));
    }
    let consumed = usize::try_from(reader.bit_pos().div_ceil(8)).unwrap_or(usize::MAX);
    let mut record = Record {
        items,
        faults: cx.faults,
    };
    // Deferred checks run only now that the whole record is known. A failed record skips them.
    let checks = resolve_deferred(&cx.deferred, &record);
    record.faults.extend(checks);
    Ok((record, consumed))
}

/// Decoding state for one record or one Explicit window.
struct Cx<'s> {
    /// Block offset of the first byte this reader covers.
    base: usize,
    /// The REF Expansion used for RE items. None inside an RE, so REF content stays raw.
    re: Option<&'s CategorySpec>,
    faults: Vec<Fault>,
    deferred: Vec<Deferred<'s>>,
}

/// A Dependent element. Its content is chosen after the record decodes.
struct Deferred<'s> {
    path: String,
    offset: Option<u32>,
    raw: u64,
    bit_size: u16,
    rule: &'s Rule<Content>,
}

impl Cx<'_> {
    /// Block offset of the byte the reader is at.
    fn position(&self, reader: &BitReader<'_>) -> usize {
        self.base
            .saturating_add(usize::try_from(reader.bit_pos() / 8).unwrap_or(usize::MAX))
    }

    fn offset_of(&self, reader: &BitReader<'_>) -> Option<u32> {
        u32::try_from(self.position(reader)).ok()
    }
}

/// Whether a list of items ended cleanly on zero padding instead of a set of presence bits.
enum Flow {
    Done,
    Padding,
}

/// The presence bits of one FSPEC, as slot indexes (FRN minus 1), or padding.
enum Fspec {
    Present(Vec<usize>),
    Padding,
}

/// Decodes the FSPEC and then the items it marks present, in FRN order, into `items`.
/// `items` keeps the items decoded before a fault, so the caller can report them.
fn decode_items<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    slots: &'s [Option<ItemDef>],
    fspec: &FspecKind,
    path: &str,
    allow_padding: bool,
    items: &mut Vec<(String, Value)>,
) -> Result<Flow, Fault> {
    let fspec_offset = cx.offset_of(reader);
    let indexes = match read_fspec(cx, reader, fspec, slots.len(), path, allow_padding)? {
        Fspec::Padding => return Ok(Flow::Padding),
        Fspec::Present(indexes) => indexes,
    };
    // Every presence bit is checked before any item is read, so a bad FSPEC decodes nothing.
    let mut selected: Vec<&'s ItemDef> = Vec::with_capacity(indexes.len());
    for index in indexes {
        match slots.get(index).and_then(Option::as_ref) {
            Some(item) => selected.push(item),
            None => {
                let frn = index.saturating_add(1);
                return Err(failure(
                    FaultCode::ErrFspecUndefinedFrn,
                    path,
                    fspec_offset,
                    format!("FRN {frn} is not defined in this spec"),
                ));
            }
        }
    }
    for item in selected {
        let item_path = join_path(path, &item.name);
        let value = decode_variation(cx, reader, &item.variation, &item_path)?;
        items.push((item.name.clone(), value));
    }
    Ok(Flow::Done)
}

/// Reads the FSPEC at the reader's position.
fn read_fspec(
    cx: &mut Cx<'_>,
    reader: &mut BitReader<'_>,
    kind: &FspecKind,
    slot_count: usize,
    path: &str,
    allow_padding: bool,
) -> Result<Fspec, Fault> {
    let start = *reader;
    let offset = cx.offset_of(reader);
    let present = match kind {
        FspecKind::Fx => {
            let (present, octets, last) = read_fx_octets(reader, slot_count, offset, path)?;
            // A trailing octet with no presence bits is legal, but the encoder never writes one.
            if !present.is_empty() && octets > 1 && last == 0 {
                cx.faults
                    .push(warning(FaultCode::WarnNoncanonicalFx, path, offset, None));
            }
            present
        }
        FspecKind::Fixed { bytes } => read_fixed_octets(reader, *bytes, offset, path)?,
    };
    if !present.is_empty() {
        return Ok(Fspec::Present(present));
    }
    if allow_padding && rest_is_zero(start) {
        return Ok(Fspec::Padding);
    }
    Err(failure(
        FaultCode::ErrFspecEmpty,
        path,
        offset,
        "FSPEC has no presence bits".to_string(),
    ))
}

/// Reads FX-extended FSPEC octets: 7 presence bits per octet, FX in bit 0.
/// Returns the present slot indexes, the octet count and the last octet.
fn read_fx_octets(
    reader: &mut BitReader<'_>,
    slot_count: usize,
    offset: Option<u32>,
    path: &str,
) -> Result<(Vec<usize>, usize, u8), Fault> {
    let max_octets = fx_max_bytes(slot_count);
    let mut present = Vec::new();
    let mut octets: usize = 0;
    loop {
        let octet = reader.read_u8().map_err(|_| {
            let detail = if octets == 0 {
                "no FSPEC octet in the record".to_string()
            } else {
                format!("FSPEC runs out after {octets} octets while FX is set")
            };
            failure(FaultCode::ErrFspecUnterminated, path, offset, detail)
        })?;
        let base = octets.saturating_mul(7);
        for bit in 0..7usize {
            if octet & (0b1000_0000u8 >> bit) != 0 {
                present.push(base.saturating_add(bit));
            }
        }
        octets = octets.saturating_add(1);
        if (octet & FX_BIT) == 0 {
            return Ok((present, octets, octet));
        }
        if octets >= max_octets {
            return Err(failure(
                FaultCode::ErrFspecTooLong,
                path,
                offset,
                format!("FSPEC is longer than {max_octets} octets"),
            ));
        }
    }
}

/// Reads a fixed-size FSPEC: `bytes` octets of 8 presence bits each, no FX bit.
fn read_fixed_octets(
    reader: &mut BitReader<'_>,
    bytes: u8,
    offset: Option<u32>,
    path: &str,
) -> Result<Vec<usize>, Fault> {
    let mut present = Vec::new();
    for octet_index in 0..usize::from(bytes) {
        let octet = reader.read_u8().map_err(|_| {
            failure(
                FaultCode::ErrFspecUnterminated,
                path,
                offset,
                format!("fixed FSPEC needs {bytes} octets"),
            )
        })?;
        let base = octet_index.saturating_mul(8);
        for bit in 0..8usize {
            if octet & (0b1000_0000u8 >> bit) != 0 {
                present.push(base.saturating_add(bit));
            }
        }
    }
    Ok(present)
}

/// True when every byte from `start` to the end of the body is zero.
fn rest_is_zero(start: BitReader<'_>) -> bool {
    let mut probe = start;
    let whole_bytes = usize::try_from(probe.remaining_bits() / 8).unwrap_or(usize::MAX);
    probe
        .read_bytes(whole_bytes)
        .map(|bytes| bytes.iter().all(|byte| *byte == 0))
        .unwrap_or(false)
}

/// Decodes one item's value from its variation. Groups and Extended items keep their spares.
fn decode_variation<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    variation: &'s Variation,
    path: &str,
) -> Result<Value, Fault> {
    match variation {
        Variation::Element { bit_size, content } => {
            decode_element(cx, reader, *bit_size, content, path)
        }
        Variation::Group { fields } => {
            let mut items = Vec::new();
            let mut spares = Vec::new();
            decode_fields(cx, reader, fields, path, &mut items, &mut spares)?;
            Ok(Value::Group { items, spares })
        }
        Variation::Extended { groups } => decode_extended(cx, reader, groups, path),
        Variation::Repetitive { kind, element } => {
            decode_repetitive(cx, reader, kind, element, path)
        }
        Variation::Explicit { kind } => decode_explicit(cx, reader, kind, path),
        Variation::Compound { slots } => {
            // A nested FSPEC has no padding case: an empty one is always an error.
            let mut items = Vec::new();
            decode_items(cx, reader, slots, &FspecKind::Fx, path, false, &mut items)?;
            Ok(Value::Compound { items })
        }
    }
}

fn decode_element<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    bit_size: u16,
    rule: &'s Rule<Content>,
    path: &str,
) -> Result<Value, Fault> {
    let offset = cx.offset_of(reader);
    let raw = reader
        .read_bits(u32::from(bit_size))
        .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
    match rule {
        Rule::ContextFree(content) => {
            if let Some(fault) = range_fault(check_range(content, raw, bit_size), path, offset, raw)
            {
                cx.faults.push(fault);
            }
        }
        Rule::Dependent { .. } => cx.deferred.push(Deferred {
            path: path.to_string(),
            offset,
            raw,
            bit_size,
            rule,
        }),
    }
    Ok(Value::Element { raw })
}

/// Decodes the fields of one Group, or of one Extended group, into `items` and `spares`.
fn decode_fields<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    fields: &'s [Field],
    path: &str,
    items: &mut Vec<(String, Value)>,
    spares: &mut Vec<u64>,
) -> Result<(), Fault> {
    for field in fields {
        match field {
            Field::Spare { bits } => decode_spare(cx, reader, *bits, path, spares)?,
            Field::Item(item) => {
                let item_path = join_path(path, &item.name);
                let value = decode_variation(cx, reader, &item.variation, &item_path)?;
                items.push((item.name.clone(), value));
            }
        }
    }
    Ok(())
}

/// Reads one Spare field. A field wider than 64 bits is read as 64-bit chunks, first chunk
/// first. A zero-width spare records a single 0 and reads nothing.
fn decode_spare(
    cx: &mut Cx<'_>,
    reader: &mut BitReader<'_>,
    bits: u16,
    path: &str,
    spares: &mut Vec<u64>,
) -> Result<(), Fault> {
    if bits == 0 {
        spares.push(0);
        return Ok(());
    }
    let offset = cx.offset_of(reader);
    let mut remaining = u32::from(bits);
    let mut any_nonzero = false;
    while remaining > 0 {
        let width = remaining.min(64);
        let chunk = reader
            .read_bits(width)
            .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
        any_nonzero |= chunk != 0;
        spares.push(chunk);
        remaining = remaining.saturating_sub(width);
    }
    if any_nonzero {
        cx.faults.push(warning(
            FaultCode::WarnSpareNonzero,
            path,
            offset,
            Some(format!("{bits}-bit spare is not zero")),
        ));
    }
    Ok(())
}

/// Decodes Extended groups. Each group is followed by an FX bit. The first group is always read;
/// a set FX bit asks for the next group.
fn decode_extended<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    groups: &'s [Vec<Field>],
    path: &str,
) -> Result<Value, Fault> {
    let mut items = Vec::new();
    let mut spares = Vec::new();
    let mut groups_present: usize = 0;
    for (index, group) in groups.iter().enumerate() {
        let offset = cx.offset_of(reader);
        if index > 0 {
            // The next group and its FX bit must fit in the bits left, or the FX is unterminated.
            let group_bits = group
                .iter()
                .try_fold(0u64, |acc, field| {
                    acc.checked_add(u64::from(field.bit_size()?))
                })
                .ok_or_else(|| {
                    failure(
                        FaultCode::ErrItemTruncated,
                        path,
                        offset,
                        "Extended group has no fixed size".to_string(),
                    )
                })?;
            if reader.remaining_bits() < group_bits.saturating_add(1) {
                return Err(failure(
                    FaultCode::ErrExtendedUnterminated,
                    path,
                    offset,
                    format!("FX is set after group {index}, but the next group does not fit"),
                ));
            }
        }
        decode_fields(cx, reader, group, path, &mut items, &mut spares)?;
        groups_present = index.saturating_add(1);
        let fx = reader.read_bits(1).map_err(|e| {
            failure(
                FaultCode::ErrExtendedUnterminated,
                path,
                offset,
                e.to_string(),
            )
        })?;
        if fx == 0 {
            break;
        }
        if groups_present >= groups.len() {
            return Err(failure(
                FaultCode::ErrExtendedTooLong,
                path,
                offset,
                format!("FX is set on the last of the {} groups", groups.len()),
            ));
        }
    }
    Ok(Value::Extended {
        groups_present,
        items,
        spares,
    })
}

/// Decodes a repetitive item. The count is checked against the bits left before any element is
/// read or any memory is reserved.
fn decode_repetitive<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    kind: &RepKind,
    element: &'s Variation,
    path: &str,
) -> Result<Value, Fault> {
    let offset = cx.offset_of(reader);
    let byte_size = match kind {
        RepKind::Regular { byte_size } => *byte_size,
        RepKind::Fx => return decode_repetitive_fx(cx, reader, element, path),
    };
    let count = reader
        .read_bits(u32::from(byte_size).saturating_mul(8))
        .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
    if count == 0 {
        cx.faults
            .push(warning(FaultCode::WarnRepZero, path, offset, None));
        return Ok(Value::Repetitive {
            elements: Vec::new(),
        });
    }
    let element_bits = match element.bit_size() {
        Some(bits) if bits > 0 => bits,
        _ => {
            return Err(failure(
                FaultCode::ErrItemTruncated,
                path,
                offset,
                "repetitive element has no fixed size".to_string(),
            ))
        }
    };
    let remaining = reader.remaining_bits();
    let fits = count
        .checked_mul(u64::from(element_bits))
        .is_some_and(|needed| needed <= remaining);
    if !fits {
        return Err(failure(
            FaultCode::ErrRepOverrun,
            path,
            offset,
            format!("REP {count} x {element_bits} bits exceeds {remaining} remaining bits"),
        ));
    }
    let mut elements = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for _ in 0..count {
        elements.push(decode_variation(cx, reader, element, path)?);
    }
    Ok(Value::Repetitive { elements })
}

/// Decodes a repetitive item with an FX-extended count. Each element is followed by one FX bit,
/// and the loader makes element bits + 1 a whole number of bytes. Elements are read while FX is 1.
/// Nothing is reserved from a count, because the count is not known up front.
fn decode_repetitive_fx<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    element: &'s Variation,
    path: &str,
) -> Result<Value, Fault> {
    let element_bits = match element.bit_size() {
        Some(bits) if bits > 0 => bits,
        _ => {
            return Err(failure(
                FaultCode::ErrItemTruncated,
                path,
                cx.offset_of(reader),
                "repetitive element has no fixed size".to_string(),
            ))
        }
    };
    let needed = u64::from(element_bits).saturating_add(1);
    let mut elements = Vec::new();
    loop {
        let offset = cx.offset_of(reader);
        if reader.remaining_bits() < needed {
            let fault = if elements.is_empty() {
                failure(
                    FaultCode::ErrItemTruncated,
                    path,
                    offset,
                    format!(
                        "element needs {needed} bits with its FX bit, {} remain",
                        reader.remaining_bits()
                    ),
                )
            } else {
                failure(
                    FaultCode::ErrRepFxUnterminated,
                    path,
                    offset,
                    format!(
                        "FX is set after {} elements, but the next element does not fit",
                        elements.len()
                    ),
                )
            };
            return Err(fault);
        }
        elements.push(decode_variation(cx, reader, element, path)?);
        let fx = reader
            .read_bits(1)
            .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
        if fx == 0 {
            return Ok(Value::Repetitive { elements });
        }
    }
}

/// Decodes an Explicit item: a length octet L that counts itself, then L - 1 content bytes.
fn decode_explicit<'s>(
    cx: &mut Cx<'s>,
    reader: &mut BitReader<'_>,
    kind: &ExplicitKind,
    path: &str,
) -> Result<Value, Fault> {
    let offset = cx.offset_of(reader);
    let length = reader
        .read_u8()
        .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
    if length == 0 {
        return Err(failure(
            FaultCode::ErrExplicitLenZero,
            path,
            offset,
            "Explicit length octet is 0".to_string(),
        ));
    }
    let content_len = length.saturating_sub(1);
    let remaining_bytes = reader.remaining_bits() / 8;
    if u64::from(content_len) > remaining_bytes {
        return Err(failure(
            FaultCode::ErrExplicitOverrun,
            path,
            offset,
            format!("Explicit needs {content_len} content bytes, {remaining_bytes} remain"),
        ));
    }
    let window_base = cx.position(reader);
    let window = reader
        .read_bytes(usize::from(content_len))
        .map_err(|e| failure(FaultCode::ErrItemTruncated, path, offset, e.to_string()))?;
    let raw = window.to_vec();
    if content_len == 0 {
        cx.faults
            .push(warning(FaultCode::WarnExplicitEmpty, path, offset, None));
        return Ok(Value::Explicit { raw, decoded: None });
    }
    let decoded = match (kind, cx.re) {
        (ExplicitKind::ReservedExpansion, Some(re)) => {
            decode_reserved(cx, re, window, window_base, path, offset)
        }
        // Plain and SpecialPurpose stay raw. SpecialPurpose gets its overlay in step 12.
        _ => None,
    };
    Ok(Value::Explicit { raw, decoded })
}

/// Decodes the REF content inside an RE window. A fault here is contained: the RE stays raw and
/// the record goes on, because the window bounds the damage. Returns None when it stays raw.
fn decode_reserved<'s>(
    cx: &mut Cx<'s>,
    re: &'s CategorySpec,
    window: &[u8],
    window_base: usize,
    path: &str,
    offset: Option<u32>,
) -> Option<Box<Value>> {
    let mut inner = Cx {
        base: window_base,
        re: None,
        faults: Vec::new(),
        deferred: Vec::new(),
    };
    let mut reader = BitReader::new(window);
    let mut items = Vec::new();
    if let Err(fault) = decode_items(
        &mut inner,
        &mut reader,
        &re.slots,
        &re.fspec,
        path,
        false,
        &mut items,
    ) {
        let detail = format!(
            "{} at {}: {}",
            code_name(fault.code),
            fault.item_path.as_deref().unwrap_or(""),
            fault.detail.as_deref().unwrap_or("")
        );
        cx.faults.push(fault_at(
            FaultCode::ErrExplicitContentInvalid,
            Action::KeptRaw,
            path,
            offset,
            Some(detail),
        ));
        return None;
    }
    let mut record = Record {
        items,
        faults: inner.faults,
    };
    let checks = resolve_deferred(&inner.deferred, &record);
    record.faults.extend(checks);
    cx.faults.extend(record.faults);
    let unused = reader.remaining_bits() / 8;
    if unused > 0 {
        cx.faults.push(fault_at(
            FaultCode::ErrExplicitUnderflow,
            Action::KeptRaw,
            path,
            offset,
            Some(format!(
                "{unused} bytes of the Explicit content were not used"
            )),
        ));
        return None;
    }
    Some(Box::new(Value::Compound {
        items: record.items,
    }))
}

/// Chooses the content of each Dependent element from the finished record and checks it.
fn resolve_deferred(deferred: &[Deferred<'_>], record: &Record) -> Vec<Fault> {
    deferred
        .iter()
        .filter_map(|entry| {
            let content = select_content(entry.rule, record);
            range_fault(
                check_range(content, entry.raw, entry.bit_size),
                &entry.path,
                entry.offset,
                entry.raw,
            )
        })
        .collect()
}

/// The content a Dependent rule selects. Every path must resolve to a value that fits in i64.
/// If one does not, or no case matches, the default is used.
fn select_content<'s>(rule: &'s Rule<Content>, record: &Record) -> &'s Content {
    match rule {
        Rule::ContextFree(content) => content,
        Rule::Dependent {
            path,
            cases,
            default,
        } => {
            let keys: Option<Vec<i64>> = path
                .iter()
                .map(|step| {
                    record
                        .element_raw(step)
                        .and_then(|raw| i64::try_from(raw).ok())
                })
                .collect();
            keys.and_then(|keys| {
                cases
                    .iter()
                    .find(|(key, _)| *key == keys)
                    .map(|(_, content)| content)
            })
            .unwrap_or(default)
        }
    }
}

/// How a raw value compares with the constraints of its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    InRange,
    OutOfRange,
    /// The comparison does not fit in i128, so the value could not be checked exactly.
    Overflow,
}

/// Checks `raw`, read as `content` says, against its constraints. A value too large for exact
/// arithmetic is `Overflow`, not `OutOfRange`.
fn check_range(content: &Content, raw: u64, bit_size: u16) -> Check {
    match content {
        Content::Integer {
            signed,
            constraints,
        } => match raw_value(raw, bit_size, *signed) {
            Some(value) => check_constraints(constraints, value, 1),
            None => Check::Overflow,
        },
        Content::Quantity {
            signed,
            lsb,
            constraints,
            ..
        } => {
            let scaled = raw_value(raw, bit_size, *signed)
                .and_then(|value| value.checked_mul(i128::from(lsb.num())));
            match scaled {
                Some(num) => check_constraints(constraints, num, i128::from(lsb.den())),
                None => Check::Overflow,
            }
        }
        _ => Check::InRange,
    }
}

/// The warning for a value that is not in range, or None when it is in range.
fn range_fault(range: Check, path: &str, offset: Option<u32>, raw: u64) -> Option<Fault> {
    let detail = match range {
        Check::InRange => return None,
        Check::OutOfRange => format!("raw value {raw} is outside the spec constraint"),
        Check::Overflow => "value could not be compared exactly (i128 overflow)".to_string(),
    };
    Some(warning(
        FaultCode::WarnValueOutOfRange,
        path,
        offset,
        Some(detail),
    ))
}

/// The raw bits as a signed or unsigned integer. Signed values are sign-extended from `bit_size`.
fn raw_value(raw: u64, bit_size: u16, signed: bool) -> Option<i128> {
    let unsigned = i128::from(raw);
    if !signed {
        return Some(unsigned);
    }
    let bits = u32::from(bit_size);
    let sign_bit = 1u64.checked_shl(bits.checked_sub(1)?)?;
    if raw & sign_bit == 0 {
        Some(unsigned)
    } else {
        unsigned.checked_sub(1i128.checked_shl(bits)?)
    }
}

/// A definite violation wins over an overflow, because one violated constraint settles the value.
fn check_constraints(constraints: &[Constraint], num: i128, den: i128) -> Check {
    let mut result = Check::InRange;
    for constraint in constraints {
        match satisfies(num, den, constraint) {
            Some(true) => {}
            Some(false) => return Check::OutOfRange,
            None => result = Check::Overflow,
        }
    }
    result
}

/// Compares `num / den` with a constraint's bound exactly. `den` is positive. None on overflow.
fn satisfies(num: i128, den: i128, constraint: &Constraint) -> Option<bool> {
    let (bound, allowed): (&Rational, &[Ordering]) = match constraint {
        Constraint::EqualTo(bound) => (bound, &[Ordering::Equal]),
        Constraint::NotEqualTo(bound) => (bound, &[Ordering::Less, Ordering::Greater]),
        Constraint::GreaterThan(bound) => (bound, &[Ordering::Greater]),
        Constraint::GreaterThanOrEqualTo(bound) => (bound, &[Ordering::Greater, Ordering::Equal]),
        Constraint::LessThan(bound) => (bound, &[Ordering::Less]),
        Constraint::LessThanOrEqualTo(bound) => (bound, &[Ordering::Less, Ordering::Equal]),
    };
    let lhs = num.checked_mul(i128::from(bound.den()))?;
    let rhs = i128::from(bound.num()).checked_mul(den)?;
    Some(allowed.contains(&lhs.cmp(&rhs)))
}

/// The item path of a child, with names joined by `/`. A top-level name has no parent.
fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn fault_at(
    code: FaultCode,
    action: Action,
    path: &str,
    offset: Option<u32>,
    detail: Option<String>,
) -> Fault {
    Fault {
        code,
        item_path: (!path.is_empty()).then(|| path.to_string()),
        byte_offset_in_block: offset,
        frame_offset: None,
        file_offset: None,
        declared_len: None,
        remaining_bytes: None,
        action_taken: action,
        detail,
    }
}

/// A fault that fails the record. The rest of its block is quarantined.
fn failure(code: FaultCode, path: &str, offset: Option<u32>, detail: String) -> Fault {
    fault_at(
        code,
        Action::QuarantinedRecordTail,
        path,
        offset,
        Some(detail),
    )
}

/// A fault that does not stop the record.
fn warning(code: FaultCode, path: &str, offset: Option<u32>, detail: Option<String>) -> Fault {
    fault_at(code, Action::None, path, offset, detail)
}

/// The ADR name of a code, such as `ERR_ITEM_TRUNCATED`.
fn code_name(code: FaultCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::result_large_err
)]
mod tests {
    use super::*;
    use crate::spec::ir::{Edition, SpecKind};
    use crate::spec::SpecRegistry;
    use std::collections::HashSet;

    fn registry() -> SpecRegistry {
        SpecRegistry::builtin().expect("builtin specs load")
    }

    fn element(bit_size: u16, content: Content) -> Variation {
        Variation::Element {
            bit_size,
            content: Rule::ContextFree(content),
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

    /// The FSPEC octets that mark the given slot indexes present.
    fn fx_fspec(present: &[usize]) -> Vec<u8> {
        let octets = present.iter().max().map_or(1, |max| max / 7 + 1);
        let mut bytes = vec![0u8; octets];
        for &index in present {
            bytes[index / 7] |= 0b1000_0000u8 >> (index % 7);
        }
        for byte in bytes.iter_mut().take(octets - 1) {
            *byte |= FX_BIT;
        }
        bytes
    }

    fn decode(spec: &RegisteredSpec, body: &[u8]) -> Result<(Record, usize), RecordFault> {
        decode_record(spec, &DecodeCtx::none(), body, 0)
    }

    fn slot_of(spec: &CategorySpec, name: &str) -> usize {
        spec.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|item| item.name == name))
            .expect("slot exists")
    }

    fn names(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| part.to_string()).collect()
    }

    fn codes(faults: &[Fault]) -> Vec<FaultCode> {
        faults.iter().map(|fault| fault.code).collect()
    }

    fn rule_of<'a>(spec: &'a CategorySpec, path: &[&str]) -> &'a Rule<Content> {
        match &spec.find(path).expect("item exists").variation {
            Variation::Element { content, .. } => content,
            other => panic!("not an Element: {other:?}"),
        }
    }

    /// An 8-bit element C. Case [1] has no constraint; the default bound is 5.
    fn dependent_variation(dependency: Vec<Vec<String>>) -> Variation {
        Variation::Element {
            bit_size: 8,
            content: Rule::Dependent {
                path: dependency,
                cases: vec![(
                    vec![1],
                    Content::Integer {
                        signed: false,
                        constraints: vec![],
                    },
                )],
                default: Content::Integer {
                    signed: false,
                    constraints: vec![Constraint::LessThanOrEqualTo(Rational::integer(5))],
                },
            },
        }
    }

    fn dependent_spec(dependency: Vec<Vec<String>>) -> RegisteredSpec {
        hand_spec(vec![
            named("X", element(8, Content::Raw)),
            named("C", dependent_variation(dependency)),
        ])
    }

    #[test]
    fn dependent_150_as_picks_the_case_named_by_im() {
        let registry = registry();
        let spec = registry.get(21).expect("CAT021 is loaded");
        let fspec = fx_fspec(&[slot_of(&spec.spec, "150")]);
        for (im, lsb) in [
            (0u8, Rational::new(1, 16384)),
            (1u8, Rational::new(1, 1000)),
        ] {
            // IM is the first bit of 150, AS the next 15 bits. AS = 1.
            let mut body = fspec.clone();
            body.extend_from_slice(&[im << 7, 1]);
            let (record, consumed) = decode(spec, &body).expect("150 decodes");
            assert_eq!(consumed, body.len());
            assert_eq!(
                record.element_raw(&names(&["150", "IM"])),
                Some(u64::from(im))
            );
            assert_eq!(record.element_raw(&names(&["150", "AS"])), Some(1));
            let picked = match select_content(rule_of(&spec.spec, &["150", "AS"]), &record) {
                Content::Quantity { lsb, .. } => Some(*lsb),
                other => panic!("expected a Quantity case, got {other:?}"),
            };
            assert_eq!(picked, lsb, "case for IM = {im}");
            assert!(record.faults.is_empty());
        }
    }

    #[test]
    fn dependent_with_a_missing_path_uses_the_default() {
        let spec = dependent_spec(vec![names(&["Q"])]);
        // Only C is present (FRN 2). Its raw 9 is above the default bound of 5.
        let body = [fx_fspec(&[1])[0], 9];
        let (record, _) = decode(&spec, &body).expect("record decodes");
        assert_eq!(codes(&record.faults), [FaultCode::WarnValueOutOfRange]);
        assert_eq!(record.faults[0].item_path.as_deref(), Some("C"));
    }

    #[test]
    fn dependent_uses_a_matching_case_or_the_default() {
        let spec = dependent_spec(vec![names(&["X"])]);
        // X = 1 selects the case with no constraint, so C = 9 passes.
        let (record, _) = decode(&spec, &[192, 1, 9]).expect("record decodes");
        assert!(record.faults.is_empty());
        // X = 2 matches no case, so the default bound of 5 applies to C = 9.
        let (record, _) = decode(&spec, &[192, 2, 9]).expect("record decodes");
        assert_eq!(codes(&record.faults), [FaultCode::WarnValueOutOfRange]);
    }

    #[test]
    fn deferred_checks_are_skipped_when_the_record_fails() {
        // C would fail its default bound, but Y then runs out of bytes, so the record fails.
        let spec = hand_spec(vec![
            named("C", dependent_variation(vec![names(&["Q"])])),
            named("Y", element(16, Content::Raw)),
        ]);
        let body = [fx_fspec(&[0, 1])[0], 9, 1];
        let fault = decode(&spec, &body).expect_err("Y is short");
        assert_eq!(fault.fault.code, FaultCode::ErrItemTruncated);
        assert_eq!(fault.fault.item_path.as_deref(), Some("Y"));
        assert_eq!(fault.partial.items.len(), 1, "C was decoded before Y");
        assert!(fault.partial.faults.is_empty());
    }

    #[test]
    fn every_builtin_group_extended_and_compound_has_unique_names() {
        fn walk(variation: &Variation, path: &str, problems: &mut Vec<String>) {
            match variation {
                Variation::Element { .. } | Variation::Explicit { .. } => {}
                Variation::Group { fields } => {
                    let items: Vec<&ItemDef> = fields.iter().filter_map(field_item).collect();
                    check_names(&items, path, problems);
                    for item in items {
                        walk(&item.variation, &join_path(path, &item.name), problems);
                    }
                }
                Variation::Extended { groups } => {
                    let items: Vec<&ItemDef> =
                        groups.iter().flatten().filter_map(field_item).collect();
                    check_names(&items, path, problems);
                    for item in items {
                        walk(&item.variation, &join_path(path, &item.name), problems);
                    }
                }
                Variation::Repetitive { element, .. } => walk(element, path, problems),
                Variation::Compound { slots } => {
                    let items: Vec<&ItemDef> = slots.iter().flatten().collect();
                    check_names(&items, path, problems);
                    for item in items {
                        walk(&item.variation, &join_path(path, &item.name), problems);
                    }
                }
            }
        }
        fn field_item(field: &Field) -> Option<&ItemDef> {
            match field {
                Field::Item(item) => Some(item),
                Field::Spare { .. } => None,
            }
        }
        fn check_names(items: &[&ItemDef], path: &str, problems: &mut Vec<String>) {
            let mut seen = HashSet::new();
            for item in items {
                if !seen.insert(item.name.as_str()) {
                    problems.push(format!("duplicate name {} under {path}", item.name));
                }
            }
        }

        let registry = registry();
        let mut problems = Vec::new();
        let registered = registry.get(21).expect("CAT021 is loaded");
        let root: Vec<&ItemDef> = registered.spec.slots.iter().flatten().collect();
        check_names(&root, "", &mut problems);
        for item in root {
            walk(&item.variation, &item.name, &mut problems);
        }
        let re = registered.re.as_ref().expect("REF is attached");
        let re_items: Vec<&ItemDef> = re.slots.iter().flatten().collect();
        check_names(&re_items, "RE", &mut problems);
        for item in re_items {
            walk(&item.variation, &join_path("RE", &item.name), &mut problems);
        }
        assert_eq!(problems, Vec::<String>::new());
    }

    #[test]
    fn a_70_bit_spare_is_stored_as_two_chunks() {
        let group = Variation::Group {
            fields: vec![
                Field::Spare { bits: 70 },
                Field::Item(ItemDef {
                    name: "E".to_string(),
                    variation: element(58, Content::Raw),
                }),
            ],
        };
        let spec = hand_spec(vec![named("G", group)]);
        // Spare: 64 one-bits, then 101010. Element (58 bits): 0...01.
        let mut body = vec![128u8];
        body.extend_from_slice(&[255; 8]);
        body.extend_from_slice(&[168, 0, 0, 0, 0, 0, 0, 1]);
        let (record, consumed) = decode(&spec, &body).expect("record decodes");
        assert_eq!(consumed, 17);
        match record.get("G") {
            Some(Value::Group { items, spares }) => {
                assert_eq!(spares, &vec![u64::MAX, 42]);
                assert_eq!(items, &vec![("E".to_string(), Value::Element { raw: 1 })]);
            }
            other => panic!("G is not a Group: {other:?}"),
        }
        assert_eq!(codes(&record.faults), [FaultCode::WarnSpareNonzero]);
    }

    #[test]
    fn explicit_with_length_255_keeps_254_raw_bytes() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let mut body = vec![128u8, 255];
        body.extend(std::iter::repeat_n(7u8, 254));
        let (record, consumed) = decode(&spec, &body).expect("record decodes");
        assert_eq!(consumed, 256);
        match record.get("P") {
            Some(Value::Explicit { raw, decoded }) => {
                assert_eq!(raw.len(), 254);
                assert!(decoded.is_none());
            }
            other => panic!("P is not Explicit: {other:?}"),
        }
    }

    #[test]
    fn padding_of_zero_bytes_is_a_warning_that_uses_the_rest() {
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let (record, consumed) = decode(&spec, &[0, 0, 0]).expect("padding is not a failure");
        assert_eq!(consumed, 3);
        assert!(record.items.is_empty());
        assert_eq!(codes(&record.faults), [FaultCode::WarnTrailingPadding]);
        assert_eq!(record.faults[0].action_taken, Action::None);
    }

    #[test]
    fn zero_fspec_followed_by_data_is_fspec_empty() {
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let fault = decode(&spec, &[0, 1]).expect_err("no presence bits");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecEmpty);
        assert_eq!(fault.fault.action_taken, Action::QuarantinedRecordTail);
    }

    #[test]
    fn empty_body_is_an_unterminated_fspec() {
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let fault = decode(&spec, &[]).expect_err("no FSPEC");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecUnterminated);
    }

    #[test]
    fn fx_on_the_last_allowed_fspec_octet_is_too_long() {
        // 8 slots allow 2 FSPEC octets. The first has FX set; the second has FX set too.
        let slots: Vec<Option<ItemDef>> = (0..8)
            .map(|index| named(&format!("S{index}"), element(8, Content::Raw)))
            .collect();
        let spec = hand_spec(slots);
        let fault = decode(&spec, &[129, 1]).expect_err("second octet keeps FX");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecTooLong);
    }

    #[test]
    fn fx_with_no_following_octet_is_unterminated() {
        let slots: Vec<Option<ItemDef>> = (0..8)
            .map(|index| named(&format!("S{index}"), element(8, Content::Raw)))
            .collect();
        let spec = hand_spec(slots);
        let fault = decode(&spec, &[129]).expect_err("bytes run out");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecUnterminated);
    }

    #[test]
    fn presence_bit_for_an_unused_slot_is_undefined_frn() {
        let spec = hand_spec(vec![named("A", element(8, Content::Raw)), None]);
        let fault = decode(&spec, &[fx_fspec(&[1])[0]]).expect_err("FRN 2 is unused");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecUndefinedFrn);
        assert!(fault.fault.detail.unwrap_or_default().contains("FRN 2"));
    }

    #[test]
    fn a_trailing_octet_with_no_presence_bits_is_noncanonical_and_decodes() {
        // Eight slots allow two FSPEC octets. Only slot 1 is defined.
        let mut slots: Vec<Option<ItemDef>> = vec![None; 8];
        slots[0] = named("A", element(8, Content::Raw));
        let spec = hand_spec(slots);
        // FX on the first octet, then an empty second octet. Then the value 5.
        let (record, consumed) = decode(&spec, &[129, 0, 5]).expect("record decodes");
        assert_eq!(consumed, 3);
        assert!(record.has_noncanonical_fspec());
        assert_eq!(record.element_raw(&names(&["A"])), Some(5));
    }

    #[test]
    fn element_shorter_than_its_size_is_item_truncated_with_its_path() {
        let spec = hand_spec(vec![named("E", element(16, Content::Raw))]);
        let fault = decode(&spec, &[128, 1]).expect_err("one byte of two");
        assert_eq!(fault.fault.code, FaultCode::ErrItemTruncated);
        assert_eq!(fault.fault.item_path.as_deref(), Some("E"));
        assert!(fault.fault.detail.unwrap_or_default().contains("need 16"));
    }

    #[test]
    fn integer_outside_its_constraint_warns_and_keeps_the_raw_value() {
        let content = Content::Integer {
            signed: false,
            constraints: vec![Constraint::LessThanOrEqualTo(Rational::integer(5))],
        };
        let spec = hand_spec(vec![named("E", element(8, content))]);
        let (record, _) = decode(&spec, &[128, 9]).expect("record decodes");
        assert_eq!(record.element_raw(&names(&["E"])), Some(9));
        assert_eq!(codes(&record.faults), [FaultCode::WarnValueOutOfRange]);
    }

    #[test]
    fn signed_integer_is_sign_extended_before_the_check() {
        let content = Content::Integer {
            signed: true,
            constraints: vec![Constraint::GreaterThanOrEqualTo(Rational::integer(0))],
        };
        let spec = hand_spec(vec![named("E", element(8, content))]);
        // 255 is -1 in 8 bits, so it is below 0.
        let (record, _) = decode(&spec, &[128, 255]).expect("record decodes");
        assert_eq!(codes(&record.faults), [FaultCode::WarnValueOutOfRange]);
    }

    #[test]
    fn quantity_check_is_exact_raw_times_lsb() {
        // 255 times 1/10 is 25.5, which meets <= 51/2. 256 times 1/10 is 25.6, which does not.
        let content = Content::Quantity {
            signed: false,
            lsb: Rational::new(1, 10).expect("valid"),
            unit: "x".to_string(),
            constraints: vec![Constraint::LessThanOrEqualTo(
                Rational::new(51, 2).expect("valid"),
            )],
        };
        let spec = hand_spec(vec![named("E", element(9, content))]);
        let (at_bound, _) = decode(&spec, &[128, 0b0111_1111, 0b1000_0000]).expect("decodes");
        assert!(at_bound.faults.is_empty(), "255 is 25.5");
        let (over, _) = decode(&spec, &[128, 0b1000_0000, 0]).expect("decodes");
        assert_eq!(
            codes(&over.faults),
            [FaultCode::WarnValueOutOfRange],
            "256 is 25.6"
        );
    }

    #[test]
    fn a_nonzero_spare_warns_once_with_the_group_path() {
        let group = Variation::Group {
            fields: vec![
                Field::Spare { bits: 4 },
                Field::Item(ItemDef {
                    name: "V".to_string(),
                    variation: element(4, Content::Raw),
                }),
            ],
        };
        let spec = hand_spec(vec![named("G", group)]);
        // Spare 1111, then V = 0101.
        let (record, _) = decode(&spec, &[128, 0b1111_0101]).expect("record decodes");
        assert_eq!(codes(&record.faults), [FaultCode::WarnSpareNonzero]);
        assert_eq!(record.faults[0].item_path.as_deref(), Some("G"));
        assert_eq!(record.element_raw(&names(&["G", "V"])), Some(5));
    }

    #[test]
    fn extended_stops_when_fx_is_clear() {
        let group = |name: &str| {
            vec![Field::Item(ItemDef {
                name: name.to_string(),
                variation: element(7, Content::Raw),
            })]
        };
        let spec = hand_spec(vec![named(
            "X",
            Variation::Extended {
                groups: vec![group("A"), group("B")],
            },
        )]);
        // Group A holds 5 with FX clear, so group B is not read.
        let (record, consumed) = decode(&spec, &[128, 10]).expect("record decodes");
        assert_eq!(consumed, 2);
        match record.get("X") {
            Some(Value::Extended {
                groups_present,
                items,
                ..
            }) => {
                assert_eq!(*groups_present, 1);
                assert_eq!(items, &vec![("A".to_string(), Value::Element { raw: 5 })]);
            }
            other => panic!("X is not Extended: {other:?}"),
        }
    }

    #[test]
    fn extended_with_fx_on_its_last_group_is_too_long() {
        let spec = hand_spec(vec![named(
            "X",
            Variation::Extended {
                groups: vec![vec![Field::Item(ItemDef {
                    name: "A".to_string(),
                    variation: element(7, Content::Raw),
                })]],
            },
        )]);
        let fault = decode(&spec, &[128, 1]).expect_err("FX on the last group");
        assert_eq!(fault.fault.code, FaultCode::ErrExtendedTooLong);
    }

    #[test]
    fn extended_with_fx_and_no_next_group_is_unterminated() {
        let spec = hand_spec(vec![named(
            "X",
            Variation::Extended {
                groups: vec![
                    vec![Field::Item(ItemDef {
                        name: "A".to_string(),
                        variation: element(7, Content::Raw),
                    })],
                    vec![Field::Item(ItemDef {
                        name: "B".to_string(),
                        variation: element(7, Content::Raw),
                    })],
                ],
            },
        )]);
        let fault = decode(&spec, &[128, 1]).expect_err("the next group has no bytes");
        assert_eq!(fault.fault.code, FaultCode::ErrExtendedUnterminated);
    }

    #[test]
    fn repetitive_count_beyond_the_body_is_overrun_before_any_element() {
        let spec = hand_spec(vec![named(
            "R",
            Variation::Repetitive {
                kind: RepKind::Regular { byte_size: 1 },
                element: Box::new(element(8, Content::Raw)),
            },
        )]);
        let fault = decode(&spec, &[128, 200, 7]).expect_err("200 elements do not fit");
        assert_eq!(fault.fault.code, FaultCode::ErrRepOverrun);
    }

    #[test]
    fn repetitive_count_zero_warns_and_is_empty() {
        let spec = hand_spec(vec![named(
            "R",
            Variation::Repetitive {
                kind: RepKind::Regular { byte_size: 1 },
                element: Box::new(element(8, Content::Raw)),
            },
        )]);
        let (record, consumed) = decode(&spec, &[128, 0]).expect("record decodes");
        assert_eq!(consumed, 2);
        assert_eq!(codes(&record.faults), [FaultCode::WarnRepZero]);
        assert_eq!(
            record.get("R"),
            Some(&Value::Repetitive {
                elements: Vec::new()
            })
        );
    }

    #[test]
    fn repetitive_decodes_each_element_in_order() {
        let spec = hand_spec(vec![named(
            "R",
            Variation::Repetitive {
                kind: RepKind::Regular { byte_size: 1 },
                element: Box::new(element(8, Content::Raw)),
            },
        )]);
        let (record, _) = decode(&spec, &[128, 2, 10, 20]).expect("record decodes");
        assert_eq!(
            record.get("R"),
            Some(&Value::Repetitive {
                elements: vec![Value::Element { raw: 10 }, Value::Element { raw: 20 }]
            })
        );
    }

    #[test]
    fn explicit_length_zero_fails() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let fault = decode(&spec, &[128, 0]).expect_err("L = 0");
        assert_eq!(fault.fault.code, FaultCode::ErrExplicitLenZero);
    }

    #[test]
    fn explicit_length_past_the_body_is_overrun() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let fault = decode(&spec, &[128, 5, 1]).expect_err("needs 4 bytes, has 1");
        assert_eq!(fault.fault.code, FaultCode::ErrExplicitOverrun);
    }

    #[test]
    fn explicit_length_one_warns_and_has_no_content() {
        let spec = hand_spec(vec![named(
            "P",
            Variation::Explicit {
                kind: ExplicitKind::Plain,
            },
        )]);
        let (record, consumed) = decode(&spec, &[128, 1]).expect("record decodes");
        assert_eq!(consumed, 2);
        assert_eq!(codes(&record.faults), [FaultCode::WarnExplicitEmpty]);
        assert_eq!(
            record.get("P"),
            Some(&Value::Explicit {
                raw: Vec::new(),
                decoded: None
            })
        );
    }

    #[test]
    fn special_purpose_stays_raw() {
        let spec = hand_spec(vec![named(
            "SP",
            Variation::Explicit {
                kind: ExplicitKind::SpecialPurpose,
            },
        )]);
        let (record, _) = decode(&spec, &[128, 3, 4, 5]).expect("record decodes");
        assert!(record.faults.is_empty());
        assert_eq!(
            record.get("SP"),
            Some(&Value::Explicit {
                raw: vec![4, 5],
                decoded: None
            })
        );
    }

    #[test]
    fn reserved_expansion_decodes_bps_inside_its_window() {
        let registry = registry();
        let spec = registry.get(21).expect("CAT021 is loaded");
        let slot = slot_of(&spec.spec, "RE");
        // L = 4: the window is 3 bytes. That is the REF FSPEC (BPS present), then BPS (2 bytes).
        let mut body = fx_fspec(&[slot]);
        body.extend_from_slice(&[4, 0b1000_0000, 0, 1]);
        let (record, consumed) = decode(spec, &body).expect("record decodes");
        assert_eq!(consumed, body.len());
        assert!(record.faults.is_empty(), "{:?}", record.faults);
        match record.get("RE") {
            Some(Value::Explicit {
                raw,
                decoded: Some(decoded),
            }) => {
                assert_eq!(raw.len(), 3);
                match decoded.as_ref() {
                    Value::Compound { items } => {
                        assert_eq!(items.len(), 1);
                        assert_eq!(items[0].0, "BPS");
                    }
                    other => panic!("RE content is not Compound: {other:?}"),
                }
            }
            other => panic!("RE is not decoded: {other:?}"),
        }
    }

    #[test]
    fn reserved_expansion_with_unused_bytes_is_underflow_and_stays_raw() {
        let registry = registry();
        let spec = registry.get(21).expect("CAT021 is loaded");
        let slot = slot_of(&spec.spec, "RE");
        // L = 6: five content bytes. The REF FSPEC (1 byte) and BPS (2 bytes) use 3; 2 are left.
        let mut body = fx_fspec(&[slot]);
        body.extend_from_slice(&[6, 0b1000_0000, 0, 1, 0, 0]);
        let (record, consumed) = decode(spec, &body).expect("the record still decodes");
        assert_eq!(consumed, body.len());
        assert_eq!(codes(&record.faults), [FaultCode::ErrExplicitUnderflow]);
        assert_eq!(record.faults[0].action_taken, Action::KeptRaw);
        match record.get("RE") {
            Some(Value::Explicit { raw, decoded }) => {
                assert_eq!(raw.len(), 5);
                assert!(decoded.is_none());
            }
            other => panic!("RE is not Explicit: {other:?}"),
        }
    }

    #[test]
    fn reserved_expansion_inner_overrun_is_contained() {
        let registry = registry();
        let spec = registry.get(21).expect("CAT021 is loaded");
        let slot = slot_of(&spec.spec, "RE");
        // L = 3: two content bytes. The REF FSPEC marks BPS and SH, but only BPS fits.
        let mut body = fx_fspec(&[slot]);
        body.extend_from_slice(&[3, 0b1100_0000, 0]);
        let (record, consumed) = decode(spec, &body).expect("the record still decodes");
        assert_eq!(consumed, body.len());
        assert_eq!(
            codes(&record.faults),
            [FaultCode::ErrExplicitContentInvalid]
        );
        assert_eq!(record.faults[0].action_taken, Action::KeptRaw);
        match record.get("RE") {
            Some(Value::Explicit { raw, decoded }) => {
                assert_eq!(raw.len(), 2);
                assert!(decoded.is_none());
            }
            other => panic!("RE is not Explicit: {other:?}"),
        }
    }

    #[test]
    fn fault_offsets_count_from_the_block_start_and_start_offset() {
        let spec = hand_spec(vec![named("E", element(16, Content::Raw))]);
        // Start at body byte 2. The FSPEC is at local 0, E starts at local 1 (block byte 3 + 2 + 1).
        let body = [0, 0, 128, 1];
        let fault = decode_record(&spec, &DecodeCtx::none(), &body, 2).expect_err("E is short");
        assert_eq!(fault.fault.byte_offset_in_block, Some(6));
    }

    #[test]
    fn consumed_bytes_are_counted_from_the_start_position() {
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let body = [9, 128, 7];
        let (record, consumed) =
            decode_record(&spec, &DecodeCtx::none(), &body, 1).expect("record decodes");
        assert_eq!(consumed, 2);
        assert_eq!(record.element_raw(&names(&["E"])), Some(7));
    }

    #[test]
    fn decoding_the_same_bytes_twice_gives_equal_results() {
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let first = decode(&spec, &[128, 3]).expect("record decodes");
        let second = decode(&spec, &[128, 3]).expect("record decodes");
        assert_eq!(first, second);
    }

    /// A context for calling `decode_repetitive` directly, without an FSPEC or a record.
    fn fx_cx<'s>() -> Cx<'s> {
        Cx {
            base: 0,
            re: None,
            faults: Vec::new(),
            deferred: Vec::new(),
        }
    }

    #[test]
    fn repetitive_fx_reads_elements_while_fx_is_set() {
        // Layout (loader rule: element bits + 1 is a whole byte). Each 7-bit element is the top
        // seven bits of its octet, and its FX bit is the low bit. 0x03: element 1, FX 1.
        // 0x04: element 2, FX 0. Two octets are used.
        let variation = element(7, Content::Raw);
        let mut cx = fx_cx();
        let mut reader = BitReader::new(&[0x03, 0x04]);
        let value = decode_repetitive(&mut cx, &mut reader, &RepKind::Fx, &variation, "R")
            .expect("two elements decode");
        assert_eq!(
            value,
            Value::Repetitive {
                elements: vec![Value::Element { raw: 1 }, Value::Element { raw: 2 }]
            }
        );
        assert_eq!(reader.bit_pos(), 16);
    }

    #[test]
    fn repetitive_fx_with_fx_set_and_no_next_element_is_unterminated() {
        // 0x03: element 1, FX 1. The next element needs 8 bits and none are left.
        let variation = element(7, Content::Raw);
        let mut cx = fx_cx();
        let mut reader = BitReader::new(&[0x03]);
        let fault = decode_repetitive(&mut cx, &mut reader, &RepKind::Fx, &variation, "R")
            .expect_err("FX is set with no bytes after it");
        assert_eq!(fault.code, FaultCode::ErrRepFxUnterminated);
        assert_eq!(fault.action_taken, Action::QuarantinedRecordTail);
        assert_eq!(
            fault.detail.as_deref(),
            Some("FX is set after 1 elements, but the next element does not fit")
        );
    }

    #[test]
    fn repetitive_fx_with_an_empty_body_is_item_truncated() {
        let variation = element(7, Content::Raw);
        let mut cx = fx_cx();
        let mut reader = BitReader::new(&[]);
        let fault = decode_repetitive(&mut cx, &mut reader, &RepKind::Fx, &variation, "R")
            .expect_err("no element at all");
        assert_eq!(fault.code, FaultCode::ErrItemTruncated);
    }

    #[test]
    fn extended_with_fx_set_and_a_one_byte_tail_is_unterminated() {
        // Group 1 is 7 bits (plus FX = 1 byte). Group 2 is 15 bits (plus FX = 2 bytes).
        // The body is FSPEC 0x80, group 1 with FX 0x01, then only 0x00 is left: 8 bits, and
        // group 2 needs 16.
        let spec = hand_spec(vec![named(
            "X",
            Variation::Extended {
                groups: vec![
                    vec![Field::Item(ItemDef {
                        name: "A".to_string(),
                        variation: element(7, Content::Raw),
                    })],
                    vec![Field::Item(ItemDef {
                        name: "B".to_string(),
                        variation: element(15, Content::Raw),
                    })],
                ],
            },
        )]);
        let fault = decode(&spec, &[128, 1, 0]).expect_err("group 2 does not fit");
        assert_eq!(fault.fault.code, FaultCode::ErrExtendedUnterminated);
    }

    #[test]
    fn fspec_0x01_0x00_is_fspec_empty() {
        // Eight slots allow two FSPEC octets. 0x01 sets FX, and 0x00 has no presence bits.
        let slots: Vec<Option<ItemDef>> = (0..8)
            .map(|index| named(&format!("S{index}"), element(8, Content::Raw)))
            .collect();
        let spec = hand_spec(slots);
        let fault = decode(&spec, &[1, 0]).expect_err("no presence bits");
        assert_eq!(fault.fault.code, FaultCode::ErrFspecEmpty);
    }

    #[test]
    fn fspec_0x81_0x00_with_its_item_warns_noncanonical_fx() {
        let mut slots: Vec<Option<ItemDef>> = vec![None; 8];
        slots[0] = named("A", element(8, Content::Raw));
        let spec = hand_spec(slots);
        let (record, consumed) = decode(&spec, &[0x81, 0x00, 5]).expect("record decodes");
        assert_eq!(consumed, 3);
        assert_eq!(codes(&record.faults), [FaultCode::WarnNoncanonicalFx]);
        assert_eq!(record.element_raw(&names(&["A"])), Some(5));
    }

    #[test]
    fn padding_warning_reports_the_bytes_left_and_its_offset() {
        // Start at body byte 1. The record is the zero bytes from there: 3 bytes, at block 3 + 1.
        let spec = hand_spec(vec![named("E", element(8, Content::Raw))]);
        let (record, consumed) =
            decode_record(&spec, &DecodeCtx::none(), &[9, 0, 0, 0], 1).expect("padding decodes");
        assert_eq!(consumed, 3);
        assert_eq!(codes(&record.faults), [FaultCode::WarnTrailingPadding]);
        assert_eq!(record.faults[0].remaining_bytes, Some(3));
        assert_eq!(record.faults[0].byte_offset_in_block, Some(4));
    }

    #[test]
    fn quantity_check_that_overflows_i128_says_so() {
        // Raw 2^63 (unsigned 64-bit) times lsb 2^62 is 2^125, which fits i128.
        // The bound 1/2^62 is compared by cross-multiplying: 2^125 * 2^62 = 2^187, which does not.
        let content = Content::Quantity {
            signed: false,
            lsb: Rational::new(1 << 62, 1).expect("valid"),
            unit: "x".to_string(),
            constraints: vec![Constraint::LessThanOrEqualTo(
                Rational::new(1, 1 << 62).expect("valid"),
            )],
        };
        let spec = hand_spec(vec![named("E", element(64, content))]);
        let mut body = vec![128u8, 128];
        body.extend_from_slice(&[0; 7]);
        let (record, _) = decode(&spec, &body).expect("record decodes");
        assert_eq!(codes(&record.faults), [FaultCode::WarnValueOutOfRange]);
        assert_eq!(
            record.faults[0].detail.as_deref(),
            Some("value could not be compared exactly (i128 overflow)")
        );
    }

    /// A CAT021 record worked out by hand from the vendored spec JSON
    /// (`specs/asterix-specs/cat021-2.4.json` and `ref021-1.4.json`), not from the decoder.
    ///
    /// FSPEC. Present FRNs: 1 I010, 2 I040, 6 I130, 11 I080, 29 I170, 48 RE. Each octet holds
    /// 7 presence bits, the first at 0x80, and FX in bit 0x01.
    ///   octet 1 (FRN 1-7):   FRN 1, 2, 6 -> 0x80|0x40|0x04 = 0xC4, FX set -> 0xC5
    ///   octet 2 (FRN 8-14):  FRN 11 is the 4th bit -> 0x10, FX set -> 0x11
    ///   octet 3 (FRN 15-21): none, FX set -> 0x01
    ///   octet 4 (FRN 22-28): none, FX set -> 0x01
    ///   octet 5 (FRN 29-35): FRN 29 is the 1st bit -> 0x80, FX set -> 0x81
    ///   octet 6 (FRN 36-42): none, FX set -> 0x01
    ///   octet 7 (FRN 43-49): FRN 48 is the 6th bit -> 0x04, FX clear
    ///
    /// I010 (Group of SAC and SIC, 8 bits each). SAC = 0x35, SIC = 0x0C. Bytes: 35 0C.
    ///
    /// I040 (Extended: three 7-bit groups, each followed by an FX bit). Group 1: ATP = 000
    /// (24-bit ICAO address), ARC = 01 (100 ft), RC = 0, RAB = 1, so 0000101 with FX 1 -> 0x0B.
    /// Group 2: DCR = 1, GBS = 0, SIM = 0, TST = 0, SAA = 1, CL = 10 (No information), so
    /// 1000110 with FX 0 -> 0x8C. Two groups are present, which is one extension. Bytes: 0B 8C.
    ///
    /// I130 (Group of LAT and LON, 24 bits each, signed, lsb 180/2^23 degrees).
    /// LAT raw 0x100000 = 2^20; 2^20 x 180 / 2^23 = 22.5 degrees. Bytes: 10 00 00.
    /// LON raw 0xE00000; as signed 24-bit that is 0xE00000 - 2^24 = -2^21, and
    /// -2^21 x 180 / 2^23 = -45 degrees. Bytes: E0 00 00.
    ///
    /// I080 (Element, 24 bits, raw). 0x4840D6. Bytes: 48 40 D6.
    ///
    /// I170 (Element, 48 bits, ICAO string). Eight 6-bit codes 1 to 8, most significant bit
    /// first: 000001 000010 000011 000100 000101 000110 000111 001000 = 0x0420C41461C8.
    /// The vendored JSON has no ICAO character table, so only the raw bits are asserted.
    /// Bytes: 04 20 C4 14 61 C8.
    ///
    /// RE (Explicit, Reserved Expansion). L counts itself, so L = 4 for 3 content bytes.
    /// Content: the REF FSPEC 0x80 (fixed, 1 octet, no FX; FRN 1 is BPS), then BPS. The BPS
    /// group has a 4-bit Spare of 0 and BPS, 12 bits unsigned, raw 2132 = 0x854. lsb 1/10 hPa
    /// gives 213.2 hPa above 800 hPa, within the limits 0 to 819/2 (409.5). Bits 0000 1000 0101
    /// 0100 are bytes 08 54. Bytes: 04 80 08 54.
    ///
    /// Record length: 7 + 2 + 2 + 6 + 3 + 6 + 4 = 30 bytes.
    #[test]
    fn record_i010_i040_i130_i080_i170_re_bps_decodes_to_the_values_worked_out_by_hand() {
        let registry = registry();
        let spec = registry.get(21).expect("CAT021 is loaded");
        let body: [u8; 30] = [
            0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
            0x35, 0x0C, // I010
            0x0B, 0x8C, // I040
            0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
            0x48, 0x40, 0xD6, // I080
            0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
            0x04, 0x80, 0x08, 0x54, // RE
        ];
        let (record, consumed) = decode(spec, &body).expect("record decodes");
        assert_eq!(consumed, 30);

        let element = |raw: u64| Value::Element { raw };
        let field = |name: &str, value: Value| (name.to_string(), value);
        let expected = vec![
            field(
                "010",
                Value::Group {
                    items: vec![field("SAC", element(0x35)), field("SIC", element(0x0C))],
                    spares: Vec::new(),
                },
            ),
            field(
                "040",
                Value::Extended {
                    groups_present: 2,
                    items: vec![
                        field("ATP", element(0)),
                        field("ARC", element(1)),
                        field("RC", element(0)),
                        field("RAB", element(1)),
                        field("DCR", element(1)),
                        field("GBS", element(0)),
                        field("SIM", element(0)),
                        field("TST", element(0)),
                        field("SAA", element(1)),
                        field("CL", element(2)),
                    ],
                    spares: Vec::new(),
                },
            ),
            field(
                "130",
                Value::Group {
                    items: vec![
                        field("LAT", element(0x10_0000)),
                        field("LON", element(0xE0_0000)),
                    ],
                    spares: Vec::new(),
                },
            ),
            field("080", element(0x48_40D6)),
            field("170", element(0x0420_C414_61C8)),
            field(
                "RE",
                Value::Explicit {
                    raw: vec![0x80, 0x08, 0x54],
                    decoded: Some(Box::new(Value::Compound {
                        items: vec![field(
                            "BPS",
                            Value::Group {
                                items: vec![field("BPS", element(0x854))],
                                spares: vec![0],
                            },
                        )],
                    })),
                },
            ),
        ];
        assert_eq!(record.items, expected);
        assert!(
            record
                .faults
                .iter()
                .all(|fault| fault.code.severity() != crate::fault::Severity::Error),
            "no error-severity fault: {:?}",
            record.faults
        );
        assert!(record.faults.is_empty(), "{:?}", record.faults);
    }
}

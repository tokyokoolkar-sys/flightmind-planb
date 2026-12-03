//! The canonical record envelope (ADR-001, plan step 13). It turns a decoded record, a block fault
//! or a frame fault into the JSON shape of `schemas/envelope-1.0.0.schema.json`.
//!
//! The rules come from ADR-001 addendum 4 (constructors, health, spans, Explicit items, the leaf
//! encoding) and addendum 5 (string and integer leaf values).

use serde::Serialize;
use serde_json::{json, Map, Number, Value as Json};

use crate::block::{RecordOutcome, RecordStatus};
use crate::clean::FRAME_LINE_CAP;
use crate::codec::decode::{raw_value, select_content};
use crate::codec::value::{Record, Value};
use crate::fault::{Action, Fault, FaultCode, Severity};
use crate::frame::{Frame, UdpDatagram};
use crate::spec::ir::{
    CategorySpec, Content, Edition, ExplicitKind, Field, ItemDef, RegisteredSpec, StrKind,
    Variation,
};
use crate::summary::{quantity_value, summarize};

/// The value of `envelope_version` in every envelope.
const ENVELOPE_VERSION: &str = "1.0.0";

/// 2^53. Integers below this are written as JSON numbers. Larger values are written as strings,
/// because a JSON reader may round them.
const JSON_SAFE_INTEGER_LIMIT: u64 = 9_007_199_254_740_992;

/// Bit widths up to this are written as JSON integers in `raw`, and as integers in `value`.
const JSON_SAFE_BITS: u16 = 53;

/// The frame an envelope comes from. Every envelope has one.
pub struct FrameCtx<'a> {
    pub source_file: &'a str,
    pub frame: &'a Frame,
}

/// The block an envelope comes from, with the position of its item in the frame.
pub struct BlockCtx<'a> {
    pub frame: FrameCtx<'a>,
    pub udp: &'a UdpDatagram<'a>,
    /// Position of this item in the list `split_datagram` returns, from 0. Padding takes a slot
    /// too, but padding is always last, so it never moves another item's index.
    pub block_index: u32,
    /// Offset of the item from the start of the UDP payload.
    pub offset: u32,
    /// The block's bytes, header included. For a fault, the payload bytes it covers.
    pub bytes: &'a [u8],
}

/// One JSON envelope, as written to `envelopes.ndjson` and `faults.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Envelope {
    pub envelope_version: &'static str,
    pub provenance: Provenance,
    pub asterix: Asterix,
    pub health: Health,
    /// Lowercase hex of the bytes in provenance.byte_span. None when byte_span is None.
    pub raw_hex: Option<String>,
    /// Set only on the cap line of a frame whose envelopes were over the faults.jsonl cap
    /// (ADR-001 addendum 8). Left out of every other envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<Suppressed>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Provenance {
    pub source_file: String,
    pub frame_index: u64,
    pub block_index_in_frame: Option<u32>,
    pub record_index_in_block: Option<u32>,
    pub pcap_ts_ns: String,
    pub net: Option<Net>,
    pub block_span: Option<Span>,
    pub byte_span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Net {
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: &'static str,
}

/// A byte range. `start` counts from the start of the frame data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Span {
    pub start: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Asterix {
    pub category: Option<u8>,
    pub edition: Option<String>,
    pub ref_edition: Option<String>,
    pub edition_confidence: Option<f64>,
    pub spec_source: Option<&'static str>,
    pub spec_rev: Option<String>,
    pub sac: Option<u8>,
    pub sic: Option<u8>,
    pub tod_seconds: Option<f64>,
    pub tod_source: Option<&'static str>,
    pub items: Map<String, Json>,
}

/// How many RECOVERED and QUARANTINED envelopes of one frame were left out of faults.jsonl by the
/// per-frame cap. Serialised as the top-level suppressed object of a cap line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Suppressed {
    pub recovered: u64,
    pub quarantined: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Health {
    pub status: HealthStatus,
    pub faults: Vec<Fault>,
}

/// The health of an envelope. Serialised with the spellings in the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum HealthStatus {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "RECOVERED")]
    Recovered,
    #[serde(rename = "QUARANTINED")]
    Quarantined,
}

/// The parts of a record's envelope that depend on the spec the record was decoded with.
struct Scope<'a> {
    /// The record whose Dependent elements are chosen against.
    record: &'a Record,
    /// Every fault of the record, which `decode_error` is looked up in.
    faults: &'a [Fault],
    /// The REF layout that RE items were decoded with. None inside an Explicit window.
    re: Option<&'a CategorySpec>,
}

impl Envelope {
    /// The envelope of one record of a block. `record_index` is its index in the block's record list.
    pub fn from_record(
        ctx: &BlockCtx<'_>,
        spec: &RegisteredSpec,
        record_index: u32,
        outcome: &RecordOutcome,
    ) -> Envelope {
        let record = &outcome.record;
        let byte_span = record_span(ctx, outcome.span);
        let raw_hex = byte_span
            .as_ref()
            .and(record_bytes(ctx, outcome.span))
            .map(hex);
        let summary = summarize(&spec.spec, record);
        let scope = Scope {
            record,
            faults: &record.faults,
            re: spec.re.as_ref(),
        };
        let items = object(
            &record.items,
            |name: &str| slot_variation(&spec.spec.slots, name),
            "",
            &scope,
        );
        Envelope {
            envelope_version: ENVELOPE_VERSION,
            provenance: Provenance {
                source_file: ctx.frame.source_file.to_string(),
                frame_index: ctx.frame.frame.index,
                block_index_in_frame: Some(ctx.block_index),
                record_index_in_block: Some(record_index),
                pcap_ts_ns: ctx.frame.frame.ts_ns.to_string(),
                net: Some(net_of(ctx.udp)),
                block_span: block_span(ctx),
                byte_span,
            },
            asterix: Asterix {
                category: Some(spec.spec.category),
                edition: Some(edition_text(&spec.spec.edition)),
                ref_edition: spec.re.as_ref().map(|re| edition_text(&re.edition)),
                edition_confidence: Some(1.0),
                spec_source: Some("asterix-specs"),
                spec_rev: Some(spec.spec_rev.clone()),
                sac: summary.sac,
                sic: summary.sic,
                tod_seconds: summary.tod_seconds,
                tod_source: summary.tod_source,
                items,
            },
            health: Health {
                status: health_status(outcome.status),
                faults: record_faults(ctx, outcome),
            },
            raw_hex,
            suppressed: None,
        }
    }

    /// The envelope of a block fault. None unless the fault has error severity: info and warning
    /// faults are counted in the summary and produce no envelope.
    pub fn from_block_fault(ctx: &BlockCtx<'_>, fault: &Fault) -> Option<Envelope> {
        if fault.code.severity() != Severity::Error {
            return None;
        }
        let span = block_span(ctx);
        let raw_hex = span.as_ref().map(|_| hex(ctx.bytes));
        Some(Envelope {
            envelope_version: ENVELOPE_VERSION,
            provenance: Provenance {
                source_file: ctx.frame.source_file.to_string(),
                frame_index: ctx.frame.frame.index,
                block_index_in_frame: Some(ctx.block_index),
                record_index_in_block: None,
                pcap_ts_ns: ctx.frame.frame.ts_ns.to_string(),
                net: Some(net_of(ctx.udp)),
                block_span: span.clone(),
                byte_span: span,
            },
            asterix: unspecified_asterix(),
            health: Health {
                status: HealthStatus::Quarantined,
                faults: vec![fault.clone()],
            },
            raw_hex,
            suppressed: None,
        })
    }

    /// The envelope of a frame fault. None unless the fault has error severity.
    pub fn from_frame_fault(ctx: &FrameCtx<'_>, fault: &Fault) -> Option<Envelope> {
        if fault.code.severity() != Severity::Error {
            return None;
        }
        Some(Envelope {
            envelope_version: ENVELOPE_VERSION,
            provenance: Provenance {
                source_file: ctx.source_file.to_string(),
                frame_index: ctx.frame.index,
                block_index_in_frame: None,
                record_index_in_block: None,
                pcap_ts_ns: ctx.frame.ts_ns.to_string(),
                net: None,
                block_span: None,
                byte_span: None,
            },
            asterix: unspecified_asterix(),
            health: Health {
                status: HealthStatus::Quarantined,
                faults: vec![fault.clone()],
            },
            raw_hex: None,
            suppressed: None,
        })
    }

    /// The cap line of a frame: written to faults.jsonl after the frame's last envelope, never to
    /// envelopes.ndjson. Its fault is WARN_FAULT_LINES_SUPPRESSED, and `suppressed` gives the counts.
    pub fn lines_suppressed(ctx: &FrameCtx<'_>, suppressed: Suppressed) -> Envelope {
        let detail = format!(
            "{} RECOVERED and {} QUARANTINED envelopes of this frame are not in faults.jsonl \
             (cap {} per status per frame); summary.json counts every record",
            suppressed.recovered, suppressed.quarantined, FRAME_LINE_CAP
        );
        Envelope {
            envelope_version: ENVELOPE_VERSION,
            provenance: Provenance {
                source_file: ctx.source_file.to_string(),
                frame_index: ctx.frame.index,
                block_index_in_frame: None,
                record_index_in_block: None,
                pcap_ts_ns: ctx.frame.ts_ns.to_string(),
                net: None,
                block_span: None,
                byte_span: None,
            },
            asterix: unspecified_asterix(),
            health: Health {
                status: HealthStatus::Quarantined,
                faults: vec![Fault {
                    code: FaultCode::WarnFaultLinesSuppressed,
                    item_path: None,
                    byte_offset_in_block: None,
                    frame_offset: None,
                    file_offset: None,
                    declared_len: None,
                    remaining_bytes: None,
                    action_taken: Action::None,
                    detail: Some(detail),
                }],
            },
            raw_hex: None,
            suppressed: Some(suppressed),
        }
    }
}

/// The `asterix` object of a block or frame fault. Nothing is known about the spec, so every
/// field is null and `items` is empty.
fn unspecified_asterix() -> Asterix {
    Asterix {
        category: None,
        edition: None,
        ref_edition: None,
        edition_confidence: None,
        spec_source: None,
        spec_rev: None,
        sac: None,
        sic: None,
        tod_seconds: None,
        tod_source: None,
        items: Map::new(),
    }
}

pub(crate) fn health_status(status: RecordStatus) -> HealthStatus {
    match status {
        RecordStatus::Ok => HealthStatus::Ok,
        RecordStatus::Recovered => HealthStatus::Recovered,
        RecordStatus::Quarantined => HealthStatus::Quarantined,
    }
}

/// The `asterix.items` entries the index row reads: I080, I170, I070, I131, I130 and I145.
/// Each entry is built by the same code as `from_record`, so the values are identical. Names
/// that are not in the list are skipped. A name that occurs twice keeps its last entry, as
/// `object` does.
#[cfg(feature = "index")]
pub(crate) fn index_items(spec: &RegisteredSpec, record: &Record) -> Map<String, Json> {
    const INDEX_ITEMS: [&str; 6] = ["080", "170", "070", "131", "130", "145"];
    let scope = Scope {
        record,
        faults: &record.faults,
        re: spec.re.as_ref(),
    };
    let mut items = Map::new();
    for (name, value) in &record.items {
        if !INDEX_ITEMS.contains(&name.as_str()) {
            continue;
        }
        let variation = slot_variation(&spec.spec.slots, name);
        let child_path = join_path("", name);
        items.insert(key_of(name), node(value, variation, &child_path, &scope));
    }
    items
}

/// The record's faults in decode order, then the faults the block added. Each one gets a
/// `frame_offset` when it has a block offset but no frame offset yet.
fn record_faults(ctx: &BlockCtx<'_>, outcome: &RecordOutcome) -> Vec<Fault> {
    outcome
        .record
        .faults
        .iter()
        .chain(outcome.faults.iter())
        .map(|fault| with_frame_offset(ctx, fault))
        .collect()
}

fn with_frame_offset(ctx: &BlockCtx<'_>, fault: &Fault) -> Fault {
    let mut fault = fault.clone();
    if fault.frame_offset.is_none() {
        if let Some(in_block) = fault.byte_offset_in_block {
            fault.frame_offset = ctx
                .udp
                .payload_offset
                .checked_add(ctx.offset)
                .and_then(|start| start.checked_add(in_block));
        }
    }
    fault
}

fn net_of(udp: &UdpDatagram<'_>) -> Net {
    Net {
        src_ip: udp.src_ip.to_string(),
        dst_ip: udp.dst_ip.to_string(),
        src_port: udp.src_port,
        dst_port: udp.dst_port,
        protocol: "UDP",
    }
}

/// The whole block: the UDP payload offset plus the block's offset in the payload.
fn block_span(ctx: &BlockCtx<'_>) -> Option<Span> {
    let start = u64::from(ctx.udp.payload_offset).checked_add(u64::from(ctx.offset))?;
    let length = u64::try_from(ctx.bytes.len()).ok()?;
    Some(Span { start, length })
}

/// A record's bytes inside the block. `span` is relative to the block, counted from the category
/// octet, so it already includes the 3-byte header. None on overflow.
fn record_span(ctx: &BlockCtx<'_>, span: (u32, u32)) -> Option<Span> {
    let (from, to) = span;
    let start = u64::from(ctx.udp.payload_offset)
        .checked_add(u64::from(ctx.offset))?
        .checked_add(u64::from(from))?;
    let length = u64::from(to).checked_sub(u64::from(from))?;
    Some(Span { start, length })
}

/// The bytes of a record inside the block, from `span` as `record_span` counts it. None when the
/// range does not fit in the block.
fn record_bytes<'b>(ctx: &BlockCtx<'b>, span: (u32, u32)) -> Option<&'b [u8]> {
    let (from, to) = span;
    ctx.bytes
        .get(usize::try_from(from).ok()?..usize::try_from(to).ok()?)
}

fn edition_text(edition: &Edition) -> String {
    format!("{}.{}", edition.major, edition.minor)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The variation of a top-level item, found by name.
fn slot_variation<'v>(slots: &'v [Option<ItemDef>], name: &str) -> Option<&'v Variation> {
    slots
        .iter()
        .flatten()
        .find(|item| item.name == name)
        .map(|item| &item.variation)
}

/// The variation of a named child of a Group, Extended or Compound item.
fn child_variation<'v>(parent: Option<&'v Variation>, name: &str) -> Option<&'v Variation> {
    match parent? {
        Variation::Group { fields } => field_variation(fields.iter(), name),
        Variation::Extended { groups } => groups
            .iter()
            .find_map(|fields| field_variation(fields.iter(), name)),
        Variation::Compound { slots } => slot_variation(slots, name),
        _ => None,
    }
}

fn field_variation<'v>(
    mut fields: impl Iterator<Item = &'v Field>,
    name: &str,
) -> Option<&'v Variation> {
    fields.find_map(|field| match field {
        Field::Item(item) if item.name == name => Some(&item.variation),
        _ => None,
    })
}

/// The element variation of a Repetitive item.
fn repetitive_element(variation: Option<&Variation>) -> Option<&Variation> {
    match variation {
        Some(Variation::Repetitive { element, .. }) => Some(element.as_ref()),
        _ => None,
    }
}

/// The JSON name of an item. A name made of digits gets an `I` prefix, so "010" becomes "I010".
/// Other names are kept as they are.
fn key_of(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) {
        format!("I{name}")
    } else {
        name.to_string()
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// The JSON object of a list of named items. `lookup` gives the variation of each child, and
/// `path` is the item path of the list's owner, as the decoder writes it.
fn object<'v, F>(
    items: &[(String, Value)],
    lookup: F,
    path: &str,
    scope: &Scope<'_>,
) -> Map<String, Json>
where
    F: Fn(&str) -> Option<&'v Variation>,
{
    items
        .iter()
        .map(|(name, value)| {
            let child_path = join_path(path, name);
            let variation = lookup(name.as_str());
            (key_of(name), node(value, variation, &child_path, scope))
        })
        .collect()
}

/// A Group or Extended item: its items, then `_ext` for Extended, then `_spare` when a spare is set.
/// `_spare` lists the spares in field order. Each entry is written as a `raw` value with no bit
/// width: an integer below 2^53, otherwise 16 lowercase hex digits.
fn fields_object(
    items: &[(String, Value)],
    spares: &[u64],
    groups_present: Option<usize>,
    variation: Option<&Variation>,
    path: &str,
    scope: &Scope<'_>,
) -> Map<String, Json> {
    let mut map = object(
        items,
        |name: &str| child_variation(variation, name),
        path,
        scope,
    );
    if let Some(groups) = groups_present {
        map.insert("_ext".to_string(), Json::from(groups));
    }
    if spares.iter().any(|spare| *spare != 0) {
        let entries = spares.iter().map(|spare| raw_by_value(*spare)).collect();
        map.insert("_spare".to_string(), Json::Array(entries));
    }
    map
}

/// The JSON node of one value. `variation` is None when the spec has no item for it.
fn node(value: &Value, variation: Option<&Variation>, path: &str, scope: &Scope<'_>) -> Json {
    match value {
        Value::Element { raw } => leaf(*raw, variation, scope.record),
        Value::Group { items, spares } => {
            Json::Object(fields_object(items, spares, None, variation, path, scope))
        }
        Value::Extended {
            groups_present,
            items,
            spares,
        } => Json::Object(fields_object(
            items,
            spares,
            Some(*groups_present),
            variation,
            path,
            scope,
        )),
        Value::Repetitive { elements } => {
            let element = repetitive_element(variation);
            Json::Array(
                elements
                    .iter()
                    .map(|item| node(item, element, path, scope))
                    .collect(),
            )
        }
        Value::Explicit {
            raw,
            decoded,
            overlay,
        } => explicit(
            raw,
            decoded.as_deref(),
            overlay.as_deref(),
            variation,
            path,
            scope,
        ),
        Value::Compound { items } => Json::Object(object(
            items,
            |name: &str| child_variation(variation, name),
            path,
            scope,
        )),
    }
}

/// An Element leaf: `raw`, then `value`, then `unit` for a Quantity or `label` for a Table entry.
/// With no spec for the element, `raw` is written by value and `value` is null.
fn leaf(raw: u64, variation: Option<&Variation>, record: &Record) -> Json {
    let Some(Variation::Element { bit_size, content }) = variation else {
        return json!({ "raw": raw_by_value(raw), "value": null });
    };
    let content = select_content(content, record);
    let mut map = Map::new();
    map.insert("raw".to_string(), raw_json(raw, *bit_size));
    map.insert("value".to_string(), value_json(content, raw, *bit_size));
    match content {
        Content::Quantity { unit, .. } => {
            map.insert("unit".to_string(), Json::String(unit.clone()));
        }
        Content::Table(entries) => {
            if let Some((_, label)) = entries.iter().find(|(key, _)| *key == raw) {
                map.insert("label".to_string(), Json::String(label.clone()));
            }
        }
        _ => {}
    }
    Json::Object(map)
}

/// `raw` of a leaf: an integer when the bit width is at most 53, else lowercase hex zero-padded
/// to ceil(bit_size / 4) digits.
fn raw_json(raw: u64, bit_size: u16) -> Json {
    if bit_size <= JSON_SAFE_BITS {
        Json::from(raw)
    } else {
        let digits = usize::from(bit_size).div_ceil(4);
        Json::String(format!("{raw:0digits$x}"))
    }
}

/// `raw` when no spec gives the bit width: an integer below 2^53, else 16 hex digits.
fn raw_by_value(raw: u64) -> Json {
    if raw < JSON_SAFE_INTEGER_LIMIT {
        Json::from(raw)
    } else {
        Json::String(format!("{raw:016x}"))
    }
}

/// `value` of a leaf, from the content it was decoded with. Null for Raw and BDS content, and for
/// a String whose characters are not in its table.
fn value_json(content: &Content, raw: u64, bit_size: u16) -> Json {
    match content {
        Content::Raw | Content::Bds => Json::Null,
        Content::Table(_) => int_json(i128::from(raw), bit_size),
        Content::String(kind) => string_value(kind, raw, bit_size).map_or(Json::Null, Json::String),
        Content::Integer { signed, .. } => {
            raw_value(raw, bit_size, *signed).map_or(Json::Null, |value| int_json(value, bit_size))
        }
        Content::Quantity { signed, lsb, .. } => quantity_value(raw, bit_size, *signed, lsb)
            .and_then(Number::from_f64)
            .map_or(Json::Null, Json::Number),
    }
}

/// An integer value: a JSON number at up to 53 bits, else its decimal string.
fn int_json(value: i128, bit_size: u16) -> Json {
    if bit_size <= JSON_SAFE_BITS {
        i64::try_from(value).map_or(Json::Null, Json::from)
    } else {
        Json::String(value.to_string())
    }
}

/// The text of a String content, or None when a character cannot be written.
fn string_value(kind: &StrKind, raw: u64, bit_size: u16) -> Option<String> {
    match kind {
        StrKind::Icao => icao_text(raw, bit_size),
        StrKind::Octal => octal_text(raw, bit_size),
        StrKind::Ascii => ascii_text(raw, bit_size),
    }
}

/// The number of groups of `width` bits in `bit_size`. None when the size is not a whole number
/// of groups.
fn group_count(bit_size: u16, width: u32) -> Option<u32> {
    let bits = u32::from(bit_size);
    if bits.checked_rem(width)? != 0 {
        return None;
    }
    bits.checked_div(width)
}

/// Group `index` of `count` groups of `width` bits. Group 0 is the most significant.
fn nth_group(raw: u64, width: u32, count: u32, index: u32) -> Option<u64> {
    let from_low = count.checked_sub(index)?.checked_sub(1)?;
    let shift = width.checked_mul(from_low)?;
    let mask = 1u64.checked_shl(width)?.checked_sub(1)?;
    Some(raw.checked_shr(shift)? & mask)
}

/// ICAO 6-bit characters, most significant first. Codes 1 to 26 are A to Z, 32 is a space and
/// 48 to 57 are 0 to 9. Any other code gives None for the whole value.
fn icao_text(raw: u64, bit_size: u16) -> Option<String> {
    let count = group_count(bit_size, 6)?;
    (0..count)
        .map(|index| icao_char(nth_group(raw, 6, count, index)?))
        .collect()
}

fn icao_char(code: u64) -> Option<char> {
    match code {
        1..=26 => char::from_u32(u32::try_from(code).ok()?.checked_add(0x40)?),
        32 => Some(' '),
        48..=57 => char::from_u32(u32::try_from(code).ok()?),
        _ => None,
    }
}

/// Octal 3-bit digits, most significant first. Leading zeros are kept.
fn octal_text(raw: u64, bit_size: u16) -> Option<String> {
    let count = group_count(bit_size, 3)?;
    (0..count)
        .map(|index| {
            let digit = nth_group(raw, 3, count, index)?;
            char::from_u32(u32::try_from(digit).ok()?.checked_add(u32::from(b'0'))?)
        })
        .collect()
}

/// ASCII bytes. Bytes 0x20 to 0x7E are characters, and any other byte gives None.
fn ascii_text(raw: u64, bit_size: u16) -> Option<String> {
    let count = group_count(bit_size, 8)?;
    (0..count)
        .map(|index| {
            let byte = u8::try_from(nth_group(raw, 8, count, index)?).ok()?;
            (0x20..=0x7e).contains(&byte).then_some(char::from(byte))
        })
        .collect()
}

/// An Explicit item: `len` (the length octet, L), `raw_hex`, `decoded`, `decode_error` and
/// `overlay`. `decoded` is written from the layout that decoded it. An RE uses the REF layout, and
/// an overlay layout is not known here, so an overlay's content is written from the raw bits.
fn explicit(
    raw: &[u8],
    decoded: Option<&Value>,
    overlay: Option<&str>,
    variation: Option<&Variation>,
    path: &str,
    scope: &Scope<'_>,
) -> Json {
    let layout = match variation {
        Some(Variation::Explicit {
            kind: ExplicitKind::ReservedExpansion,
        }) if overlay.is_none() => scope.re,
        _ => None,
    };
    let decoded_json = match decoded {
        None => Json::Null,
        Some(Value::Compound { items }) => {
            // The window's items resolve against its own items, as the decoder does.
            let inner = Record {
                items: items.clone(),
                faults: Vec::new(),
            };
            let inner_scope = Scope {
                record: &inner,
                faults: scope.faults,
                re: None,
            };
            Json::Object(object(
                items,
                |name: &str| layout.and_then(|spec| slot_variation(&spec.slots, name)),
                path,
                &inner_scope,
            ))
        }
        Some(other) => node(other, None, path, scope),
    };
    let decode_error = scope
        .faults
        .iter()
        .find(|fault| {
            fault.action_taken == Action::KeptRaw && fault.item_path.as_deref() == Some(path)
        })
        .map_or(Json::Null, |fault| Json::String(fault_text(fault)));
    json!({
        "len": raw.len().saturating_add(1),
        "raw_hex": hex(raw),
        "decoded": decoded_json,
        "decode_error": decode_error,
        "overlay": overlay.map_or(Json::Null, |label| Json::String(label.to_string())),
    })
}

/// `CODE: detail`, or `CODE` alone when the fault has no detail.
fn fault_text(fault: &Fault) -> String {
    let code = code_name(fault.code);
    match &fault.detail {
        Some(detail) => format!("{code}: {detail}"),
        None => code,
    }
}

/// The name of a code as the ADR writes it, such as `ERR_EXPLICIT_UNDERFLOW`.
pub(crate) fn code_name(code: FaultCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spare_is_an_array_of_integers_and_hex_strings_above_2_53() {
        let record = Record {
            items: Vec::new(),
            faults: Vec::new(),
        };
        let scope = Scope {
            record: &record,
            faults: &[],
            re: None,
        };
        let map = fields_object(&[], &[5, 1 << 60], None, None, "", &scope);
        assert_eq!(map.get("_spare"), Some(&json!([5, "1000000000000000"])));
    }
}

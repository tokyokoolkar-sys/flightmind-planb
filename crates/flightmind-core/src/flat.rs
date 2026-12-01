//! Flat columnar mapping (ADR-001, "Flat columnar mapping (Parquet / Arrow)"; plan step 14).
//!
//! `flat_columns` turns a registered spec (the Basic CAT021 spec and its REF 1.4 layout) into the
//! column list: the fixed provenance, ASTERIX summary, health and raw block columns, then one column
//! per leaf of the spec. `flatten` reads one envelope into one dense row, with cell `i` belonging to
//! column `i`. The column types are a plain enum named after the ADR's Arrow types, so this module
//! needs no Arrow crate. Step 19 maps them to Arrow.
//!
//! Repetitive items are written as JSON text (`_json`). Every Explicit item gets `_hex`. The REF 1.4
//! leaves sit under the RE item, named `i<cat>_re_<path>`.

use serde_json::{Map, Value as Json};

use crate::envelope::{code_name, Envelope, HealthStatus, Span};
use crate::spec::ir::{
    CategorySpec, Content, ExplicitKind, Field, ItemDef, RegisteredSpec, Rule, Variation,
};

/// A column type, named after the Arrow type the ADR table gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    Utf8Dict,
    Utf8,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Int64,
    Float32,
    Float64,
    TimestampNsUtc,
    Binary,
}

impl ColumnType {
    /// The spelling the ADR table uses, such as `utf8-dict` or `timestamp(ns, UTC)`.
    pub fn adr_name(self) -> &'static str {
        match self {
            ColumnType::Utf8Dict => "utf8-dict",
            ColumnType::Utf8 => "utf8",
            ColumnType::Uint8 => "uint8",
            ColumnType::Uint16 => "uint16",
            ColumnType::Uint32 => "uint32",
            ColumnType::Uint64 => "uint64",
            ColumnType::Int64 => "int64",
            ColumnType::Float32 => "float32",
            ColumnType::Float64 => "float64",
            ColumnType::TimestampNsUtc => "timestamp(ns, UTC)",
            ColumnType::Binary => "binary",
        }
    }
}

/// One column of the flat table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub arrow_type: ColumnType,
    /// True when the envelope can hold null in this place.
    pub nullable: bool,
    /// Where the value sits in the envelope JSON, dot-separated. Item keys are written as the
    /// envelope writes them, such as `I130` and `SP`.
    pub source_path: String,
    /// How `flatten` reads the value.
    pub source: ColumnSource,
}

/// How one column's value is read from an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColumnSource {
    /// A field of the envelope other than `asterix.items`.
    Fixed(FixedColumn),
    /// A leaf `{raw, value, ...}` object. `field` picks the number or text inside it.
    Leaf { steps: Vec<Step>, field: LeafField },
    /// The whole JSON node, written as text.
    Json { steps: Vec<Step> },
    /// The `raw_hex` text of an Explicit item.
    Hex { steps: Vec<Step> },
}

/// One step from `asterix.items` down to a node of the envelope JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Enter the object member with this key.
    Key(String),
    /// Enter an Explicit item's `decoded` content, unless its `overlay` is set.
    Decoded,
}

/// Which member of a leaf object holds the column's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafField {
    Raw,
    Value,
}

/// The envelope fields that are not in `asterix.items`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixedColumn {
    EnvelopeVersion,
    SourceFile,
    FrameIndex,
    BlockIndexInFrame,
    RecordIndexInBlock,
    PcapTsNs,
    SrcIp,
    DstIp,
    SrcPort,
    DstPort,
    Protocol,
    BlockStart,
    BlockLength,
    ByteStart,
    ByteLength,
    Category,
    Edition,
    RefEdition,
    EditionConfidence,
    SpecSource,
    SpecRev,
    Sac,
    Sic,
    TodSeconds,
    TodSource,
    Status,
    FaultCount,
    FirstFaultCode,
    FaultsJson,
    RawBlock,
}

/// One cell of a flat row.
#[derive(Debug, Clone, PartialEq)]
pub enum FlatValue {
    Null,
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    TimestampNs(i64),
}

impl FlatValue {
    /// True when this value can be stored in a column of type `ty`. Null fits every column.
    pub fn fits(&self, ty: ColumnType) -> bool {
        matches!(
            (self, ty),
            (FlatValue::Null, _)
                | (FlatValue::Int(_), ColumnType::Int64)
                | (
                    FlatValue::UInt(_),
                    ColumnType::Uint8
                        | ColumnType::Uint16
                        | ColumnType::Uint32
                        | ColumnType::Uint64
                )
                | (
                    FlatValue::Float(_),
                    ColumnType::Float32 | ColumnType::Float64
                )
                | (FlatValue::Str(_), ColumnType::Utf8 | ColumnType::Utf8Dict)
                | (FlatValue::Bytes(_), ColumnType::Binary)
                | (FlatValue::TimestampNs(_), ColumnType::TimestampNsUtc)
        )
    }
}

/// A value that could not be read from an envelope into its column.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("column {column}: {detail}")]
pub struct FlatError {
    pub column: String,
    pub detail: String,
}

/// The column list for a registered spec: the fixed columns first, then the item columns in FRN
/// order. An Explicit item's `_hex` comes before the REF leaves of an RE.
pub fn flat_columns(spec: &RegisteredSpec) -> Vec<ColumnDef> {
    let mut columns = fixed_columns();
    let root = Place {
        prefix: format!("i{:03}_", spec.spec.category),
        names: Vec::new(),
        steps: Vec::new(),
    };
    for item in spec.spec.slots.iter().flatten() {
        item_columns(item, &root, spec.re.as_ref(), &mut columns);
    }
    columns
}

/// The row for one envelope. On success, cell `i` belongs to `columns[i]`.
pub fn flatten(columns: &[ColumnDef], envelope: &Envelope) -> Result<Vec<FlatValue>, FlatError> {
    columns
        .iter()
        .map(|column| {
            let value = cell(column, envelope).map_err(|detail| column_error(column, detail))?;
            if matches!(value, FlatValue::Null) && !column.nullable {
                return Err(column_error(
                    column,
                    "null in a non-nullable column".to_string(),
                ));
            }
            if !value.fits(column.arrow_type) {
                return Err(column_error(
                    column,
                    format!("value does not fit {}", column.arrow_type.adr_name()),
                ));
            }
            Ok(value)
        })
        .collect()
}

fn column_error(column: &ColumnDef, detail: String) -> FlatError {
    FlatError {
        column: column.name.clone(),
        detail,
    }
}

fn fixed(
    column: FixedColumn,
    name: &str,
    arrow_type: ColumnType,
    nullable: bool,
    source_path: &str,
) -> ColumnDef {
    ColumnDef {
        name: name.to_string(),
        arrow_type,
        nullable,
        source_path: source_path.to_string(),
        source: ColumnSource::Fixed(column),
    }
}

/// The columns that do not depend on the spec: provenance, ASTERIX summary, health and raw block.
fn fixed_columns() -> Vec<ColumnDef> {
    vec![
        fixed(
            FixedColumn::EnvelopeVersion,
            "envelope_version",
            ColumnType::Utf8Dict,
            false,
            "envelope_version",
        ),
        fixed(
            FixedColumn::SourceFile,
            "source_file",
            ColumnType::Utf8Dict,
            false,
            "provenance.source_file",
        ),
        fixed(
            FixedColumn::FrameIndex,
            "frame_index",
            ColumnType::Uint64,
            false,
            "provenance.frame_index",
        ),
        fixed(
            FixedColumn::BlockIndexInFrame,
            "block_index_in_frame",
            ColumnType::Uint16,
            true,
            "provenance.block_index_in_frame",
        ),
        fixed(
            FixedColumn::RecordIndexInBlock,
            "record_index_in_block",
            ColumnType::Uint16,
            true,
            "provenance.record_index_in_block",
        ),
        fixed(
            FixedColumn::PcapTsNs,
            "pcap_ts_ns",
            ColumnType::TimestampNsUtc,
            false,
            "provenance.pcap_ts_ns",
        ),
        fixed(
            FixedColumn::SrcIp,
            "src_ip",
            ColumnType::Utf8Dict,
            true,
            "provenance.net.src_ip",
        ),
        fixed(
            FixedColumn::DstIp,
            "dst_ip",
            ColumnType::Utf8Dict,
            true,
            "provenance.net.dst_ip",
        ),
        fixed(
            FixedColumn::SrcPort,
            "src_port",
            ColumnType::Uint16,
            true,
            "provenance.net.src_port",
        ),
        fixed(
            FixedColumn::DstPort,
            "dst_port",
            ColumnType::Uint16,
            true,
            "provenance.net.dst_port",
        ),
        fixed(
            FixedColumn::Protocol,
            "protocol",
            ColumnType::Utf8Dict,
            true,
            "provenance.net.protocol",
        ),
        fixed(
            FixedColumn::BlockStart,
            "block_start",
            ColumnType::Uint32,
            true,
            "provenance.block_span.start",
        ),
        fixed(
            FixedColumn::BlockLength,
            "block_length",
            ColumnType::Uint32,
            true,
            "provenance.block_span.length",
        ),
        fixed(
            FixedColumn::ByteStart,
            "byte_start",
            ColumnType::Uint32,
            true,
            "provenance.byte_span.start",
        ),
        fixed(
            FixedColumn::ByteLength,
            "byte_length",
            ColumnType::Uint32,
            true,
            "provenance.byte_span.length",
        ),
        fixed(
            FixedColumn::Category,
            "category",
            ColumnType::Uint8,
            true,
            "asterix.category",
        ),
        fixed(
            FixedColumn::Edition,
            "edition",
            ColumnType::Utf8Dict,
            true,
            "asterix.edition",
        ),
        fixed(
            FixedColumn::RefEdition,
            "ref_edition",
            ColumnType::Utf8Dict,
            true,
            "asterix.ref_edition",
        ),
        fixed(
            FixedColumn::EditionConfidence,
            "edition_confidence",
            ColumnType::Float32,
            true,
            "asterix.edition_confidence",
        ),
        fixed(
            FixedColumn::SpecSource,
            "spec_source",
            ColumnType::Utf8Dict,
            true,
            "asterix.spec_source",
        ),
        fixed(
            FixedColumn::SpecRev,
            "spec_rev",
            ColumnType::Utf8Dict,
            true,
            "asterix.spec_rev",
        ),
        fixed(
            FixedColumn::Sac,
            "sac",
            ColumnType::Uint8,
            true,
            "asterix.sac",
        ),
        fixed(
            FixedColumn::Sic,
            "sic",
            ColumnType::Uint8,
            true,
            "asterix.sic",
        ),
        fixed(
            FixedColumn::TodSeconds,
            "tod_seconds",
            ColumnType::Float64,
            true,
            "asterix.tod_seconds",
        ),
        fixed(
            FixedColumn::TodSource,
            "tod_source",
            ColumnType::Utf8Dict,
            true,
            "asterix.tod_source",
        ),
        fixed(
            FixedColumn::Status,
            "status",
            ColumnType::Utf8Dict,
            false,
            "health.status",
        ),
        fixed(
            FixedColumn::FaultCount,
            "fault_count",
            ColumnType::Uint16,
            false,
            "health.faults",
        ),
        fixed(
            FixedColumn::FirstFaultCode,
            "first_fault_code",
            ColumnType::Utf8Dict,
            true,
            "health.faults[0].code",
        ),
        fixed(
            FixedColumn::FaultsJson,
            "faults_json",
            ColumnType::Utf8,
            false,
            "health.faults",
        ),
        fixed(
            FixedColumn::RawBlock,
            "raw_block",
            ColumnType::Binary,
            true,
            "raw_block_hex",
        ),
    ]
}

/// Where a walk stands: the column name prefix, the spec names below it, and the envelope steps
/// from `asterix.items` to the node.
#[derive(Debug, Clone)]
struct Place {
    prefix: String,
    names: Vec<String>,
    steps: Vec<Step>,
}

impl Place {
    /// The place of a named child item.
    fn child(&self, name: &str) -> Place {
        let mut names = self.names.clone();
        names.push(name.to_string());
        let mut steps = self.steps.clone();
        steps.push(Step::Key(key_of(name)));
        Place {
            prefix: self.prefix.clone(),
            names,
            steps,
        }
    }

    /// The column name: the prefix, the names in lower case joined with `_`, then `suffix`.
    fn column_name(&self, suffix: &str) -> String {
        let names: Vec<String> = self.names.iter().map(|name| name.to_lowercase()).collect();
        format!("{}{}{}", self.prefix, names.join("_"), suffix)
    }
}

/// Appends the columns of one item. `re` is the REF layout, given for the top-level items only.
fn item_columns(
    item: &ItemDef,
    place: &Place,
    re: Option<&CategorySpec>,
    out: &mut Vec<ColumnDef>,
) {
    let here = place.child(&item.name);
    variation_columns(&item.variation, &here, re, out);
}

fn variation_columns(
    variation: &Variation,
    place: &Place,
    re: Option<&CategorySpec>,
    out: &mut Vec<ColumnDef>,
) {
    match variation {
        Variation::Element { bit_size, content } => {
            if let Some((arrow_type, field)) = element_leaf(*bit_size, content) {
                push_leaf(place, arrow_type, field, out);
            }
        }
        Variation::Group { fields } => fields_columns(fields, place, re, out),
        Variation::Extended { groups } => {
            for fields in groups {
                fields_columns(fields, place, re, out);
            }
        }
        Variation::Repetitive { .. } => out.push(ColumnDef {
            name: place.column_name("_json"),
            arrow_type: ColumnType::Utf8,
            nullable: true,
            source_path: source_path(&place.steps, ""),
            source: ColumnSource::Json {
                steps: place.steps.clone(),
            },
        }),
        Variation::Explicit { kind } => {
            out.push(ColumnDef {
                name: place.column_name("_hex"),
                arrow_type: ColumnType::Utf8,
                nullable: true,
                source_path: source_path(&place.steps, ".raw_hex"),
                source: ColumnSource::Hex {
                    steps: place.steps.clone(),
                },
            });
            if let (ExplicitKind::ReservedExpansion, Some(layout)) = (kind, re) {
                let mut steps = place.steps.clone();
                steps.push(Step::Decoded);
                let re_place = Place {
                    prefix: format!("{}re_", place.prefix),
                    names: Vec::new(),
                    steps,
                };
                for item in layout.slots.iter().flatten() {
                    item_columns(item, &re_place, None, out);
                }
            }
        }
        Variation::Compound { slots } => {
            for item in slots.iter().flatten() {
                item_columns(item, place, re, out);
            }
        }
    }
}

/// Group and Extended fields. A spare is not an item, so it gets no column.
fn fields_columns(
    fields: &[Field],
    place: &Place,
    re: Option<&CategorySpec>,
    out: &mut Vec<ColumnDef>,
) {
    for field in fields {
        if let Field::Item(item) = field {
            item_columns(item, place, re, out);
        }
    }
}

fn push_leaf(place: &Place, arrow_type: ColumnType, field: LeafField, out: &mut Vec<ColumnDef>) {
    let suffix = match field {
        LeafField::Raw => ".raw",
        LeafField::Value => ".value",
    };
    out.push(ColumnDef {
        name: place.column_name(""),
        arrow_type,
        nullable: true,
        source_path: source_path(&place.steps, suffix),
        source: ColumnSource::Leaf {
            steps: place.steps.clone(),
            field,
        },
    });
}

/// The column type and envelope field of an Element. A Dependent element takes the contents of
/// its cases and default, without Raw ones. When they all agree, that is the type. Otherwise the
/// column holds the raw bits.
fn element_leaf(bit_size: u16, rule: &Rule<Content>) -> Option<(ColumnType, LeafField)> {
    match rule {
        Rule::ContextFree(content) => leaf_type(bit_size, content),
        Rule::Dependent { cases, default, .. } => {
            let remaining: Vec<&Content> = cases
                .iter()
                .map(|(_, content)| content)
                .chain(std::iter::once(default))
                .filter(|content| **content != Content::Raw)
                .collect();
            if remaining.is_empty() {
                return leaf_type(bit_size, &Content::Raw);
            }
            let kinds: Vec<Option<(ColumnType, LeafField)>> = remaining
                .iter()
                .map(|content| leaf_type(bit_size, content))
                .collect();
            match kinds.first().copied().flatten() {
                Some(kind) if kinds.iter().all(|other| *other == Some(kind)) => Some(kind),
                _ => Some((unsigned_type(bit_size), LeafField::Raw)),
            }
        }
    }
}

/// The column type of an Element with a fixed content, and the envelope leaf field it is read
/// from. None for BDS content, which has no column type in the ADR table.
fn leaf_type(bit_size: u16, content: &Content) -> Option<(ColumnType, LeafField)> {
    match content {
        Content::Raw => Some((unsigned_type(bit_size), LeafField::Raw)),
        Content::Table(_) => Some((unsigned_type(bit_size), LeafField::Value)),
        Content::Integer { signed: true, .. } => Some((ColumnType::Int64, LeafField::Value)),
        Content::Integer { signed: false, .. } => Some((unsigned_type(bit_size), LeafField::Value)),
        Content::Quantity { .. } => Some((ColumnType::Float64, LeafField::Value)),
        Content::String(_) => Some((ColumnType::Utf8, LeafField::Value)),
        Content::Bds => None,
    }
}

/// Unsigned values wider than 63 bits need uint64. Narrower ones fit int64.
fn unsigned_type(bit_size: u16) -> ColumnType {
    if bit_size > 63 {
        ColumnType::Uint64
    } else {
        ColumnType::Int64
    }
}

/// `asterix.items.` followed by the steps, then `suffix`.
fn source_path(steps: &[Step], suffix: &str) -> String {
    let parts: Vec<&str> = steps
        .iter()
        .map(|step| match step {
            Step::Key(key) => key.as_str(),
            Step::Decoded => "decoded",
        })
        .collect();
    format!("asterix.items.{}{}", parts.join("."), suffix)
}

/// The envelope key of an item name. A name made of digits gets an `I` prefix.
fn key_of(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) {
        format!("I{name}")
    } else {
        name.to_string()
    }
}

/// The cell of one column for one envelope.
fn cell(column: &ColumnDef, envelope: &Envelope) -> Result<FlatValue, String> {
    match &column.source {
        ColumnSource::Fixed(fixed) => fixed_value(*fixed, envelope),
        ColumnSource::Leaf { steps, field } => match find(&envelope.asterix.items, steps)? {
            Some(node) => leaf_value(node, *field, column.arrow_type),
            None => Ok(FlatValue::Null),
        },
        ColumnSource::Json { steps } => match find(&envelope.asterix.items, steps)? {
            Some(node) => serde_json::to_string(node)
                .map(FlatValue::Str)
                .map_err(|error| error.to_string()),
            None => Ok(FlatValue::Null),
        },
        ColumnSource::Hex { steps } => match find(&envelope.asterix.items, steps)? {
            Some(node) => match node.get("raw_hex").and_then(Json::as_str) {
                Some(text) => Ok(FlatValue::Str(text.to_string())),
                None => Err("raw_hex is missing or not a string".to_string()),
            },
            None => Ok(FlatValue::Null),
        },
    }
}

/// The JSON node at `steps`. None when a step meets a missing key, a null, or an overlay.
fn find<'a>(items: &'a Map<String, Json>, steps: &[Step]) -> Result<Option<&'a Json>, String> {
    let Some((first, rest)) = steps.split_first() else {
        return Err("a column has no steps".to_string());
    };
    let Step::Key(root) = first else {
        return Err("a column path starts with decoded".to_string());
    };
    let mut node = match items.get(root) {
        Some(value) if !value.is_null() => value,
        _ => return Ok(None),
    };
    for step in rest {
        node = match step {
            Step::Key(key) => match node {
                Json::Object(map) => match map.get(key) {
                    Some(value) if !value.is_null() => value,
                    _ => return Ok(None),
                },
                _ => return Err(format!("{key} is read from a value that is not an object")),
            },
            Step::Decoded => match node {
                Json::Object(map) => {
                    if map.get("overlay").is_some_and(|label| !label.is_null()) {
                        return Ok(None);
                    }
                    match map.get("decoded") {
                        Some(value) if !value.is_null() => value,
                        _ => return Ok(None),
                    }
                }
                _ => return Err("decoded is read from a value that is not an object".to_string()),
            },
        };
    }
    Ok(Some(node))
}

/// The value of a leaf object's `raw` or `value` member, converted to the column type.
fn leaf_value(node: &Json, field: LeafField, ty: ColumnType) -> Result<FlatValue, String> {
    let Json::Object(map) = node else {
        return Err("leaf is not an object".to_string());
    };
    let key = match field {
        LeafField::Raw => "raw",
        LeafField::Value => "value",
    };
    let leaf = match map.get(key) {
        Some(value) if !value.is_null() => value,
        _ => return Ok(FlatValue::Null),
    };
    let wrong = || format!("{key} is {leaf}, which is not a {}", ty.adr_name());
    match ty {
        ColumnType::Float32 | ColumnType::Float64 => {
            leaf.as_f64().map(FlatValue::Float).ok_or_else(wrong)
        }
        ColumnType::Int64 => int64_of(leaf, field).map(FlatValue::Int).ok_or_else(wrong),
        ColumnType::Uint64 => uint64_of(leaf, field)
            .map(FlatValue::UInt)
            .ok_or_else(wrong),
        ColumnType::Utf8 | ColumnType::Utf8Dict => leaf
            .as_str()
            .map(|text| FlatValue::Str(text.to_string()))
            .ok_or_else(wrong),
        _ => Err(format!("no leaf conversion for {}", ty.adr_name())),
    }
}

/// An Int64 leaf. A number is read directly. A string is hex for `raw` and decimal for `value`.
fn int64_of(leaf: &Json, field: LeafField) -> Option<i64> {
    match leaf {
        Json::Number(_) => leaf.as_i64(),
        Json::String(text) => match field {
            LeafField::Raw => u64::from_str_radix(text, 16)
                .ok()
                .and_then(|raw| i64::try_from(raw).ok()),
            LeafField::Value => text.parse::<i64>().ok(),
        },
        _ => None,
    }
}

/// A Uint64 leaf. Same rules as `int64_of`, without a sign.
fn uint64_of(leaf: &Json, field: LeafField) -> Option<u64> {
    match leaf {
        Json::Number(_) => leaf.as_u64(),
        Json::String(text) => match field {
            LeafField::Raw => u64::from_str_radix(text, 16).ok(),
            LeafField::Value => text.parse::<u64>().ok(),
        },
        _ => None,
    }
}

fn optional(value: Option<FlatValue>) -> FlatValue {
    value.unwrap_or(FlatValue::Null)
}

/// A span field as uint32. Null when the span is absent or the value overflows.
fn span_u32(span: Option<&Span>, pick: fn(&Span) -> u64) -> FlatValue {
    match span.map(|span| u32::try_from(pick(span))) {
        Some(Ok(value)) => FlatValue::UInt(u64::from(value)),
        _ => FlatValue::Null,
    }
}

/// A block or record index as uint16. Null when absent. Fails when the value does not fit.
fn small_index(value: Option<u32>) -> Result<FlatValue, String> {
    match value {
        None => Ok(FlatValue::Null),
        Some(index) => u16::try_from(index)
            .map(|small| FlatValue::UInt(u64::from(small)))
            .map_err(|_| format!("index {index} does not fit uint16")),
    }
}

fn status_text(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::Ok => "OK",
        HealthStatus::Recovered => "RECOVERED",
        HealthStatus::Quarantined => "QUARANTINED",
    }
}

/// The value of a fixed column.
fn fixed_value(column: FixedColumn, envelope: &Envelope) -> Result<FlatValue, String> {
    let provenance = &envelope.provenance;
    let asterix = &envelope.asterix;
    let health = &envelope.health;
    let net = provenance.net.as_ref();
    let value = match column {
        FixedColumn::EnvelopeVersion => FlatValue::Str(envelope.envelope_version.to_string()),
        FixedColumn::SourceFile => FlatValue::Str(provenance.source_file.clone()),
        FixedColumn::FrameIndex => FlatValue::UInt(provenance.frame_index),
        FixedColumn::BlockIndexInFrame => small_index(provenance.block_index_in_frame)?,
        FixedColumn::RecordIndexInBlock => small_index(provenance.record_index_in_block)?,
        FixedColumn::PcapTsNs => FlatValue::TimestampNs(
            provenance
                .pcap_ts_ns
                .parse::<i64>()
                .map_err(|error| format!("pcap_ts_ns {:?}: {error}", provenance.pcap_ts_ns))?,
        ),
        FixedColumn::SrcIp => optional(net.map(|net| FlatValue::Str(net.src_ip.clone()))),
        FixedColumn::DstIp => optional(net.map(|net| FlatValue::Str(net.dst_ip.clone()))),
        FixedColumn::SrcPort => optional(net.map(|net| FlatValue::UInt(u64::from(net.src_port)))),
        FixedColumn::DstPort => optional(net.map(|net| FlatValue::UInt(u64::from(net.dst_port)))),
        FixedColumn::Protocol => optional(net.map(|net| FlatValue::Str(net.protocol.to_string()))),
        FixedColumn::BlockStart => span_u32(provenance.block_span.as_ref(), |span| span.start),
        FixedColumn::BlockLength => span_u32(provenance.block_span.as_ref(), |span| span.length),
        FixedColumn::ByteStart => span_u32(provenance.byte_span.as_ref(), |span| span.start),
        FixedColumn::ByteLength => span_u32(provenance.byte_span.as_ref(), |span| span.length),
        FixedColumn::Category => {
            optional(asterix.category.map(|cat| FlatValue::UInt(u64::from(cat))))
        }
        FixedColumn::Edition => optional(asterix.edition.clone().map(FlatValue::Str)),
        FixedColumn::RefEdition => optional(asterix.ref_edition.clone().map(FlatValue::Str)),
        FixedColumn::EditionConfidence => {
            optional(asterix.edition_confidence.map(FlatValue::Float))
        }
        FixedColumn::SpecSource => optional(
            asterix
                .spec_source
                .map(|source| FlatValue::Str(source.to_string())),
        ),
        FixedColumn::SpecRev => optional(asterix.spec_rev.clone().map(FlatValue::Str)),
        FixedColumn::Sac => optional(asterix.sac.map(|sac| FlatValue::UInt(u64::from(sac)))),
        FixedColumn::Sic => optional(asterix.sic.map(|sic| FlatValue::UInt(u64::from(sic)))),
        FixedColumn::TodSeconds => optional(asterix.tod_seconds.map(FlatValue::Float)),
        FixedColumn::TodSource => optional(
            asterix
                .tod_source
                .map(|source| FlatValue::Str(source.to_string())),
        ),
        FixedColumn::Status => FlatValue::Str(status_text(health.status).to_string()),
        FixedColumn::FaultCount => FlatValue::UInt(u64::from(
            u16::try_from(health.faults.len()).unwrap_or(u16::MAX),
        )),
        FixedColumn::FirstFaultCode => optional(
            health
                .faults
                .first()
                .map(|fault| FlatValue::Str(code_name(fault.code))),
        ),
        FixedColumn::FaultsJson => FlatValue::Str(
            serde_json::to_string(&health.faults).map_err(|error| error.to_string())?,
        ),
        FixedColumn::RawBlock => match envelope.raw_block_hex.as_deref() {
            Some(text) => FlatValue::Bytes(decode_hex(text)?),
            None => FlatValue::Null,
        },
    };
    Ok(value)
}

/// Bytes from lower-case or upper-case hex text. Fails on an odd length or a non-hex pair.
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("raw_block_hex has odd length {}", text.len()));
    }
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
            if !digits.chars().all(|digit| digit.is_ascii_hexdigit()) {
                return Err(format!("raw_block_hex has a non-hex pair {digits:?}"));
            }
            u8::from_str_radix(digits, 16).map_err(|error| error.to_string())
        })
        .collect()
}

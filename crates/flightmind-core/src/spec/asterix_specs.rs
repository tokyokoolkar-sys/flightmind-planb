//! Loads the asterix-specs JSON into the IR in `ir.rs`. Only this module knows the JSON shape.
//! Every node is `{"tag": T, "contents": C}`. Errors carry a JSON pointer to the failing node.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use thiserror::Error;

use super::ir::{
    CategorySpec, Constraint, Content, Edition, ExplicitKind, Field, FspecKind, ItemDef, Rational,
    RepKind, Rule, SpecKind, StrKind, Variation,
};

/// Deepest variation nesting allowed. The variation of a catalogue item is level 1.
const MAX_NESTING: u8 = 32;

#[derive(Debug, PartialEq, Error)]
pub enum SpecError {
    #[error("bad JSON at {path}: {msg}")]
    Json { path: String, msg: String },
    #[error("unknown tag {tag:?} at {path}")]
    UnknownTag { path: String, tag: String },
    #[error("unsupported at {path}: {what}")]
    Unsupported { path: String, what: String },
    #[error("invalid spec at {path}: {rule}")]
    Invalid { path: String, rule: String },
    #[error("{name}: SHA-256 is {actual}, expected {expected}")]
    HashMismatch {
        name: String,
        expected: String,
        actual: String,
    },
}

/// Parses one asterix-specs document (`AsterixBasic` or `AsterixExpansion`).
pub fn parse_spec(json: &str) -> Result<CategorySpec, SpecError> {
    let root: Value = serde_json::from_str(json).map_err(|err| SpecError::Json {
        path: String::new(),
        msg: err.to_string(),
    })?;
    spec_from_value(&root, "")
}

/// Loads a spec from a parsed document. `path` is the JSON pointer of `v`.
pub(crate) fn spec_from_value(v: &Value, path: &str) -> Result<CategorySpec, SpecError> {
    let (tag, contents) = tagged(v, path)?;
    match tag {
        "AsterixBasic" => basic_spec(contents, &child(path, "contents")),
        "AsterixExpansion" => expansion_spec(contents, &child(path, "contents")),
        other => Err(unknown_tag(path, other)),
    }
}

fn basic_spec(contents: &Value, path: &str) -> Result<CategorySpec, SpecError> {
    let category = u8_field(contents, "category", path)?;
    let edition = edition_of(field(contents, "edition", path)?, &child(path, "edition"))?;

    // Every catalogue item must be used by exactly one UAP slot, so unused entries are kept here.
    let catalogue_path = child(path, "catalogue");
    let mut pool: BTreeMap<String, ItemDef> = BTreeMap::new();
    for (index, entry) in list(field(contents, "catalogue", path)?, &catalogue_path)?
        .iter()
        .enumerate()
    {
        let entry_path = child(&catalogue_path, &index.to_string());
        let item = item_from_value(entry, &entry_path, 0)?;
        let name = item.name.clone();
        if pool.insert(name.clone(), item).is_some() {
            return Err(invalid(
                &entry_path,
                format!("catalogue name {name} is used twice"),
            ));
        }
    }

    let uap_path = child(path, "uap");
    let (uap_tag, uap_contents) = tagged(field(contents, "uap", path)?, &uap_path)?;
    match uap_tag {
        "Uap" => {}
        "Uaps" => return Err(unsupported(&uap_path, "Uaps (more than one UAP)")),
        other => return Err(unknown_tag(&uap_path, other)),
    }

    let slots_path = child(&uap_path, "contents");
    let mut slots = Vec::new();
    for (index, slot) in list(uap_contents, &slots_path)?.iter().enumerate() {
        let slot_path = child(&slots_path, &index.to_string());
        let (slot_tag, slot_contents) = tagged(slot, &slot_path)?;
        match slot_tag {
            "UapItem" => {
                let name = slot_contents
                    .as_str()
                    .ok_or_else(|| json_err(&slot_path, "UapItem contents must be a string"))?;
                let item = pool.remove(name).ok_or_else(|| {
                    invalid(
                        &slot_path,
                        format!("UAP name {name} is not in the catalogue, or is used twice"),
                    )
                })?;
                slots.push(Some(item));
            }
            "UapItemSpare" => slots.push(None),
            "UapItemRFS" => return Err(unsupported(&slot_path, "UapItemRFS")),
            other => return Err(unknown_tag(&slot_path, other)),
        }
    }
    if let Some(name) = pool.keys().next() {
        return Err(invalid(
            &slots_path,
            format!("catalogue item {name} is not in the UAP"),
        ));
    }

    Ok(CategorySpec {
        kind: SpecKind::Basic,
        category,
        edition,
        fspec: FspecKind::Fx,
        slots,
    })
}

fn expansion_spec(contents: &Value, path: &str) -> Result<CategorySpec, SpecError> {
    let category = u8_field(contents, "category", path)?;
    let edition = edition_of(field(contents, "edition", path)?, &child(path, "edition"))?;
    let fspec = fspec_of(contents, path)?;
    let items_path = child(path, "items");
    let slots = slots_from_list(field(contents, "items", path)?, &items_path, 0)?;
    if let FspecKind::Fixed { bytes } = fspec {
        if slots.len() > usize::from(bytes).saturating_mul(8) {
            return Err(invalid(
                &items_path,
                format!("{} items do not fit in {bytes} FSPEC bytes", slots.len()),
            ));
        }
    }
    Ok(CategorySpec {
        kind: SpecKind::Expansion,
        category,
        edition,
        fspec,
        slots,
    })
}

/// `fspecByteSize` absent or null gives `Fx`; an integer 1..=8 gives `Fixed`.
fn fspec_of(contents: &Value, path: &str) -> Result<FspecKind, SpecError> {
    let size_path = child(path, "fspecByteSize");
    match contents.get("fspecByteSize") {
        None | Some(Value::Null) => Ok(FspecKind::Fx),
        Some(value) => {
            let size = value
                .as_u64()
                .ok_or_else(|| json_err(&size_path, "fspecByteSize must be an integer or null"))?;
            match u8::try_from(size) {
                Ok(bytes) if (1..=8).contains(&bytes) => Ok(FspecKind::Fixed { bytes }),
                _ => Err(invalid(
                    &size_path,
                    format!("fspecByteSize {size} is outside 1..=8"),
                )),
            }
        }
    }
}

fn edition_of(v: &Value, path: &str) -> Result<Edition, SpecError> {
    Ok(Edition {
        major: u8_field(v, "major", path)?,
        minor: u8_field(v, "minor", path)?,
    })
}

/// Reads a list of nodes where `null` marks an unused slot (Compound and Expansion items).
fn slots_from_list(v: &Value, path: &str, depth: u8) -> Result<Vec<Option<ItemDef>>, SpecError> {
    let mut slots = Vec::new();
    for (index, entry) in list(v, path)?.iter().enumerate() {
        if entry.is_null() {
            slots.push(None);
        } else {
            let entry_path = child(path, &index.to_string());
            slots.push(Some(item_from_value(entry, &entry_path, depth)?));
        }
    }
    check_unique_names(slots.iter().flatten().map(|item| item.name.as_str()), path)?;
    Ok(slots)
}

/// An item is a `NonSpare` object: `{name, rule}`. Its rule must be `ContextFree`. `parent_depth`
/// is the depth of the node that holds this item, so its variation is one level deeper.
fn item_from_value(v: &Value, path: &str, parent_depth: u8) -> Result<ItemDef, SpecError> {
    let name = field(v, "name", path)?
        .as_str()
        .ok_or_else(|| json_err(&child(path, "name"), "name must be a string"))?;
    let rule_path = child(path, "rule");
    let (rule_tag, variation_node) = tagged(field(v, "rule", path)?, &rule_path)?;
    match rule_tag {
        "ContextFree" => {}
        "Dependent" => {
            return Err(unsupported(
                &rule_path,
                "Dependent on a variation; only content may be Dependent",
            ))
        }
        other => return Err(unknown_tag(&rule_path, other)),
    }
    let variation = variation_from_value(
        variation_node,
        &child(&rule_path, "contents"),
        parent_depth.saturating_add(1),
    )?;
    Ok(ItemDef {
        name: name.to_string(),
        variation,
    })
}

/// Loads one variation node. `depth` is the level of this node, counted from 1.
pub(crate) fn variation_from_value(
    v: &Value,
    path: &str,
    depth: u8,
) -> Result<Variation, SpecError> {
    if depth > MAX_NESTING {
        return Err(invalid(
            path,
            format!("nesting is deeper than {MAX_NESTING} levels"),
        ));
    }
    let (tag, contents) = tagged(v, path)?;
    match tag {
        "Element" => element(contents, path),
        "Group" => group(contents, path, depth),
        "Extended" => extended(contents, path, depth),
        "Repetitive" => repetitive(contents, path, depth),
        "Explicit" => explicit(contents, path),
        "Compound" => compound(contents, path, depth),
        other => Err(unknown_tag(path, other)),
    }
}

fn element(contents: &Value, path: &str) -> Result<Variation, SpecError> {
    let bits_path = child(path, "bitSize");
    let bits = field(contents, "bitSize", path)?
        .as_u64()
        .ok_or_else(|| json_err(&bits_path, "bitSize must be an integer"))?;
    let bit_size = u16::try_from(bits)
        .ok()
        .filter(|size| (1..=64).contains(size))
        .ok_or_else(|| {
            invalid(
                &bits_path,
                format!("element bitSize {bits} is outside 1..=64"),
            )
        })?;
    let content = rule_content(field(contents, "rule", path)?, &child(path, "rule"))?;
    Ok(Variation::Element { bit_size, content })
}

/// A content rule. Only content may be `Dependent`.
fn rule_content(v: &Value, path: &str) -> Result<Rule<Content>, SpecError> {
    let (tag, contents) = tagged(v, path)?;
    match tag {
        "ContextFree" => Ok(Rule::ContextFree(content_from_value(
            contents,
            &child(path, "contents"),
        )?)),
        "Dependent" => dependent(contents, path),
        other => Err(unknown_tag(path, other)),
    }
}

fn dependent(contents: &Value, path: &str) -> Result<Rule<Content>, SpecError> {
    let paths_path = child(path, "path");
    let mut paths = Vec::new();
    for segments in list(field(contents, "path", path)?, &paths_path)? {
        let mut names = Vec::new();
        for name in list(segments, &paths_path)? {
            let name = name
                .as_str()
                .ok_or_else(|| json_err(&paths_path, "path segment must be a string"))?;
            names.push(name.to_string());
        }
        paths.push(names);
    }

    let cases_path = child(path, "cases");
    let mut cases = Vec::new();
    for case in list(field(contents, "cases", path)?, &cases_path)? {
        let [keys_node, content_node] = list(case, &cases_path)? else {
            return Err(json_err(&cases_path, "a case must be [keys, content]"));
        };
        let mut keys = Vec::new();
        for key in list(keys_node, &cases_path)? {
            let key = key
                .as_i64()
                .ok_or_else(|| json_err(&cases_path, "a case key must be an integer"))?;
            keys.push(key);
        }
        cases.push((keys, content_from_value(content_node, &cases_path)?));
    }

    let default_path = child(path, "default");
    Ok(Rule::Dependent {
        path: paths,
        cases,
        default: content_from_value(field(contents, "default", path)?, &default_path)?,
    })
}

fn content_from_value(v: &Value, path: &str) -> Result<Content, SpecError> {
    let (tag, contents) = tagged(v, path)?;
    let contents_path = child(path, "contents");
    match tag {
        "ContentRaw" => Ok(Content::Raw),
        "ContentTable" => table(contents, &contents_path),
        "ContentString" => {
            let (kind_tag, _) = tagged(contents, &contents_path)?;
            match kind_tag {
                "StringAscii" => Ok(Content::String(StrKind::Ascii)),
                "StringICAO" => Ok(Content::String(StrKind::Icao)),
                "StringOctal" => Ok(Content::String(StrKind::Octal)),
                other => Err(unknown_tag(&contents_path, other)),
            }
        }
        "ContentBds" => {
            let (kind_tag, _) = tagged(contents, &contents_path)?;
            match kind_tag {
                "BdsWithAddress" => Ok(Content::Bds),
                // No BdsAt node appears in the vendored files, so its shape is not loaded.
                "BdsAt" => Err(unsupported(
                    &contents_path,
                    "BdsAt has no sample in the vendored files",
                )),
                other => Err(unknown_tag(&contents_path, other)),
            }
        }
        "ContentInteger" => Ok(Content::Integer {
            signed: signedness(
                field(contents, "signedness", path)?,
                &child(path, "signedness"),
            )?,
            constraints: constraints(
                field(contents, "constraints", path)?,
                &child(path, "constraints"),
            )?,
        }),
        "ContentQuantity" => quantity(contents, path),
        other => Err(unknown_tag(path, other)),
    }
}

fn quantity(contents: &Value, path: &str) -> Result<Content, SpecError> {
    let lsb_path = child(path, "lsb");
    let lsb = number(field(contents, "lsb", path)?, &lsb_path)?;
    if lsb.num() <= 0 {
        return Err(invalid(
            &lsb_path,
            format!("lsb {}/{} must be greater than 0", lsb.num(), lsb.den()),
        ));
    }
    let unit = field(contents, "unit", path)?
        .as_str()
        .ok_or_else(|| json_err(&child(path, "unit"), "unit must be a string"))?;
    Ok(Content::Quantity {
        signed: signedness(
            field(contents, "signedness", path)?,
            &child(path, "signedness"),
        )?,
        lsb,
        unit: unit.to_string(),
        constraints: constraints(
            field(contents, "constraints", path)?,
            &child(path, "constraints"),
        )?,
    })
}

fn table(v: &Value, path: &str) -> Result<Content, SpecError> {
    let mut rows = Vec::new();
    for (index, row) in list(v, path)?.iter().enumerate() {
        let row_path = child(path, &index.to_string());
        let [code, label] = list(row, &row_path)? else {
            return Err(json_err(&row_path, "a table row must be [code, label]"));
        };
        let code = code
            .as_u64()
            .ok_or_else(|| json_err(&row_path, "a table code must be an integer"))?;
        let label = label
            .as_str()
            .ok_or_else(|| json_err(&row_path, "a table label must be a string"))?;
        rows.push((code, label.to_string()));
    }
    Ok(Content::Table(rows))
}

fn signedness(v: &Value, path: &str) -> Result<bool, SpecError> {
    let (tag, _) = tagged(v, path)?;
    match tag {
        "Signed" => Ok(true),
        "Unsigned" => Ok(false),
        other => Err(unknown_tag(path, other)),
    }
}

fn constraints(v: &Value, path: &str) -> Result<Vec<Constraint>, SpecError> {
    let mut out = Vec::new();
    for (index, entry) in list(v, path)?.iter().enumerate() {
        let entry_path = child(path, &index.to_string());
        let (tag, contents) = tagged(entry, &entry_path)?;
        let value = number(contents, &child(&entry_path, "contents"))?;
        let constraint = match tag {
            "EqualTo" => Constraint::EqualTo(value),
            "NotEqualTo" => Constraint::NotEqualTo(value),
            "GreaterThan" => Constraint::GreaterThan(value),
            "GreaterThanOrEqualTo" => Constraint::GreaterThanOrEqualTo(value),
            "LessThan" => Constraint::LessThan(value),
            "LessThanOrEqualTo" => Constraint::LessThanOrEqualTo(value),
            other => return Err(unknown_tag(&entry_path, other)),
        };
        out.push(constraint);
    }
    Ok(out)
}

/// Evaluates a number node exactly. Any zero division, negative or oversized power, or i64
/// overflow is a `SpecError`.
fn number(v: &Value, path: &str) -> Result<Rational, SpecError> {
    let (tag, contents) = tagged(v, path)?;
    let contents_path = child(path, "contents");
    match tag {
        "NumInt" => {
            let n = contents
                .as_i64()
                .ok_or_else(|| json_err(&contents_path, "NumInt contents must be an integer"))?;
            Ok(Rational::integer(n))
        }
        "NumDiv" => {
            let numerator = number(
                field(contents, "numerator", &contents_path)?,
                &child(&contents_path, "numerator"),
            )?;
            let denominator = number(
                field(contents, "denominator", &contents_path)?,
                &child(&contents_path, "denominator"),
            )?;
            numerator
                .checked_div(denominator)
                .ok_or_else(|| invalid(&contents_path, "NumDiv by zero or out of i64 range"))
        }
        "NumPow" => {
            let base = int_field(contents, "base", &contents_path)?;
            let exponent = int_field(contents, "exponent", &contents_path)?;
            let exp = u32::try_from(exponent).map_err(|_| {
                invalid(
                    &contents_path,
                    format!("NumPow exponent {exponent} is negative or too large"),
                )
            })?;
            Rational::checked_pow(base, exp).ok_or_else(|| {
                invalid(
                    &contents_path,
                    format!("NumPow {base} to the power {exponent} is out of i64 range"),
                )
            })
        }
        other => Err(unknown_tag(path, other)),
    }
}

fn group(contents: &Value, path: &str, depth: u8) -> Result<Variation, SpecError> {
    let fields = fields_from_list(contents, &child(path, "contents"), depth)?;
    check_fixed_fields(&fields, path)?;
    let variation = Variation::Group { fields };
    let bits = variation
        .bit_size()
        .ok_or_else(|| invalid(path, "group has no fixed size"))?;
    byte_aligned(bits, path, "group")?;
    Ok(variation)
}

/// The list is a flat sequence of fields, and each `null` ends one FX-bounded group.
fn extended(contents: &Value, path: &str, depth: u8) -> Result<Variation, SpecError> {
    let entries_path = child(path, "contents");
    let entries = list(contents, &entries_path)?;
    if !entries.last().is_some_and(Value::is_null) {
        return Err(unsupported(
            path,
            "Extended without a trailing null (no last FX bit)",
        ));
    }

    let mut groups: Vec<Vec<Field>> = Vec::new();
    let mut segment: Vec<Field> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.is_null() {
            if segment.is_empty() {
                return Err(invalid(
                    path,
                    format!("Extended group {} is empty", groups.len()),
                ));
            }
            check_fixed_fields(&segment, path)?;
            let bits = segment
                .iter()
                .try_fold(0u32, |acc, field| acc.checked_add(field.bit_size()?))
                .ok_or_else(|| invalid(path, "Extended group has no fixed size"))?;
            let with_fx = bits
                .checked_add(1)
                .ok_or_else(|| invalid(path, "Extended group is too large"))?;
            byte_aligned(with_fx, path, "Extended group with its FX bit")?;
            groups.push(std::mem::take(&mut segment));
        } else {
            let entry_path = child(&entries_path, &index.to_string());
            segment.push(field_from_value(entry, &entry_path, depth)?);
        }
    }
    check_unique_names(groups.iter().flatten().filter_map(field_name), path)?;
    Ok(Variation::Extended { groups })
}

fn repetitive(contents: &Value, path: &str, depth: u8) -> Result<Variation, SpecError> {
    let type_path = child(path, "type");
    let (type_tag, type_contents) = tagged(field(contents, "type", path)?, &type_path)?;
    let kind = match type_tag {
        "RepetitiveRegular" => {
            let byte_size = u8_field(type_contents, "byteSize", &child(&type_path, "contents"))?;
            if !(1..=2).contains(&byte_size) {
                return Err(invalid(
                    &type_path,
                    format!("byteSize {byte_size} is outside 1..=2"),
                ));
            }
            RepKind::Regular { byte_size }
        }
        "RepetitiveFx" => RepKind::Fx,
        other => return Err(unknown_tag(&type_path, other)),
    };

    let element_path = child(path, "variation");
    let element = variation_from_value(
        field(contents, "variation", path)?,
        &element_path,
        depth.saturating_add(1),
    )?;
    let bits = element
        .bit_size()
        .ok_or_else(|| invalid(&element_path, "repetitive element has no fixed size"))?;
    // A Regular element is a whole number of bytes. An Fx element gets its FX bit added.
    let fixed = match &kind {
        RepKind::Regular { .. } => bits,
        RepKind::Fx => bits
            .checked_add(1)
            .ok_or_else(|| invalid(&element_path, "repetitive element is too large"))?,
    };
    byte_aligned(fixed, &element_path, "repetitive element")?;
    Ok(Variation::Repetitive {
        kind,
        element: Box::new(element),
    })
}

/// `null` contents mean `Plain`. Otherwise the contents are a tagged kind node.
fn explicit(contents: &Value, path: &str) -> Result<Variation, SpecError> {
    if contents.is_null() {
        return Ok(Variation::Explicit {
            kind: ExplicitKind::Plain,
        });
    }
    let kind_path = child(path, "contents");
    let (kind_tag, _) = tagged(contents, &kind_path)?;
    let kind = match kind_tag {
        "ReservedExpansion" => ExplicitKind::ReservedExpansion,
        "SpecialPurpose" => ExplicitKind::SpecialPurpose,
        other => return Err(unknown_tag(&kind_path, other)),
    };
    Ok(Variation::Explicit { kind })
}

fn compound(contents: &Value, path: &str, depth: u8) -> Result<Variation, SpecError> {
    let slots_path = child(path, "contents");
    let slots = slots_from_list(contents, &slots_path, depth)?;
    // Each subfield of a Compound is a whole number of bytes, so its known size must be too.
    for item in slots.iter().flatten() {
        if let Some(bits) = item.variation.bit_size() {
            let item_path = child(&slots_path, &item.name);
            byte_aligned(bits, &item_path, "compound subfield")?;
        }
    }
    Ok(Variation::Compound { slots })
}

fn fields_from_list(v: &Value, path: &str, depth: u8) -> Result<Vec<Field>, SpecError> {
    let mut fields = Vec::new();
    for (index, entry) in list(v, path)?.iter().enumerate() {
        let entry_path = child(path, &index.to_string());
        fields.push(field_from_value(entry, &entry_path, depth)?);
    }
    check_unique_names(fields.iter().filter_map(field_name), path)?;
    Ok(fields)
}

fn field_from_value(v: &Value, path: &str, depth: u8) -> Result<Field, SpecError> {
    let (tag, contents) = tagged(v, path)?;
    match tag {
        "Spare" => {
            let contents_path = child(path, "contents");
            let bits = contents
                .as_u64()
                .ok_or_else(|| json_err(&contents_path, "Spare contents must be an integer"))?;
            let bits = u16::try_from(bits).map_err(|_| {
                invalid(&contents_path, format!("spare of {bits} bits is too large"))
            })?;
            Ok(Field::Spare { bits })
        }
        "Item" => Ok(Field::Item(item_from_value(contents, path, depth)?)),
        other => Err(unknown_tag(path, other)),
    }
}

fn field_name(field: &Field) -> Option<&str> {
    match field {
        Field::Item(item) => Some(item.name.as_str()),
        Field::Spare { .. } => None,
    }
}

/// Group and Extended fields must be Spare, Element or Group.
fn check_fixed_fields(fields: &[Field], path: &str) -> Result<(), SpecError> {
    let bad = fields.iter().find_map(|field| match field {
        Field::Item(item)
            if !matches!(
                item.variation,
                Variation::Element { .. } | Variation::Group { .. }
            ) =>
        {
            Some(item)
        }
        _ => None,
    });
    match bad {
        Some(item) => Err(invalid(
            path,
            format!("field {} must be Spare, Element or Group", item.name),
        )),
        None => Ok(()),
    }
}

fn byte_aligned(bits: u32, path: &str, what: &str) -> Result<(), SpecError> {
    if bits.checked_rem(8) == Some(0) {
        Ok(())
    } else {
        Err(invalid(
            path,
            format!("{what} is {bits} bits, not a whole number of bytes"),
        ))
    }
}

fn check_unique_names<'a>(
    names: impl Iterator<Item = &'a str>,
    path: &str,
) -> Result<(), SpecError> {
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(invalid(path, format!("name {name} is used twice here")));
        }
    }
    Ok(())
}

fn int_field(obj: &Value, key: &str, path: &str) -> Result<i64, SpecError> {
    field(obj, key, path)?
        .as_i64()
        .ok_or_else(|| json_err(&child(path, key), format!("`{key}` must be an integer")))
}

fn u8_field(obj: &Value, key: &str, path: &str) -> Result<u8, SpecError> {
    let value = field(obj, key, path)?
        .as_u64()
        .ok_or_else(|| json_err(path, format!("`{key}` must be an integer")))?;
    u8::try_from(value).map_err(|_| invalid(path, format!("`{key}` {value} is outside 0..=255")))
}

fn list<'a>(v: &'a Value, path: &str) -> Result<&'a [Value], SpecError> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| json_err(path, "expected a list"))
}

/// Reads `{"tag": T, "contents": C}` and returns `(T, C)`.
fn tagged<'a>(v: &'a Value, path: &str) -> Result<(&'a str, &'a Value), SpecError> {
    let tag = field(v, "tag", path)?
        .as_str()
        .ok_or_else(|| json_err(path, "tag must be a string"))?;
    let contents = field(v, "contents", path)?;
    Ok((tag, contents))
}

fn field<'a>(obj: &'a Value, key: &str, path: &str) -> Result<&'a Value, SpecError> {
    obj.get(key)
        .ok_or_else(|| json_err(path, format!("missing key `{key}`")))
}

/// Appends one JSON pointer segment. `~` and `/` are escaped as RFC 6901 requires.
fn child(path: &str, key: &str) -> String {
    let escaped = key.replace('~', "~0").replace('/', "~1");
    format!("{path}/{escaped}")
}

fn json_err(path: &str, msg: impl Into<String>) -> SpecError {
    SpecError::Json {
        path: path.to_string(),
        msg: msg.into(),
    }
}

fn invalid(path: &str, rule: impl Into<String>) -> SpecError {
    SpecError::Invalid {
        path: path.to_string(),
        rule: rule.into(),
    }
}

fn unsupported(path: &str, what: impl Into<String>) -> SpecError {
    SpecError::Unsupported {
        path: path.to_string(),
        what: what.into(),
    }
}

fn unknown_tag(path: &str, tag: &str) -> SpecError {
    SpecError::UnknownTag {
        path: path.to_string(),
        tag: tag.to_string(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use serde_json::json;

    fn element(bits: u64) -> Value {
        json!({"tag": "Element", "contents": {
            "bitSize": bits,
            "rule": {"tag": "ContextFree", "contents": {"tag": "ContentRaw", "contents": []}}
        }})
    }

    fn quantity_element(lsb: Value) -> Value {
        json!({"tag": "Element", "contents": {
            "bitSize": 8,
            "rule": {"tag": "ContextFree", "contents": {"tag": "ContentQuantity", "contents": {
                "signedness": {"tag": "Unsigned", "contents": []},
                "lsb": lsb,
                "unit": "s",
                "constraints": []
            }}}
        }})
    }

    fn item(name: &str, variation: Value) -> Value {
        json!({"name": name, "rule": {"tag": "ContextFree", "contents": variation}})
    }

    fn uap_item(name: &str) -> Value {
        json!({"tag": "UapItem", "contents": name})
    }

    fn basic(catalogue: Vec<Value>, uap: Vec<Value>) -> String {
        json!({"tag": "AsterixBasic", "contents": {
            "category": 21,
            "edition": {"major": 2, "minor": 4},
            "catalogue": catalogue,
            "uap": {"tag": "Uap", "contents": uap}
        }})
        .to_string()
    }

    fn error_of(json: &str) -> SpecError {
        parse_spec(json).expect_err("the spec should be rejected")
    }

    #[test]
    fn extended_group_with_wrong_bit_count_is_invalid() {
        let extended = json!({"tag": "Extended", "contents": [
            {"tag": "Item", "contents": item("A", element(3))},
            null
        ]});
        let json = basic(vec![item("E", extended)], vec![uap_item("E")]);
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn extended_without_trailing_null_is_unsupported() {
        let extended = json!({"tag": "Extended", "contents": [
            {"tag": "Item", "contents": item("A", element(7))}
        ]});
        let json = basic(vec![item("E", extended)], vec![uap_item("E")]);
        assert!(matches!(error_of(&json), SpecError::Unsupported { .. }));
    }

    #[test]
    fn unknown_variation_tag_is_rejected_with_its_path() {
        let json = basic(
            vec![item("F", json!({"tag": "Foo", "contents": []}))],
            vec![uap_item("F")],
        );
        match error_of(&json) {
            SpecError::UnknownTag { path, tag } => {
                assert_eq!(tag, "Foo");
                assert_eq!(path, "/contents/catalogue/0/rule/contents");
            }
            other => panic!("expected UnknownTag, got {other:?}"),
        }
    }

    #[test]
    fn dependent_on_a_variation_is_unsupported() {
        let dependent_item = json!({"name": "D", "rule": {"tag": "Dependent", "contents": {
            "path": [], "cases": [], "default": {"tag": "ContentRaw", "contents": []}
        }}});
        let json = basic(vec![dependent_item], vec![uap_item("D")]);
        assert!(matches!(error_of(&json), SpecError::Unsupported { .. }));
    }

    #[test]
    fn uap_item_rfs_is_unsupported() {
        let json = basic(
            vec![item("010", element(8))],
            vec![json!({"tag": "UapItemRFS", "contents": []})],
        );
        assert!(matches!(error_of(&json), SpecError::Unsupported { .. }));
    }

    #[test]
    fn uap_name_missing_from_catalogue_is_invalid() {
        let json = basic(vec![item("010", element(8))], vec![uap_item("X")]);
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn catalogue_item_missing_from_uap_is_invalid() {
        let json = basic(vec![item("010", element(8))], vec![]);
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn expansion_with_nine_items_and_one_fspec_byte_is_invalid() {
        let items: Vec<Value> = (0..9).map(|n| item(&format!("I{n}"), element(8))).collect();
        let json = json!({"tag": "AsterixExpansion", "contents": {
            "category": 21, "edition": {"major": 1, "minor": 4},
            "fspecByteSize": 1, "items": items
        }})
        .to_string();
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn expansion_with_null_fspec_size_loads_as_fx() {
        let json = json!({"tag": "AsterixExpansion", "contents": {
            "category": 21, "edition": {"major": 1, "minor": 4},
            "fspecByteSize": null, "items": [item("A", element(8))]
        }})
        .to_string();
        let spec = parse_spec(&json).expect("a null fspecByteSize loads");
        assert_eq!(spec.fspec, FspecKind::Fx);
    }

    #[test]
    fn group_nested_33_variation_levels_deep_is_invalid() {
        // Built in memory, not parsed: serde_json's own recursion limit (128) is hit before 33
        // levels of this JSON text. 32 Group nodes wrap one Element, which is the 33rd level.
        let mut variation = element(8);
        for n in 1..33 {
            variation = json!({"tag": "Group", "contents": [
                {"tag": "Item", "contents": item(&format!("G{n}"), variation)}
            ]});
        }
        match variation_from_value(&variation, "", 1) {
            Err(SpecError::Invalid { rule, .. }) => assert!(rule.contains("nesting")),
            other => panic!("expected Invalid for nesting, got {other:?}"),
        }
    }

    #[test]
    fn element_bit_size_65_is_invalid() {
        let json = basic(vec![item("010", element(65))], vec![uap_item("010")]);
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn quantity_lsb_dividing_by_zero_is_invalid() {
        let lsb = json!({"tag": "NumDiv", "contents": {
            "numerator": {"tag": "NumInt", "contents": 1},
            "denominator": {"tag": "NumInt", "contents": 0}
        }});
        let json = basic(
            vec![item("010", quantity_element(lsb))],
            vec![uap_item("010")],
        );
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }

    #[test]
    fn nesting_32_loads_33_is_invalid() {
        // Variation depth counts from 1. Each Group adds one level, so 31 Groups around an Element
        // is 32 levels and 32 Groups is 33.
        let groups = |count: usize| {
            let mut variation = element(8);
            for n in 1..=count {
                variation = json!({"tag": "Group", "contents": [
                    {"tag": "Item", "contents": item(&format!("G{n}"), variation)}
                ]});
            }
            variation
        };
        assert!(variation_from_value(&groups(31), "", 1).is_ok());
        match variation_from_value(&groups(32), "", 1) {
            Err(SpecError::Invalid { rule, .. }) => {
                assert_eq!(rule, "nesting is deeper than 32 levels");
            }
            other => panic!("expected Invalid for nesting, got {other:?}"),
        }
    }

    #[test]
    fn quantity_lsb_of_zero_is_invalid() {
        let lsb = json!({"tag": "NumInt", "contents": 0});
        let json = basic(
            vec![item("010", quantity_element(lsb))],
            vec![uap_item("010")],
        );
        assert!(matches!(error_of(&json), SpecError::Invalid { .. }));
    }
}

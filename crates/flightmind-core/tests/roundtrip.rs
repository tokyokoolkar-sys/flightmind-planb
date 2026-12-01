//! Round-trip properties for the encoder (ADR-001, plan step 8).
//!
//! A generator walks the CAT021 IR and builds random values: random present items, random raw
//! values within each bit width, extension counts, REP 0 to 4, and RE content decoded from the
//! REF spec. The properties are checked over those values.
use flightmind_core::codec::encode::{encode_record, EncodeError};
use flightmind_core::codec::{decode_record, DecodeCtx, Record, Value};
use flightmind_core::fault::Severity;
use flightmind_core::spec::ir::{ExplicitKind, Field, ItemDef, RegisteredSpec, RepKind, Variation};
use flightmind_core::spec::SpecRegistry;
use proptest::collection::vec;
use proptest::prelude::*;
use std::sync::OnceLock;

/// The number of random values each property checks. Set in the test config, not by the
/// PROPTEST_CASES environment variable.
const CASES: u32 = 10_000;

type Items = Vec<(String, Value)>;

/// The values of one Group or Extended: its items and its stored spares.
#[derive(Debug, Clone, Default)]
struct Pieces {
    items: Items,
    spares: Vec<u64>,
}

/// The loaded CAT021 spec with its REF attached. The error is kept as text so that it can be
/// shared between tests.
fn registry() -> Result<&'static SpecRegistry, TestCaseError> {
    static REGISTRY: OnceLock<Result<SpecRegistry, String>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| SpecRegistry::builtin().map_err(|err| err.to_string()))
        .as_ref()
        .map_err(|err| TestCaseError::fail(err.clone()))
}

fn cat021() -> Result<&'static RegisteredSpec, TestCaseError> {
    registry()?
        .get(21)
        .ok_or_else(|| TestCaseError::fail("CAT021 is not loaded"))
}

/// The REF spec as a root spec of its own, so its content can be encoded as a record.
fn ref_as_root(cat: &RegisteredSpec) -> Result<RegisteredSpec, TestCaseError> {
    let re = cat
        .re
        .clone()
        .ok_or_else(|| TestCaseError::fail("REF is not attached"))?;
    Ok(RegisteredSpec {
        spec: re,
        re: None,
        spec_rev: cat.spec_rev.clone(),
    })
}

/// A mask for the low `bits` bits, 0 to 64.
fn mask(bits: u32) -> u64 {
    if bits == 0 {
        0
    } else {
        u64::MAX >> (64 - bits.min(64))
    }
}

/// Widths of the 64-bit chunks of a spare, first chunk first. A zero-width spare is one 0.
fn chunk_widths(bits: u32) -> Vec<u32> {
    if bits == 0 {
        return vec![0];
    }
    let mut widths = Vec::new();
    let mut remaining = bits;
    while remaining > 0 {
        let width = remaining.min(64);
        widths.push(width);
        remaining -= width;
    }
    widths
}

fn spare_strategy(bits: u16) -> BoxedStrategy<Pieces> {
    let parts: Vec<BoxedStrategy<u64>> = chunk_widths(u32::from(bits))
        .into_iter()
        .map(|width| any::<u64>().prop_map(move |raw| raw & mask(width)).boxed())
        .collect();
    parts
        .prop_map(|spares| Pieces {
            items: Vec::new(),
            spares,
        })
        .boxed()
}

/// The pieces of a list of fields, in field order.
fn fields_strategy(fields: &[Field], re: &[Option<ItemDef>]) -> BoxedStrategy<Pieces> {
    let parts: Vec<BoxedStrategy<Pieces>> = fields
        .iter()
        .map(|field| match field {
            Field::Spare { bits } => spare_strategy(*bits),
            Field::Item(item) => {
                let name = item.name.clone();
                variation_strategy(&item.variation, re)
                    .prop_map(move |value| Pieces {
                        items: vec![(name.clone(), value)],
                        spares: Vec::new(),
                    })
                    .boxed()
            }
        })
        .collect();
    parts
        .prop_map(|pieces| {
            pieces
                .into_iter()
                .fold(Pieces::default(), |mut all, piece| {
                    all.items.extend(piece.items);
                    all.spares.extend(piece.spares);
                    all
                })
        })
        .boxed()
}

/// Random present items for a list of slots. At least one item is present, because an FSPEC
/// always has a presence bit.
fn items_strategy(slots: &[Option<ItemDef>], re: &[Option<ItemDef>]) -> BoxedStrategy<Items> {
    let defined: Vec<(String, BoxedStrategy<Value>)> = slots
        .iter()
        .flatten()
        .map(|item| (item.name.clone(), variation_strategy(&item.variation, re)))
        .collect();
    let names: Vec<String> = defined.iter().map(|(name, _)| name.clone()).collect();
    let values: Vec<BoxedStrategy<Value>> = defined.into_iter().map(|(_, value)| value).collect();
    (vec(any::<bool>(), names.len()), values)
        .prop_map(move |(mut present, values)| {
            if !present.iter().any(|on| *on) {
                if let Some(first) = present.first_mut() {
                    *first = true;
                }
            }
            names
                .iter()
                .cloned()
                .zip(values)
                .zip(present)
                .filter_map(|((name, value), on)| on.then_some((name, value)))
                .collect()
        })
        .boxed()
}

fn variation_strategy(variation: &Variation, re: &[Option<ItemDef>]) -> BoxedStrategy<Value> {
    match variation {
        Variation::Element { bit_size, .. } => {
            let bits = u32::from(*bit_size);
            any::<u64>()
                .prop_map(move |raw| Value::Element {
                    raw: raw & mask(bits),
                })
                .boxed()
        }
        Variation::Group { fields } => fields_strategy(fields, re)
            .prop_map(|pieces| Value::Group {
                items: pieces.items,
                spares: pieces.spares,
            })
            .boxed(),
        Variation::Extended { groups } => {
            // groups_present is 1 to the number of groups. Groups beyond it are dropped.
            let count = groups.len();
            if count == 0 {
                return Just(Value::Extended {
                    groups_present: 0,
                    items: Vec::new(),
                    spares: Vec::new(),
                })
                .boxed();
            }
            let all: Vec<BoxedStrategy<Pieces>> = groups
                .iter()
                .map(|group| fields_strategy(group, re))
                .collect();
            (1..=count, all)
                .prop_map(|(present, pieces)| {
                    let mut items = Vec::new();
                    let mut spares = Vec::new();
                    for piece in pieces.into_iter().take(present) {
                        items.extend(piece.items);
                        spares.extend(piece.spares);
                    }
                    Value::Extended {
                        groups_present: present,
                        items,
                        spares,
                    }
                })
                .boxed()
        }
        Variation::Repetitive { kind, element } => {
            // A regular count is 0 to 4. An FX-extended list has at least one element.
            let (least, most) = match kind {
                RepKind::Regular { .. } => (0usize, 4usize),
                RepKind::Fx => (1, 4),
            };
            let element = variation_strategy(element, re);
            (least..=most)
                .prop_flat_map(move |count| vec(element.clone(), count))
                .prop_map(|elements| Value::Repetitive { elements })
                .boxed()
        }
        Variation::Explicit { kind } => match kind {
            // RE content is generated as REF items. Its raw bytes are filled in afterwards.
            ExplicitKind::ReservedExpansion => {
                let ref_slots: Vec<Option<ItemDef>> = re.to_vec();
                items_strategy(&ref_slots, &[])
                    .prop_map(|items| Value::Explicit {
                        raw: Vec::new(),
                        decoded: Some(Box::new(Value::Compound { items })),
                        overlay: None,
                    })
                    .boxed()
            }
            ExplicitKind::Plain | ExplicitKind::SpecialPurpose => vec(any::<u8>(), 0..=254)
                .prop_map(|raw| Value::Explicit {
                    raw,
                    decoded: None,
                    overlay: None,
                })
                .boxed(),
        },
        Variation::Compound { slots } => items_strategy(slots, re)
            .prop_map(|items| Value::Compound { items })
            .boxed(),
    }
}

/// The raw bytes of each RE item are the REF record that its decoded items encode to. The
/// generator cannot know them, so they are filled in once the value tree is built.
fn fill_raw(value: &mut Value, ref_root: &RegisteredSpec) -> Result<(), EncodeError> {
    match value {
        Value::Element { .. } => Ok(()),
        Value::Group { items, .. } | Value::Compound { items } => {
            for (_, child) in items.iter_mut() {
                fill_raw(child, ref_root)?;
            }
            Ok(())
        }
        Value::Extended { items, .. } => {
            for (_, child) in items.iter_mut() {
                fill_raw(child, ref_root)?;
            }
            Ok(())
        }
        Value::Repetitive { elements } => {
            for child in elements.iter_mut() {
                fill_raw(child, ref_root)?;
            }
            Ok(())
        }
        Value::Explicit { raw, decoded, .. } => {
            if let Some(inner) = decoded {
                if let Value::Compound { items } = inner.as_ref() {
                    let content = Record {
                        items: items.clone(),
                        faults: Vec::new(),
                    };
                    *raw = encode_record(ref_root, &content)?;
                }
            }
            Ok(())
        }
    }
}

/// Random CAT021 record items with their RE raw bytes filled in.
fn cat021_items() -> BoxedStrategy<Items> {
    let spec = match cat021() {
        Ok(spec) => spec,
        Err(_) => return Just(Vec::new()).boxed(),
    };
    let re: Vec<Option<ItemDef>> = spec
        .re
        .as_ref()
        .map(|re| re.slots.clone())
        .unwrap_or_default();
    items_strategy(&spec.spec.slots, &re).boxed()
}

fn to_test_error(err: EncodeError) -> TestCaseError {
    TestCaseError::fail(err.to_string())
}

/// Builds the items with RE raw bytes filled in, the form that the encoder is given.
fn prepared(mut items: Items) -> Result<Items, TestCaseError> {
    let spec = cat021()?;
    let ref_root = ref_as_root(spec)?;
    for (_, value) in items.iter_mut() {
        fill_raw(value, &ref_root).map_err(to_test_error)?;
    }
    Ok(items)
}

/// A hand-built CAT021 record: I010, I040 with one extension, I130, I080, I170 and RE holding
/// BPS. The expected bytes are worked out by hand from the spec, not taken from the encoder.
///
/// FSPEC: FRN 1, 2, 6, 11, 29 and 48 are present. Seven octets, FX set on the first six.
/// 0xC5 0x11 0x01 0x01 0x81 0x01 0x04.
/// I010 SAC 0x01, SIC 0x02. I040 group 1: ATP 001, ARC 00, RC 0, RAB 0, FX 1 = 0x21;
/// group 2: seven zero bits, FX 0 = 0x00. I130 LAT 0x000040, LON 0x000080. I080 0x123456.
/// I170 0x123456789ABC. RE: L = 4, REF FSPEC 0x80 (BPS only), BPS 0x0001.
#[test]
fn hand_built_cat021_record_encodes_to_the_bytes_worked_out_by_hand() -> Result<(), TestCaseError> {
    let spec = cat021()?;
    let group = |items: Vec<(&str, u64)>| Value::Group {
        items: items
            .into_iter()
            .map(|(name, raw)| (name.to_string(), Value::Element { raw }))
            .collect(),
        spares: Vec::new(),
    };
    let extended_items: Items = [
        ("ATP", 1),
        ("ARC", 0),
        ("RC", 0),
        ("RAB", 0),
        ("DCR", 0),
        ("GBS", 0),
        ("SIM", 0),
        ("TST", 0),
        ("SAA", 0),
        ("CL", 0),
    ]
    .into_iter()
    .map(|(name, raw)| (name.to_string(), Value::Element { raw }))
    .collect();
    let items: Items = vec![
        ("010".to_string(), group(vec![("SAC", 0x01), ("SIC", 0x02)])),
        (
            "040".to_string(),
            Value::Extended {
                groups_present: 2,
                items: extended_items,
                spares: Vec::new(),
            },
        ),
        ("130".to_string(), group(vec![("LAT", 0x40), ("LON", 0x80)])),
        ("080".to_string(), Value::Element { raw: 0x12_3456 }),
        (
            "170".to_string(),
            Value::Element {
                raw: 0x1234_5678_9ABC,
            },
        ),
        (
            "RE".to_string(),
            Value::Explicit {
                raw: vec![0x80, 0x00, 0x01],
                decoded: Some(Box::new(Value::Compound {
                    items: vec![(
                        "BPS".to_string(),
                        Value::Group {
                            items: vec![("BPS".to_string(), Value::Element { raw: 0x001 })],
                            spares: vec![0],
                        },
                    )],
                })),
                overlay: None,
            },
        ),
    ];
    let expected: Vec<u8> = vec![
        0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
        0x01, 0x02, // I010
        0x21, 0x00, // I040
        0x00, 0x00, 0x40, 0x00, 0x00, 0x80, // I130
        0x12, 0x34, 0x56, // I080
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, // I170
        0x04, 0x80, 0x00, 0x01, // RE: L, REF FSPEC, BPS
    ];
    let record = Record {
        items: items.clone(),
        faults: Vec::new(),
    };
    let bytes = encode_record(spec, &record).map_err(to_test_error)?;
    println!("hand-built CAT021 record: {bytes:02X?}");
    prop_assert_eq!(&bytes, &expected);
    let (decoded, consumed) = decode_record(spec, &DecodeCtx::none(), &bytes, 0)
        .map_err(|err| TestCaseError::fail(format!("decode failed: {:?}", err.fault)))?;
    prop_assert_eq!(consumed, bytes.len());
    prop_assert_eq!(&decoded.items, &items);
    let again = encode_record(spec, &decoded).map_err(to_test_error)?;
    prop_assert_eq!(again, bytes);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    /// decode(encode(v)) gives back the items of v, and the record uses every byte it was given.
    #[test]
    fn decode_of_encode_gives_the_same_items(raw_items in cat021_items()) {
        let items = prepared(raw_items)?;
        let spec = cat021()?;
        let bytes = encode_record(spec, &Record { items: items.clone(), faults: Vec::new() })
            .map_err(to_test_error)?;
        let (decoded, consumed) = decode_record(spec, &DecodeCtx::none(), &bytes, 0)
            .map_err(|err| TestCaseError::fail(format!("decode failed: {:?}", err.fault)))?;
        prop_assert_eq!(consumed, bytes.len());
        prop_assert_eq!(&decoded.items, &items);
        // Warnings are allowed: generated raw values may lie outside a spec constraint.
        // An error-severity fault would mean the generator built a value the spec rejects.
        let errors: Vec<_> = decoded
            .faults
            .iter()
            .filter(|fault| fault.code.severity() == Severity::Error)
            .collect();
        prop_assert!(errors.is_empty(), "error faults: {:?}", errors);
    }

    /// encode(decode(encode(v))) gives back the same bytes as encode(v).
    #[test]
    fn encode_of_decode_of_encode_gives_the_same_bytes(raw_items in cat021_items()) {
        let items = prepared(raw_items)?;
        let spec = cat021()?;
        let bytes = encode_record(spec, &Record { items, faults: Vec::new() })
            .map_err(to_test_error)?;
        let (decoded, _) = decode_record(spec, &DecodeCtx::none(), &bytes, 0)
            .map_err(|err| TestCaseError::fail(format!("decode failed: {:?}", err.fault)))?;
        let again = encode_record(spec, &decoded).map_err(to_test_error)?;
        prop_assert_eq!(again, bytes);
    }
}

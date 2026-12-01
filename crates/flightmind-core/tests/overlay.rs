//! Overlay tests (ADR-001 addendum 5, Part B; plan step 12). Each overlay test writes its own
//! files into a temporary directory, which is removed when the test ends.
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flightmind_core::block::{decode_block, BlockOutcome, RecordOutcome, RecordStatus};
use flightmind_core::codec::{decode_record, Record, Value};
use flightmind_core::fault::{Action, FaultCode};
use flightmind_core::spec::overlay::OverlayError;
use flightmind_core::spec::SpecRegistry;
use serde_json::{json, Value as Json};

const SCHEMA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/overlay-1.0.0.schema.json"
);
const EXAMPLE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../overlays/examples/example-sp.overlay.json"
);
const EXAMPLE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../overlays/examples");

/// CAT021 record: FSPEC marks I010 and SP (FRN 49). I010 is SAC 1, SIC 1. SP is L = 4 with the
/// content FSPEC 0x80 (DATA16 present) and DATA16 0xABCD.
const RECORD_SAC_SIC_1_1: [u8; 13] = [
    0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x04, 0x80, 0xAB, 0xCD,
];
/// The same record with I010 0/0, which the example overlay matches.
const RECORD_SAC_SIC_0_0: [u8; 13] = [
    0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00, 0x04, 0x80, 0xAB, 0xCD,
];
/// The same record with I010 5/5, which no matched example overlay covers.
const RECORD_SAC_SIC_5_5: [u8; 13] = [
    0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x05, 0x05, 0x04, 0x80, 0xAB, 0xCD,
];

/// A temporary directory that is removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Result<TempDir, Box<dyn Error>> {
        let path =
            std::env::temp_dir().join(format!("flightmind-overlay-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(TempDir(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, file: &str, text: &str) -> Result<(), Box<dyn Error>> {
        fs::write(self.0.join(file), text)?;
        Ok(())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_json(path: &str) -> Result<Json, Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// The example overlay as a JSON document, for a test to change.
fn example_doc() -> Result<Json, Box<dyn Error>> {
    read_json(EXAMPLE_PATH)
}

/// Sets the value at a JSON pointer that already exists.
fn set(doc: &mut Json, pointer: &str, value: Json) -> Result<(), Box<dyn Error>> {
    let slot = doc.pointer_mut(pointer).ok_or("pointer is missing")?;
    *slot = value;
    Ok(())
}

/// Adds or replaces a key of the top-level object.
fn put(doc: &mut Json, key: &str, value: Json) -> Result<(), Box<dyn Error>> {
    doc.as_object_mut()
        .ok_or("overlay is not an object")?
        .insert(key.to_string(), value);
    Ok(())
}

/// An overlay file body with its id, its match list and its layout tag changed.
fn overlay_text(id: &str, matched: Option<Json>) -> Result<String, Box<dyn Error>> {
    let mut doc = example_doc()?;
    put(&mut doc, "id", json!(id))?;
    match matched {
        Some(matched) => put(&mut doc, "match", matched)?,
        None => {
            doc.as_object_mut()
                .ok_or("overlay is not an object")?
                .remove("match");
        }
    }
    Ok(serde_json::to_string_pretty(&doc)?)
}

fn matched_0_0() -> Json {
    json!({ "sac_sic": [[0, 0]] })
}

/// The error from loading the directory. The load must fail.
fn load_error(dir: &TempDir) -> Result<OverlayError, Box<dyn Error>> {
    match SpecRegistry::with_overlay_dir(dir.path()) {
        Ok(_) => Err("the overlay directory loaded but an error was expected".into()),
        Err(err) => Ok(err),
    }
}

/// Decodes the one CAT021 record in `body`, with the overlays of `registry`.
fn decode_one(registry: &SpecRegistry, body: &[u8]) -> Result<Record, Box<dyn Error>> {
    let spec = registry.get(21).ok_or("CAT021 is not loaded")?;
    match decode_record(spec, &registry.decode_ctx(), body, 0) {
        Ok((record, _)) => Ok(record),
        Err(err) => Err(format!("record failed: {:?}", err.fault).into()),
    }
}

/// Decodes the one CAT021 record in `body` inside a block, so the record status is known.
fn decode_block_one(registry: &SpecRegistry, body: &[u8]) -> Result<RecordOutcome, Box<dyn Error>> {
    let block_len = body.len().checked_add(3).ok_or("record is too long")?;
    let mut block = vec![21u8];
    block.extend_from_slice(&u16::try_from(block_len)?.to_be_bytes());
    block.extend_from_slice(body);
    match decode_block(registry, 21, &block) {
        BlockOutcome::Decoded { mut records, .. } if records.len() == 1 => {
            Ok(records.pop().ok_or("the block has no record")?)
        }
        other => Err(format!("expected one decoded record, got {other:?}").into()),
    }
}

/// The value of one Explicit item that an overlay decoded to a single 16-bit item, DATA16 0xABCD.
fn explicit_decoded_by(label: &str) -> Value {
    Value::Explicit {
        raw: vec![0x80, 0xAB, 0xCD],
        decoded: Some(Box::new(Value::Compound {
            items: vec![("DATA16".to_string(), Value::Element { raw: 0xABCD })],
        })),
        overlay: Some(Arc::from(label)),
    }
}

#[test]
fn example_overlay_validates_against_the_schema() -> Result<(), Box<dyn Error>> {
    let schema = read_json(SCHEMA_PATH)?;
    let example = read_json(EXAMPLE_PATH)?;
    let validator = jsonschema::validator_for(&schema)?;
    let errors: Vec<String> = validator
        .iter_errors(&example)
        .map(|error| error.to_string())
        .collect();
    assert!(errors.is_empty(), "schema errors: {errors:?}");
    Ok(())
}

#[test]
fn sp_record_with_sac_sic_1_1_stays_raw() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("sac-1-1-raw")?;
    dir.write(
        "example-sp.overlay.json",
        &overlay_text("example-sp", Some(matched_0_0()))?,
    )?;
    let registry = SpecRegistry::with_overlay_dir(dir.path())?;
    let record = decode_one(&registry, &RECORD_SAC_SIC_1_1)?;
    assert!(record.faults.is_empty(), "{:?}", record.faults);
    assert_eq!(
        record.get("SP"),
        Some(&Value::Explicit {
            raw: vec![0x80, 0xAB, 0xCD],
            decoded: None,
            overlay: None,
        })
    );
    Ok(())
}

#[test]
fn kind_category_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("kind-category")?;
    let mut doc = example_doc()?;
    set(&mut doc, "/kind", json!("category"))?;
    dir.write("category.overlay.json", &serde_json::to_string(&doc)?)?;
    match load_error(&dir)? {
        OverlayError::KindNotEnabled { kind, .. } => assert_eq!(kind, "category"),
        other => return Err(format!("expected KindNotEnabled, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn two_global_sp_overlays_give_conflict() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("two-global")?;
    dir.write("a.overlay.json", &overlay_text("sp-one", None)?)?;
    dir.write("b.overlay.json", &overlay_text("sp-two", None)?)?;
    match load_error(&dir)? {
        OverlayError::Conflict {
            kind,
            overlap,
            category,
            ..
        } => {
            assert_eq!(kind, "sp");
            assert_eq!(overlap, "both global");
            assert_eq!(category, 21);
        }
        other => return Err(format!("expected Conflict, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn two_matching_overlays_covering_0_0_give_conflict() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("two-matched")?;
    dir.write(
        "a.overlay.json",
        &overlay_text("sp-one", Some(matched_0_0()))?,
    )?;
    dir.write(
        "b.overlay.json",
        &overlay_text("sp-two", Some(matched_0_0()))?,
    )?;
    match load_error(&dir)? {
        OverlayError::Conflict { overlap, .. } => assert_eq!(overlap, "SAC/SIC 0/0"),
        other => return Err(format!("expected Conflict, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn two_megabyte_file_is_too_large() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("too-large")?;
    fs::write(dir.path().join("big.overlay.json"), vec![b' '; 2_000_000])?;
    match load_error(&dir)? {
        OverlayError::TooLarge { size, .. } => assert_eq!(size, 2_000_000),
        other => return Err(format!("expected TooLarge, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn unknown_top_level_key_is_a_format_error() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("unknown-key")?;
    let mut doc = example_doc()?;
    put(&mut doc, "surprise", json!(true))?;
    dir.write("extra.overlay.json", &serde_json::to_string(&doc)?)?;
    match load_error(&dir)? {
        OverlayError::Format { .. } => {}
        other => return Err(format!("expected Format, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn old_layout_tag_expansion_is_unknown() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("old-tag")?;
    let mut doc = example_doc()?;
    set(&mut doc, "/layout/tag", json!("Expansion"))?;
    dir.write("old.overlay.json", &serde_json::to_string(&doc)?)?;
    match load_error(&dir)? {
        OverlayError::UnknownLayoutTag { tag, .. } => assert_eq!(tag, "Expansion"),
        other => return Err(format!("expected UnknownLayoutTag, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn variation_layout_is_not_supported() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("variation-tag")?;
    let mut doc = example_doc()?;
    set(&mut doc, "/layout/tag", json!("Variation"))?;
    dir.write("variation.overlay.json", &serde_json::to_string(&doc)?)?;
    match load_error(&dir)? {
        OverlayError::LayoutNotSupported { tag, .. } => assert_eq!(tag, "Variation"),
        other => return Err(format!("expected LayoutNotSupported, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn layout_item_named_010_replaces_a_standard_item() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("replaces-010")?;
    let mut doc = example_doc()?;
    set(&mut doc, "/layout/contents/items/0/name", json!("010"))?;
    dir.write("replace.overlay.json", &serde_json::to_string(&doc)?)?;
    match load_error(&dir)? {
        OverlayError::ReplacesStandardItem { name, .. } => assert_eq!(name, "010"),
        other => return Err(format!("expected ReplacesStandardItem, got {other:?}").into()),
    }
    Ok(())
}

// Tests added beyond the list in addendum 5 item 6. Both use a global overlay, which is decoded
// without the SAC/SIC lookup, so they exercise the overlay decode path now.

#[test]
fn global_sp_overlay_decodes_the_sp_record() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("global-sp")?;
    dir.write("global.overlay.json", &overlay_text("sp-global", None)?)?;
    let registry = SpecRegistry::with_overlay_dir(dir.path())?;
    let record = decode_one(&registry, &RECORD_SAC_SIC_0_0)?;
    assert!(record.faults.is_empty(), "{:?}", record.faults);
    assert_eq!(
        record.get("SP"),
        Some(&explicit_decoded_by("sp-global@1.0.0"))
    );
    Ok(())
}

#[test]
fn example_overlay_loads_from_its_directory() -> Result<(), Box<dyn Error>> {
    let registry = SpecRegistry::with_overlay_dir(Path::new(EXAMPLE_DIR))?;
    let labels: Vec<&str> = registry
        .overlays()
        .iter()
        .map(|overlay| overlay.label.as_ref())
        .collect();
    assert_eq!(labels, ["example-sp@1.0.0"]);
    Ok(())
}

#[test]
fn example_record_decodes_under_the_matched_example_overlay() -> Result<(), Box<dyn Error>> {
    let registry = SpecRegistry::with_overlay_dir(Path::new(EXAMPLE_DIR))?;
    let outcome = decode_block_one(&registry, &RECORD_SAC_SIC_0_0)?;
    assert_eq!(outcome.status, RecordStatus::Ok);
    assert!(
        outcome.record.faults.is_empty(),
        "{:?}",
        outcome.record.faults
    );
    assert_eq!(
        outcome.record.get("SP"),
        Some(&explicit_decoded_by("example-sp@1.0.0"))
    );
    Ok(())
}

#[test]
fn sp_with_one_byte_past_its_layout_is_underflow_and_recovered() -> Result<(), Box<dyn Error>> {
    let registry = SpecRegistry::with_overlay_dir(Path::new(EXAMPLE_DIR))?;
    // L = 5: the content is FSPEC 0x80, DATA16 0xABCD and one byte the layout does not use.
    let body = [
        0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x00, 0x00, 0x05, 0x80, 0xAB, 0xCD, 0x00,
    ];
    let outcome = decode_block_one(&registry, &body)?;
    assert_eq!(outcome.status, RecordStatus::Recovered);
    assert_eq!(
        outcome.record.get("SP"),
        Some(&Value::Explicit {
            raw: vec![0x80, 0xAB, 0xCD, 0x00],
            decoded: None,
            overlay: Some(Arc::from("example-sp@1.0.0")),
        })
    );
    let underflow = outcome.record.faults.iter().any(|fault| {
        fault.code == FaultCode::ErrExplicitUnderflow
            && fault.action_taken == Action::KeptRaw
            && fault.item_path.as_deref() == Some("SP")
    });
    assert!(underflow, "{:?}", outcome.record.faults);
    Ok(())
}

#[test]
fn matched_overlay_wins_at_sac_sic_0_0_and_the_global_one_applies_at_5_5(
) -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("matched-and-global")?;
    dir.write("global.overlay.json", &overlay_text("sp-global", None)?)?;
    dir.write(
        "matched.overlay.json",
        &overlay_text("sp-matched", Some(matched_0_0()))?,
    )?;
    let registry = SpecRegistry::with_overlay_dir(dir.path())?;
    let at_0_0 = decode_one(&registry, &RECORD_SAC_SIC_0_0)?;
    assert_eq!(
        at_0_0.get("SP"),
        Some(&explicit_decoded_by("sp-matched@1.0.0"))
    );
    let at_5_5 = decode_one(&registry, &RECORD_SAC_SIC_5_5)?;
    assert_eq!(
        at_5_5.get("SP"),
        Some(&explicit_decoded_by("sp-global@1.0.0"))
    );
    Ok(())
}

#[test]
fn matched_re_overlay_decodes_the_re_item_under_the_overlay() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new("re-matched")?;
    let mut doc = example_doc()?;
    put(&mut doc, "id", json!("re-matched"))?;
    put(&mut doc, "kind", json!("re"))?;
    put(&mut doc, "match", matched_0_0())?;
    dir.write("re.overlay.json", &serde_json::to_string(&doc)?)?;
    let registry = SpecRegistry::with_overlay_dir(dir.path())?;
    // The FSPEC marks I010 and RE (FRN 48). Then I010 is 0/0 and RE is L = 4 with the layout's
    // FSPEC 0x80 and DATA16 0xABCD.
    let body = [
        0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x00, 0x00, 0x04, 0x80, 0xAB, 0xCD,
    ];
    let outcome = decode_block_one(&registry, &body)?;
    assert_eq!(outcome.status, RecordStatus::Ok);
    assert!(
        outcome.record.faults.is_empty(),
        "{:?}",
        outcome.record.faults
    );
    assert_eq!(
        outcome.record.get("RE"),
        Some(&explicit_decoded_by("re-matched@1.0.0"))
    );
    Ok(())
}

/// One 8-bit raw element, the innermost variation of the nesting tests.
fn leaf() -> Json {
    json!({"tag": "Element", "contents": {
        "bitSize": 8,
        "rule": {"tag": "ContextFree", "contents": {"tag": "ContentRaw", "contents": []}}
    }})
}

/// A Group with one field, `inner`.
fn group(inner: Json) -> Json {
    json!({"tag": "Group", "contents": [
        {"tag": "Item", "contents": {"name": "G", "rule": {"tag": "ContextFree", "contents": inner}}}
    ]})
}

/// A Repetitive of one-byte regular repeats of `inner`.
fn rep(inner: Json) -> Json {
    json!({"tag": "Repetitive", "contents": {
        "type": {"tag": "RepetitiveRegular", "contents": {"byteSize": 1}},
        "variation": inner
    }})
}

/// `wrap` applied `n` times to the leaf.
fn nested(n: usize, wrap: fn(Json) -> Json) -> Json {
    (0..n).fold(leaf(), |variation, _| wrap(variation))
}

/// A temporary directory holding one overlay whose layout item variation is `variation`.
fn nested_overlay(name: &str, variation: Json) -> Result<TempDir, Box<dyn Error>> {
    let dir = TempDir::new(name)?;
    let mut doc = example_doc()?;
    set(
        &mut doc,
        "/layout/contents/items/0/rule/contents",
        variation,
    )?;
    dir.write("nested.overlay.json", &serde_json::to_string(&doc)?)?;
    Ok(dir)
}

#[test]
fn nesting_23_groups_loads() -> Result<(), Box<dyn Error>> {
    let dir = nested_overlay("nesting-23-groups", nested(23, group))?;
    let _registry = SpecRegistry::with_overlay_dir(dir.path())?;
    Ok(())
}

#[test]
fn nesting_24_groups_is_a_format_error() -> Result<(), Box<dyn Error>> {
    let dir = nested_overlay("nesting-24-groups", nested(24, group))?;
    match load_error(&dir)? {
        OverlayError::Format { msg, .. } => {
            assert!(msg.contains("recursion limit exceeded"), "{msg}");
        }
        other => return Err(format!("expected Format, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn nesting_32_repetitives_is_a_spec_error() -> Result<(), Box<dyn Error>> {
    let dir = nested_overlay("nesting-32-repetitives", nested(32, rep))?;
    match load_error(&dir)? {
        OverlayError::Spec { source, .. } => {
            assert!(
                source
                    .to_string()
                    .contains("nesting is deeper than 32 levels"),
                "{source}"
            );
        }
        other => return Err(format!("expected Spec, got {other:?}").into()),
    }
    Ok(())
}

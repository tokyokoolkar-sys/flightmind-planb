//! Flat column mapping tests (ADR-001, "Flat columnar mapping"; plan step 14). The coverage test
//! walks the spec IR on its own, so it does not reuse the naming code under test.
use std::collections::HashSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;

use etherparse::PacketBuilder;
use flightmind_core::block::{decode_block, split_datagram, BlockOutcome, SplitItem};
use flightmind_core::envelope::{BlockCtx, Envelope, FrameCtx};
use flightmind_core::flat::{
    flat_columns, flatten, ColumnDef, ColumnSource, ColumnType, FlatValue,
};
use flightmind_core::frame::{udp_of, Frame, FrameOutcome};
use flightmind_core::spec::ir::{
    CategorySpec, ExplicitKind, Field, ItemDef, RegisteredSpec, Variation,
};
use flightmind_core::spec::SpecRegistry;
use serde_json::Value as Json;

type TestResult = Result<(), Box<dyn Error>>;

const DOC_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/flat-columns-cat021-2.4.md"
);

const TS_STEP7: u64 = 1_796_058_000_123_456_789;

/// A 30-byte CAT021 record: FSPEC, I010, I040, I130, I080, I170 and RE (BPS). Hand-worked in
/// `codec::decode`.
const GOOD_RECORD: [u8; 30] = [
    0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
    0x35, 0x0C, // I010
    0x0B, 0x8C, // I040
    0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
    0x48, 0x40, 0xD6, // I080
    0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
    0x04, 0x80, 0x08, 0x54, // RE
];

/// A record whose RE has L = 6 but uses 3 content bytes: ERR_EXPLICIT_UNDERFLOW, RE kept raw.
const RE_UNDERFLOW_RECORD: [u8; 13] = [
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, // FSPEC: FRN 48 only
    0x06, 0x80, 0x08, 0x54, 0x00, 0x00, // RE: L = 6, content 80 08 54 00 00
];

/// FSPEC 0x81 0x40 (FRN 1 and FRN 9), I010 SAC 0x35 SIC 0x0C, then I150 with IM = 1 and AS = 0x0320.
const I150_MACH_RECORD: [u8; 6] = [0x81, 0x40, 0x35, 0x0C, 0x83, 0x20];

/// The same record with IM = 0 and AS = 0x0400 (NM/s).
const I150_NMS_RECORD: [u8; 6] = [0x81, 0x40, 0x35, 0x0C, 0x04, 0x00];

/// The CAT021 Basic spec with its REF 1.4 layout attached.
fn cat021() -> Result<RegisteredSpec, Box<dyn Error>> {
    let registry = SpecRegistry::builtin()?;
    registry
        .get(21)
        .cloned()
        .ok_or_else(|| "CAT021 is not registered".into())
}

/// The column name of an item path, as the ADR writes it: `i021_130_lat`.
fn column_name(path: &[String], suffix: &str) -> String {
    let names: Vec<String> = path.iter().map(|name| name.to_lowercase()).collect();
    format!("i021_{}{}", names.join("_"), suffix)
}

/// Every non-repetitive leaf of the spec, as the column name it must map to. A Reserved Expansion
/// is entered through `re`, and every Explicit item maps to `_hex`. Spares are not leaves.
fn expected_leaf_names(spec: &CategorySpec, re: &CategorySpec, out: &mut Vec<String>) {
    for item in spec.slots.iter().flatten() {
        expected_item(item, &[], re, out);
    }
}

fn expected_item(item: &ItemDef, parent: &[String], re: &CategorySpec, out: &mut Vec<String>) {
    let mut path = parent.to_vec();
    path.push(item.name.clone());
    expected_variation(&item.variation, &path, re, out);
}

fn expected_variation(
    variation: &Variation,
    path: &[String],
    re: &CategorySpec,
    out: &mut Vec<String>,
) {
    match variation {
        Variation::Element { .. } => out.push(column_name(path, "")),
        Variation::Group { fields } => expected_fields(fields, path, re, out),
        Variation::Extended { groups } => {
            for fields in groups {
                expected_fields(fields, path, re, out);
            }
        }
        Variation::Repetitive { .. } => {}
        Variation::Explicit { kind } => {
            out.push(column_name(path, "_hex"));
            if *kind == ExplicitKind::ReservedExpansion {
                for item in re.slots.iter().flatten() {
                    expected_item(item, path, re, out);
                }
            }
        }
        Variation::Compound { slots } => {
            for item in slots.iter().flatten() {
                expected_item(item, path, re, out);
            }
        }
    }
}

fn expected_fields(fields: &[Field], path: &[String], re: &CategorySpec, out: &mut Vec<String>) {
    for field in fields {
        if let Field::Item(item) = field {
            expected_item(item, path, re, out);
        }
    }
}

/// The cell of the named column in `row`.
fn cell<'r>(
    columns: &[ColumnDef],
    row: &'r [FlatValue],
    name: &str,
) -> Result<&'r FlatValue, Box<dyn Error>> {
    let index = columns
        .iter()
        .position(|column| column.name == name)
        .ok_or_else(|| format!("no column {name}"))?;
    row.get(index)
        .ok_or_else(|| format!("row has no cell for {name}").into())
}

fn float_of(value: &FlatValue) -> Option<f64> {
    match value {
        FlatValue::Float(number) => Some(*number),
        _ => None,
    }
}

fn int_of(value: &FlatValue) -> Option<i64> {
    match value {
        FlatValue::Int(number) => Some(*number),
        _ => None,
    }
}

/// One CAT021 block: CAT, a 16-bit LEN that counts the header, then the records.
fn block_of(records: &[&[u8]]) -> Result<Vec<u8>, Box<dyn Error>> {
    let body: Vec<u8> = records
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    let len = u16::try_from(body.len() + 3)?;
    let mut bytes = vec![21];
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}

/// An Ethernet / IPv4 / UDP frame to port 21 carrying `payload`.
fn udp_frame(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
        .ipv4([192, 168, 1, 1], [192, 168, 1, 2], 20)
        .udp(21, 1234);
    let mut bytes = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut bytes, payload)?;
    Ok(bytes)
}

fn frame_at(data: Vec<u8>, ts_ns: u64) -> Result<Frame, Box<dyn Error>> {
    let (ts_sec, ts_frac) =
        flightmind_core::frame::split_ns(ts_ns).ok_or("timestamp does not fit")?;
    Ok(Frame {
        index: 0,
        file_offset: 0,
        ts_ns,
        ts_sec,
        ts_frac,
        linktype: 1,
        origlen: u32::try_from(data.len())?,
        data,
    })
}

/// Every envelope a UDP frame gives: one per record, one per block fault, and none for skipped
/// blocks or padding. Each comes from the decoder's real output.
fn envelopes_of(frame: &Frame) -> Result<Vec<Envelope>, Box<dyn Error>> {
    let registry = SpecRegistry::builtin()?;
    let datagram = match udp_of(frame, 1) {
        FrameOutcome::Udp(datagram) => datagram,
        other => return Err(format!("expected UDP, got {other:?}").into()),
    };
    let source_file = "test.pcap";
    let mut envelopes = Vec::new();
    for (index, item) in split_datagram(datagram.payload, datagram.payload_offset)
        .into_iter()
        .enumerate()
    {
        let block_index = u32::try_from(index)?;
        match item {
            SplitItem::Block { offset, cat, bytes } => {
                let ctx = BlockCtx {
                    frame: FrameCtx { source_file, frame },
                    udp: &datagram,
                    block_index,
                    offset,
                    bytes,
                };
                match decode_block(&registry, cat, bytes) {
                    BlockOutcome::Skipped(fault) => {
                        envelopes.extend(Envelope::from_block_fault(&ctx, &fault));
                    }
                    BlockOutcome::Decoded { records, .. } => {
                        let spec = registry.get(cat).ok_or("a decoded block has no spec")?;
                        for (record_index, outcome) in records.iter().enumerate() {
                            envelopes.push(Envelope::from_record(
                                &ctx,
                                spec,
                                u32::try_from(record_index)?,
                                outcome,
                            ));
                        }
                    }
                }
            }
            SplitItem::Fault { offset, len, fault } => {
                let start = usize::try_from(offset)?;
                let end = start
                    .checked_add(usize::try_from(len)?)
                    .ok_or("fault overflows")?;
                let bytes = datagram
                    .payload
                    .get(start..end)
                    .ok_or("fault bytes lie outside the payload")?;
                let ctx = BlockCtx {
                    frame: FrameCtx { source_file, frame },
                    udp: &datagram,
                    block_index,
                    offset,
                    bytes,
                };
                envelopes.extend(Envelope::from_block_fault(&ctx, &fault));
            }
            SplitItem::Padding { .. } => {}
        }
    }
    Ok(envelopes)
}

/// The one envelope that a single record gives inside a one-record block.
fn envelope_of_record(record: &[u8]) -> Result<Envelope, Box<dyn Error>> {
    let frame = frame_at(udp_frame(&block_of(&[record])?)?, TS_STEP7)?;
    let mut envelopes = envelopes_of(&frame)?;
    if envelopes.len() != 1 {
        return Err(format!("expected one envelope, got {}", envelopes.len()).into());
    }
    envelopes.pop().ok_or_else(|| "no envelope".into())
}

/// The envelope of a frame whose UDP length field is larger than its captured bytes.
fn frame_fault_envelope() -> Result<Envelope, Box<dyn Error>> {
    // The UDP length field (bytes 38..40) says 200, but the frame holds only its captured bytes.
    let mut data = udp_frame(&[21, 0, 3])?;
    data.get_mut(38..40)
        .ok_or("frame shorter than the UDP length field")?
        .copy_from_slice(&200_u16.to_be_bytes());
    let frame = frame_at(data, TS_STEP7)?;
    match udp_of(&frame, 1) {
        FrameOutcome::Fault(fault) => {
            let ctx = FrameCtx {
                source_file: "test.pcap",
                frame: &frame,
            };
            Envelope::from_frame_fault(&ctx, &fault)
                .ok_or_else(|| "a frame fault gave no envelope".into())
        }
        other => Err(format!("expected a frame fault, got {other:?}").into()),
    }
}

#[test]
fn column_names_are_unique() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let names: HashSet<&str> = columns.iter().map(|column| column.name.as_str()).collect();
    assert_eq!(names.len(), columns.len(), "duplicate column names");
    Ok(())
}

#[test]
fn every_non_repetitive_leaf_maps_to_exactly_one_column() -> TestResult {
    let registered = cat021()?;
    let re = registered.re.clone().ok_or("REF 1.4 is not attached")?;
    let columns = flat_columns(&registered);
    let mut expected = Vec::new();
    expected_leaf_names(&registered.spec, &re, &mut expected);
    let mut failures = Vec::new();
    for name in &expected {
        let count = columns.iter().filter(|column| &column.name == name).count();
        if count != 1 {
            failures.push(format!("{name}: {count} columns"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} leaves do not map to exactly one column: {:?}",
        failures.len(),
        expected.len(),
        failures
    );
    Ok(())
}

#[test]
fn i021_130_lat_is_float64() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let lat = columns
        .iter()
        .find(|column| column.name == "i021_130_lat")
        .ok_or("i021_130_lat is missing")?;
    assert_eq!(lat.arrow_type, ColumnType::Float64);
    Ok(())
}

#[test]
fn i021_250_json_exists() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let json = columns
        .iter()
        .find(|column| column.name == "i021_250_json")
        .ok_or("i021_250_json is missing")?;
    assert_eq!(json.arrow_type, ColumnType::Utf8);
    Ok(())
}

#[test]
fn cat021_with_re_has_205_columns() -> TestResult {
    let columns = flat_columns(&cat021()?);
    assert_eq!(columns.len(), 205);
    Ok(())
}

#[test]
fn i021_150_as_is_float64_from_its_value_field() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let column = columns
        .iter()
        .find(|column| column.name == "i021_150_as")
        .ok_or("i021_150_as is missing")?;
    assert_eq!(column.arrow_type, ColumnType::Float64);
    assert_eq!(column.source_path, "asterix.items.I150.AS.value");
    Ok(())
}

#[test]
fn i021_re_bps_bps_is_float64() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let column = columns
        .iter()
        .find(|column| column.name == "i021_re_bps_bps")
        .ok_or("i021_re_bps_bps is missing")?;
    assert_eq!(column.arrow_type, ColumnType::Float64);
    assert_eq!(column.source_path, "asterix.items.RE.decoded.BPS.BPS.value");
    assert!(matches!(column.source, ColumnSource::Leaf { .. }));
    Ok(())
}

#[test]
fn i021_re_hex_is_utf8() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let column = columns
        .iter()
        .find(|column| column.name == "i021_re_hex")
        .ok_or("i021_re_hex is missing")?;
    assert_eq!(column.arrow_type, ColumnType::Utf8);
    Ok(())
}

#[test]
fn without_re_the_only_i021_re_column_is_i021_re_hex() -> TestResult {
    let mut registered = cat021()?;
    registered.re = None;
    let columns = flat_columns(&registered);
    let re_names: Vec<&str> = columns
        .iter()
        .map(|column| column.name.as_str())
        .filter(|name| name.starts_with("i021_re_"))
        .collect();
    assert_eq!(re_names, ["i021_re_hex"]);
    Ok(())
}

/// Writes the column table to the doc file. Running the test again gives the same bytes.
#[test]
fn doc_table_is_regenerated() -> TestResult {
    let columns = flat_columns(&cat021()?);
    fs::write(DOC_PATH, render(&columns))?;
    Ok(())
}

#[test]
fn good_record_flattens_to_the_expected_cells() -> TestResult {
    let envelope = envelope_of_record(&GOOD_RECORD)?;
    let columns = flat_columns(&cat021()?);
    let row = flatten(&columns, &envelope)?;
    assert_eq!(row.len(), columns.len());
    // LAT raw 0x100000 and LON raw 0xE00000 (signed 24 bits), with LSB 180/2^23 from the vendored
    // spec. These values are derived from that LSB; the step 7 comments give no numbers.
    let lat = float_of(cell(&columns, &row, "i021_130_lat")?).ok_or("lat is not a float")?;
    let lon = float_of(cell(&columns, &row, "i021_130_lon")?).ok_or("lon is not a float")?;
    assert!((lat - 22.5).abs() < 1e-12, "lat was {lat}");
    assert!((lon - -45.0).abs() < 1e-12, "lon was {lon}");
    // BPS raw 0x0854 = 2132, with LSB 1/10.
    let bps = float_of(cell(&columns, &row, "i021_re_bps_bps")?).ok_or("bps is not a float")?;
    assert!((bps - 213.2).abs() < 1e-9, "bps was {bps}");
    assert_eq!(
        cell(&columns, &row, "i021_re_hex")?,
        &FlatValue::Str("800854".to_string())
    );
    assert_eq!(cell(&columns, &row, "i021_150_as")?, &FlatValue::Null);
    assert_eq!(cell(&columns, &row, "i021_sp_hex")?, &FlatValue::Null);
    assert_eq!(
        cell(&columns, &row, "raw_bytes")?,
        &FlatValue::Bytes(GOOD_RECORD.to_vec())
    );
    Ok(())
}

#[test]
fn i150_mach_record_flattens_to_im_1_and_as_0_8() -> TestResult {
    let registered = cat021()?;
    let item = registered.spec.slots.get(8).and_then(|slot| slot.as_ref());
    assert_eq!(item.map(|item| item.name.as_str()), Some("150"));
    let columns = flat_columns(&registered);
    let row = flatten(&columns, &envelope_of_record(&I150_MACH_RECORD)?)?;
    assert_eq!(int_of(cell(&columns, &row, "i021_150_im")?), Some(1));
    let as_value = float_of(cell(&columns, &row, "i021_150_as")?).ok_or("AS is not a float")?;
    assert!((as_value - 0.8).abs() < 1e-12, "AS was {as_value}");
    Ok(())
}

#[test]
fn i150_nms_record_flattens_to_im_0_and_as_0_0625() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let row = flatten(&columns, &envelope_of_record(&I150_NMS_RECORD)?)?;
    assert_eq!(int_of(cell(&columns, &row, "i021_150_im")?), Some(0));
    let as_value = float_of(cell(&columns, &row, "i021_150_as")?).ok_or("AS is not a float")?;
    assert!((as_value - 0.0625).abs() < 1e-12, "AS was {as_value}");
    Ok(())
}

#[test]
fn re_underflow_record_nulls_every_re_leaf_and_keeps_the_hex() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let row = flatten(&columns, &envelope_of_record(&RE_UNDERFLOW_RECORD)?)?;
    for (column, value) in columns.iter().zip(&row) {
        if column.name.starts_with("i021_re_") && column.name != "i021_re_hex" {
            assert_eq!(value, &FlatValue::Null, "{} should be null", column.name);
        }
    }
    assert_eq!(
        cell(&columns, &row, "i021_re_hex")?,
        &FlatValue::Str("8008540000".to_string())
    );
    Ok(())
}

#[test]
fn frame_fault_envelope_flattens_with_null_net_and_raw_bytes() -> TestResult {
    let envelope = frame_fault_envelope()?;
    let columns = flat_columns(&cat021()?);
    let row = flatten(&columns, &envelope)?;
    for (column, value) in columns.iter().zip(&row) {
        if !column.nullable {
            assert_ne!(value, &FlatValue::Null, "{} must not be null", column.name);
        }
    }
    assert_eq!(cell(&columns, &row, "i021_re_hex")?, &FlatValue::Null);
    assert_eq!(cell(&columns, &row, "src_ip")?, &FlatValue::Null);
    assert_eq!(cell(&columns, &row, "raw_bytes")?, &FlatValue::Null);
    Ok(())
}

#[test]
fn overlay_nulls_the_re_leaves_and_keeps_the_hex() -> TestResult {
    let mut envelope = envelope_of_record(&GOOD_RECORD)?;
    let re = envelope
        .asterix
        .items
        .get_mut("RE")
        .and_then(Json::as_object_mut)
        .ok_or("RE is missing")?;
    re.insert("overlay".to_string(), Json::from("x@1.0.0"));
    let columns = flat_columns(&cat021()?);
    let row = flatten(&columns, &envelope)?;
    for (column, value) in columns.iter().zip(&row) {
        if column.name.starts_with("i021_re_") && column.name != "i021_re_hex" {
            assert_eq!(value, &FlatValue::Null, "{} should be null", column.name);
        }
    }
    assert_eq!(
        cell(&columns, &row, "i021_re_hex")?,
        &FlatValue::Str("800854".to_string())
    );
    Ok(())
}

#[test]
fn text_in_a_float_leaf_fails_with_its_column_name() -> TestResult {
    let mut envelope = envelope_of_record(&GOOD_RECORD)?;
    let value = envelope
        .asterix
        .items
        .get_mut("I130")
        .and_then(|item| item.get_mut("LAT"))
        .and_then(|leaf| leaf.get_mut("value"))
        .ok_or("I130/LAT/value is missing")?;
    *value = Json::from("x");
    let columns = flat_columns(&cat021()?);
    let error = flatten(&columns, &envelope)
        .err()
        .ok_or("flatten did not fail")?;
    assert_eq!(error.column, "i021_130_lat");
    Ok(())
}

#[test]
fn every_envelope_fits_its_columns_and_non_nullable_cells_are_set() -> TestResult {
    let columns = flat_columns(&cat021()?);
    let envelopes = [
        ("good record", envelope_of_record(&GOOD_RECORD)?),
        ("RE underflow", envelope_of_record(&RE_UNDERFLOW_RECORD)?),
        ("frame fault", frame_fault_envelope()?),
    ];
    for (label, envelope) in &envelopes {
        let row = flatten(&columns, envelope)?;
        assert_eq!(row.len(), columns.len(), "{label}: row length");
        for (column, value) in columns.iter().zip(&row) {
            assert!(
                value.fits(column.arrow_type),
                "{label}: {} does not fit",
                column.name
            );
            if !column.nullable {
                assert_ne!(value, &FlatValue::Null, "{label}: {} is null", column.name);
            }
        }
    }
    Ok(())
}

fn render(columns: &[ColumnDef]) -> String {
    let mut text = String::new();
    text.push_str("# Flat columns for CAT021 2.4\n\n");
    text.push_str(
        "Generated by `cargo test -p flightmind-core --test flat` (test `doc_table_is_regenerated`). \
         Do not edit by hand.\n\n",
    );
    text.push_str(
        "i021_150_as holds IAS in NM/s when i021_150_im is 0 and Mach when it is 1. Nullable follows \
         the envelope: a column is nullable when its envelope field can be null. i021_re_* leaf \
         columns are null when RE is absent, failed to decode, or was decoded by an overlay; \
         i021_re_hex still holds the RE bytes.\n\n",
    );
    text.push_str("| # | Column | Arrow type | Nullable | Source in envelope |\n");
    text.push_str("|---|---|---|---|---|\n");
    for (index, column) in columns.iter().enumerate() {
        let nullable = if column.nullable { "yes" } else { "no" };
        let _ = writeln!(
            text,
            "| {} | `{}` | {} | {} | `{}` |",
            index + 1,
            column.name,
            column.arrow_type.adr_name(),
            nullable,
            column.source_path
        );
    }
    text
}

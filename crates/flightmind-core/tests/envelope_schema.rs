//! Envelopes built from real decoding, checked against `schemas/envelope-1.0.0.schema.json`
//! (ADR-001, plan step 13). Each envelope comes from a UDP frame built here, read by `udp_of`,
//! split by `split_datagram`, and decoded by `decode_block`.
use std::error::Error;
use std::fs;

use etherparse::PacketBuilder;
use flightmind_core::block::{decode_block, split_datagram, BlockOutcome, SplitItem};
use flightmind_core::envelope::{BlockCtx, Envelope, FrameCtx, HealthStatus, Span, Suppressed};
use flightmind_core::frame::{udp_of, Frame, FrameOutcome};
use flightmind_core::spec::ir::{Field, ItemDef, Variation};
use flightmind_core::spec::SpecRegistry;
use serde_json::Value as Json;

type TestResult = Result<(), Box<dyn Error>>;

const SCHEMA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/envelope-1.0.0.schema.json"
);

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

const TS_STEP7: u64 = 1_796_058_000_123_456_789;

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

/// The envelope of a frame that `udp_of` reports as a fault.
fn frame_fault_envelope(frame: &Frame) -> Result<Envelope, Box<dyn Error>> {
    match udp_of(frame, 1) {
        FrameOutcome::Fault(fault) => {
            let ctx = FrameCtx {
                source_file: "test.pcap",
                frame,
            };
            Envelope::from_frame_fault(&ctx, &fault)
                .ok_or_else(|| Box::<dyn Error>::from("a frame fault gave no envelope"))
        }
        other => Err(format!("expected a frame fault, got {other:?}").into()),
    }
}

/// The only envelope in `envelopes`. Fails when there are none or several.
fn only(envelopes: &[Envelope]) -> Result<&Envelope, Box<dyn Error>> {
    match envelopes {
        [one] => Ok(one),
        other => Err(format!("expected one envelope, got {}", other.len()).into()),
    }
}

/// Checks an envelope against the schema file and returns its JSON form.
fn validated_json(envelope: &Envelope) -> Result<Json, Box<dyn Error>> {
    let schema: Json = serde_json::from_str(&fs::read_to_string(SCHEMA_PATH)?)?;
    let validator = jsonschema::validator_for(&schema)?;
    let json = serde_json::to_value(envelope)?;
    let errors: Vec<String> = validator
        .iter_errors(&json)
        .map(|error| error.to_string())
        .collect();
    assert!(errors.is_empty(), "schema errors: {errors:?}");
    Ok(json)
}

#[test]
fn step7_record_envelope_validates_against_the_schema() -> TestResult {
    let frame = frame_at(udp_frame(&block_of(&[&GOOD_RECORD])?)?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    let envelope = only(&envelopes)?;
    let json = validated_json(envelope)?;
    assert_eq!(envelope.health.status, HealthStatus::Ok);
    assert_eq!(json.pointer("/health/status"), Some(&Json::from("OK")));
    Ok(())
}

#[test]
fn f12_re_underflow_envelope_validates_with_decode_error_and_null_decoded() -> TestResult {
    let frame = frame_at(udp_frame(&block_of(&[&RE_UNDERFLOW_RECORD])?)?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    let envelope = only(&envelopes)?;
    let json = validated_json(envelope)?;
    assert_eq!(envelope.health.status, HealthStatus::Recovered);
    let re_error = json
        .pointer("/asterix/items/RE/decode_error")
        .and_then(Json::as_str)
        .ok_or("RE has no decode_error string")?;
    assert!(
        re_error.starts_with("ERR_EXPLICIT_UNDERFLOW"),
        "decode_error is {re_error:?}"
    );
    assert_eq!(json.pointer("/asterix/items/RE/decoded"), Some(&Json::Null));
    assert_eq!(json.pointer("/asterix/items/RE/overlay"), Some(&Json::Null));
    Ok(())
}

#[test]
fn f4_block_fault_envelope_validates_with_len_overrun() -> TestResult {
    // LEN 9 in a 5-byte payload: the block runs past the payload.
    let frame = frame_at(udp_frame(&[21, 0, 9, 7, 8])?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    let envelope = only(&envelopes)?;
    let json = validated_json(envelope)?;
    assert_eq!(envelope.health.status, HealthStatus::Quarantined);
    assert_eq!(
        json.pointer("/health/faults/0/code"),
        Some(&Json::from("ERR_LEN_OVERRUN"))
    );
    assert_eq!(
        json.pointer("/provenance/record_index_in_block"),
        Some(&Json::Null)
    );
    Ok(())
}

#[test]
fn f1_frame_fault_envelope_validates() -> TestResult {
    // The UDP length field (bytes 38..40) says 200, but the frame holds only its captured bytes.
    let mut data = udp_frame(&[21, 0, 3])?;
    data.get_mut(38..40)
        .ok_or("frame shorter than the UDP length field")?
        .copy_from_slice(&200_u16.to_be_bytes());
    let frame = frame_at(data, TS_STEP7)?;
    let envelope = frame_fault_envelope(&frame)?;
    let json = validated_json(&envelope)?;
    assert_eq!(envelope.health.status, HealthStatus::Quarantined);
    assert_eq!(
        json.pointer("/health/faults/0/code"),
        Some(&Json::from("ERR_UDP_TRUNCATED"))
    );
    assert_eq!(json.pointer("/provenance/net"), Some(&Json::Null));
    Ok(())
}

#[test]
fn info_skipped_category_gives_no_envelope() -> TestResult {
    // Category 48 has no spec, so the block is skipped with INFO_SKIPPED_CATEGORY.
    let frame = frame_at(udp_frame(&[48, 0, 5, 1, 2])?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    assert!(envelopes.is_empty(), "{envelopes:?}");
    Ok(())
}

#[test]
fn good_record_at_payload_offset_42_has_its_byte_span_sac_and_sic_and_no_time_of_day() -> TestResult
{
    let frame = frame_at(udp_frame(&block_of(&[&GOOD_RECORD])?)?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    let envelope = only(&envelopes)?;
    assert_eq!(
        envelope.provenance.byte_span,
        Some(Span {
            start: 45,
            length: 30
        })
    );
    assert_eq!(envelope.asterix.sac, Some(53));
    assert_eq!(envelope.asterix.sic, Some(12));
    assert_eq!(envelope.asterix.tod_seconds, None);
    assert_eq!(envelope.asterix.tod_source, None);
    Ok(())
}

#[test]
fn pcap_ts_ns_of_the_classic_pcap_bound_validates() -> TestResult {
    // A truncated UDP frame (see f1_frame_fault_envelope_validates) at the largest classic pcap
    // timestamp.
    let mut data = udp_frame(&[21, 0, 3])?;
    data.get_mut(38..40)
        .ok_or("frame shorter than the UDP length field")?
        .copy_from_slice(&200_u16.to_be_bytes());
    // The bound is ts_sec and ts_frac both u32::MAX. Its seconds do not fit in u32 once split
    // into nanoseconds, so the classic fields are set directly.
    let frame = Frame {
        ts_ns: 4_294_971_589_967_295_000,
        ts_sec: u32::MAX,
        ts_frac: u32::MAX,
        ..frame_at(data, 0)?
    };
    let envelope = frame_fault_envelope(&frame)?;
    let json = validated_json(&envelope)?;
    assert_eq!(
        json.pointer("/provenance/pcap_ts_ns"),
        Some(&Json::from("4294971589967295000"))
    );
    Ok(())
}

#[test]
fn pcap_ts_ns_1796058000123456789_survives_a_parse_and_serialise_round_trip() -> TestResult {
    let frame = frame_at(udp_frame(&block_of(&[&GOOD_RECORD])?)?, TS_STEP7)?;
    let envelopes = envelopes_of(&frame)?;
    let envelope = only(&envelopes)?;
    let text = serde_json::to_string(envelope)?;
    let parsed: Json = serde_json::from_str(&text)?;
    assert_eq!(
        parsed.pointer("/provenance/pcap_ts_ns"),
        Some(&Json::from("1796058000123456789"))
    );
    let again: Json = serde_json::from_str(&serde_json::to_string(&parsed)?)?;
    assert_eq!(again, parsed);
    Ok(())
}

#[test]
fn cap_line_validates_against_the_schema_with_suppressed() -> TestResult {
    let frame = frame_at(udp_frame(&block_of(&[&GOOD_RECORD])?)?, TS_STEP7)?;
    let record = envelopes_of(&frame)?;
    let plain = validated_json(only(&record)?)?;
    assert_eq!(plain.get("suppressed"), None);

    let envelope = Envelope::lines_suppressed(
        &FrameCtx {
            source_file: "input.pcap",
            frame: &frame,
        },
        Suppressed {
            recovered: 32_680,
            quarantined: 0,
        },
    );
    let json = validated_json(&envelope)?;
    assert_eq!(
        json.pointer("/suppressed/recovered"),
        Some(&Json::from(32_680))
    );
    assert_eq!(
        json.pointer("/suppressed/quarantined"),
        Some(&Json::from(0))
    );
    assert_eq!(
        json.pointer("/health/faults/0/code"),
        Some(&Json::from("WARN_FAULT_LINES_SUPPRESSED"))
    );
    assert_eq!(
        json.pointer("/health/status"),
        Some(&Json::from("QUARANTINED"))
    );
    Ok(())
}

fn collect_names(variation: &Variation, names: &mut Vec<String>) {
    match variation {
        Variation::Element { .. } | Variation::Explicit { .. } => {}
        Variation::Group { fields } => collect_fields(fields.iter(), names),
        Variation::Extended { groups } => {
            for fields in groups {
                collect_fields(fields.iter(), names);
            }
        }
        Variation::Repetitive { element, .. } => collect_names(element, names),
        Variation::Compound { slots } => collect_slots(slots, names),
    }
}

fn collect_fields<'a>(fields: impl Iterator<Item = &'a Field>, names: &mut Vec<String>) {
    for field in fields {
        if let Field::Item(item) = field {
            names.push(item.name.clone());
            collect_names(&item.variation, names);
        }
    }
}

fn collect_slots(slots: &[Option<ItemDef>], names: &mut Vec<String>) {
    for item in slots.iter().flatten() {
        names.push(item.name.clone());
        collect_names(&item.variation, names);
    }
}

#[test]
fn every_builtin_item_name_is_upper_case_letters_or_digits() -> TestResult {
    let registry = SpecRegistry::builtin()?;
    let cat = registry.get(21).ok_or("CAT021 is not loaded")?;
    let mut names = Vec::new();
    collect_slots(&cat.spec.slots, &mut names);
    if let Some(re) = &cat.re {
        collect_slots(&re.slots, &mut names);
    }
    assert!(!names.is_empty());
    let bad: Vec<&String> = names
        .iter()
        .filter(|name| {
            name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        })
        .collect();
    assert!(bad.is_empty(), "names outside ^[A-Z0-9]+$: {bad:?}");
    Ok(())
}

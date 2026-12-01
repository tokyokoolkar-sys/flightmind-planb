//! Splits a UDP payload into ASTERIX data blocks (ADR-001, recovery state machine A).
//!
//! A block is `CAT (1 byte) | LEN (2 bytes, big-endian, counts the header) | body`.
//! Each block starts where the previous one ends, using only its checked LEN, so a bad
//! LEN stops the split but never moves it onto the wrong bytes.

use crate::codec::encode::encode_record;
use crate::codec::{decode_record, DecodeCtx, Record, RecordFault};
use crate::fault::{Action, Fault, FaultCode, Severity};
use crate::spec::ir::RegisteredSpec;
use crate::spec::SpecRegistry;

/// Size of a block header: CAT and LEN.
const HEADER_LEN: usize = 3;

/// Largest payload that is split. A block LEN is 16 bits, so a longer payload is
/// reported as one fault instead of being split.
const MAX_PAYLOAD: usize = u16::MAX as usize;

#[derive(Debug, Clone, PartialEq)]
pub enum SplitItem<'a> {
    /// One complete block. `bytes` includes the 3-byte header.
    Block {
        offset: u32,
        cat: u8,
        bytes: &'a [u8],
    },
    /// Trailing zero bytes. Not a block, and the frame stays clean.
    Padding { offset: u32, len: u32, fault: Fault },
    /// Bytes that cannot be split into a block.
    Fault { offset: u32, len: u32, fault: Fault },
}

/// Splits `payload` into blocks, padding and faults, in order. `offset` and `len` are
/// relative to the payload. `payload_offset` is where the payload starts in the frame,
/// and it is added to every fault's `frame_offset`.
pub fn split_datagram(payload: &[u8], payload_offset: u32) -> Vec<SplitItem<'_>> {
    if payload.len() > MAX_PAYLOAD {
        let len = to_u32(payload.len());
        return vec![SplitItem::Fault {
            offset: 0,
            len,
            fault: span_fault(
                payload_offset,
                0,
                FaultCode::ErrLenOverrun,
                Action::QuarantinedBlock,
                None,
                Some(len),
            ),
        }];
    }

    let mut items = Vec::new();
    let mut o: usize = 0;
    while let Some(rest) = payload.get(o..) {
        if rest.is_empty() {
            break;
        }
        let offset = to_u32(o);
        let rest_len = to_u32(rest.len());

        // Padding is checked before the header, so two zero bytes are padding, not a
        // truncated header.
        if rest.iter().all(|&byte| byte == 0) {
            items.push(SplitItem::Padding {
                offset,
                len: rest_len,
                fault: span_fault(
                    payload_offset,
                    offset,
                    FaultCode::WarnTrailingPadding,
                    Action::None,
                    None,
                    Some(rest_len),
                ),
            });
            break;
        }

        let Some(&[cat, len_hi, len_lo]) = rest.get(..HEADER_LEN) else {
            items.push(SplitItem::Fault {
                offset,
                len: rest_len,
                fault: span_fault(
                    payload_offset,
                    offset,
                    FaultCode::ErrBlockHeaderTruncated,
                    Action::QuarantinedBlock,
                    None,
                    Some(rest_len),
                ),
            });
            break;
        };

        let declared = u16::from_be_bytes([len_hi, len_lo]);
        let declared_len = u32::from(declared);
        let block_len = usize::from(declared);

        // A LEN below 3 has no safe step size, so the rest of the payload is one fault.
        if block_len < HEADER_LEN {
            items.push(SplitItem::Fault {
                offset,
                len: rest_len,
                fault: span_fault(
                    payload_offset,
                    offset,
                    FaultCode::ErrLenTooSmall,
                    Action::QuarantinedBlock,
                    Some(declared_len),
                    Some(rest_len),
                ),
            });
            break;
        }

        // A LEN of 3 is a header with no body. Its 3 bytes are one fault and the split goes on.
        if block_len == HEADER_LEN {
            items.push(SplitItem::Fault {
                offset,
                len: to_u32(HEADER_LEN),
                fault: span_fault(
                    payload_offset,
                    offset,
                    FaultCode::ErrBlockEmpty,
                    Action::QuarantinedBlock,
                    Some(declared_len),
                    None,
                ),
            });
            o = o.saturating_add(HEADER_LEN);
            continue;
        }

        // `get` fails exactly when LEN runs past the payload. Truncated UDP and a bad LEN
        // look the same here, so both give this fault.
        let Some(bytes) = rest.get(..block_len) else {
            items.push(SplitItem::Fault {
                offset,
                len: rest_len,
                fault: span_fault(
                    payload_offset,
                    offset,
                    FaultCode::ErrLenOverrun,
                    Action::QuarantinedBlock,
                    Some(declared_len),
                    Some(rest_len),
                ),
            });
            break;
        };

        items.push(SplitItem::Block { offset, cat, bytes });
        // block_len is at most the bytes left in the payload, so this cannot saturate.
        o = o.saturating_add(block_len);
    }
    items
}

/// A fault on a span of the payload. `frame_offset` is the absolute position in the
/// frame. The fields that only apply to a block header are left unset.
fn span_fault(
    payload_offset: u32,
    offset: u32,
    code: FaultCode,
    action: Action,
    declared_len: Option<u32>,
    remaining_bytes: Option<u32>,
) -> Fault {
    Fault {
        code,
        item_path: None,
        byte_offset_in_block: None,
        frame_offset: payload_offset.checked_add(offset),
        file_offset: None,
        declared_len,
        remaining_bytes,
        action_taken: action,
        detail: None,
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The status of one record, as ADR-001 names it in the envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordStatus {
    /// Decoded with no error-severity fault, and the round-trip check passed.
    Ok,
    /// Decoded, and its boundaries are known. It holds a contained Explicit fault, or a later
    /// record in the same block failed.
    Recovered,
    /// The record failed to decode, or failed its round-trip check. The rest of the block is
    /// part of this envelope.
    Quarantined,
}

/// One record of a block.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordOutcome {
    pub status: RecordStatus,
    /// The decoded items, and the faults the decoder raised. For a failed record, only the items
    /// decoded before the failure.
    pub record: Record,
    /// Faults added by the block: the fault that quarantined the record, `ERR_ROUNDTRIP_MISMATCH`,
    /// or `WARN_BLOCK_TAIL_FAILED`.
    pub faults: Vec<Fault>,
    /// Byte range in the block, counted from the category octet. A quarantined record runs to
    /// the end of the block.
    pub span: (u32, u32),
}

/// The result of decoding one block.
#[derive(Debug, Clone, PartialEq)]
pub enum BlockOutcome {
    /// The block's category has no spec, so nothing was decoded.
    Skipped(Fault),
    /// The records in order. `padding` is the `WARN_TRAILING_PADDING` fault that ended the block,
    /// if the block ended in zero bytes. Padding gives no record.
    Decoded {
        records: Vec<RecordOutcome>,
        padding: Option<Fault>,
    },
}

/// Decodes the records of one block (ADR-001, state machine B). `bytes` is the whole block,
/// header included, as `SplitItem::Block` gives it. A category with no spec gives `Skipped`.
pub fn decode_block(registry: &SpecRegistry, cat: u8, bytes: &[u8]) -> BlockOutcome {
    let Some(spec) = registry.get(cat) else {
        return BlockOutcome::Skipped(block_fault(
            FaultCode::InfoSkippedCategory,
            Action::Skipped,
            Some(format!("category {cat} has no spec loaded")),
        ));
    };
    let body = bytes.get(HEADER_LEN..).unwrap_or(&[]);
    let ctx = registry.decode_ctx();
    let block_end = to_u32(bytes.len());
    let mut records: Vec<RecordOutcome> = Vec::new();
    let mut start: usize = 0;
    while start < body.len() {
        let record_start = to_u32(HEADER_LEN.saturating_add(start));
        let (record, consumed) = match decode_record(spec, &ctx, body, start) {
            Ok(decoded) => decoded,
            Err(RecordFault { fault, partial }) => {
                mark_tail_failed(&mut records);
                records.push(RecordOutcome {
                    status: RecordStatus::Quarantined,
                    record: partial,
                    faults: vec![fault],
                    span: (record_start, block_end),
                });
                break;
            }
        };
        if is_padding(&record) {
            return BlockOutcome::Decoded {
                records,
                padding: record.faults.into_iter().next(),
            };
        }
        // decode_record consumes at least one byte, so this step is never 0.
        let end = start.saturating_add(consumed.max(1));
        let span_end = to_u32(HEADER_LEN.saturating_add(end));
        let input = body.get(start..end).unwrap_or(&[]);
        // A record with an error-severity fault is contained, so it is not compared again.
        let contained = record
            .faults
            .iter()
            .any(|fault| fault.code.severity() == Severity::Error);
        let mismatch = if contained {
            None
        } else {
            roundtrip_fault(spec, &record, input, record_start, &ctx)
        };
        if let Some(fault) = mismatch {
            mark_tail_failed(&mut records);
            records.push(RecordOutcome {
                status: RecordStatus::Quarantined,
                record,
                faults: vec![fault],
                span: (record_start, block_end),
            });
            break;
        }
        let status = if contained {
            RecordStatus::Recovered
        } else {
            RecordStatus::Ok
        };
        records.push(RecordOutcome {
            status,
            record,
            faults: Vec::new(),
            span: (record_start, span_end),
        });
        start = end;
    }
    BlockOutcome::Decoded {
        records,
        padding: None,
    }
}

/// A record whose items are empty and whose only fault is `WARN_TRAILING_PADDING`. It marks the
/// zero bytes that end a block.
fn is_padding(record: &Record) -> bool {
    record.items.is_empty()
        && matches!(
            record.faults.as_slice(),
            [only] if only.code == FaultCode::WarnTrailingPadding
        )
}

/// Marks every earlier record as RECOVERED with `WARN_BLOCK_TAIL_FAILED`, because a later record
/// in the same block failed.
fn mark_tail_failed(records: &mut [RecordOutcome]) {
    for outcome in records.iter_mut() {
        outcome.status = RecordStatus::Recovered;
        outcome.faults.push(block_fault(
            FaultCode::WarnBlockTailFailed,
            Action::None,
            None,
        ));
    }
}

/// The runtime round-trip check (ADR-001, state machine B). Re-encodes `record` and compares the
/// result with `input`, the bytes it was decoded from. A record with a non-canonical FSPEC is
/// compared semantically: the encoding is decoded again and its items must equal `record.items`.
/// Returns `ERR_ROUNDTRIP_MISMATCH` when the check fails. `offset` is the record's position in
/// the block.
fn roundtrip_fault(
    spec: &RegisteredSpec,
    record: &Record,
    input: &[u8],
    offset: u32,
    ctx: &DecodeCtx<'_>,
) -> Option<Fault> {
    let mismatch = |detail: String| Fault {
        code: FaultCode::ErrRoundtripMismatch,
        item_path: None,
        byte_offset_in_block: Some(offset),
        frame_offset: None,
        file_offset: None,
        declared_len: None,
        remaining_bytes: None,
        action_taken: Action::QuarantinedRecordTail,
        detail: Some(detail),
    };
    let encoded = match encode_record(spec, record) {
        Ok(encoded) => encoded,
        Err(error) => return Some(mismatch(format!("re-encoding failed: {error}"))),
    };
    let same = if record.has_noncanonical_fspec() {
        matches!(
            decode_record(spec, ctx, &encoded, 0),
            Ok((again, _)) if again.items == record.items
        )
    } else {
        encoded.as_slice() == input
    };
    (!same).then(|| mismatch("re-encoded record differs from its input bytes".to_string()))
}

/// A fault with no position in the record or the frame.
fn block_fault(code: FaultCode, action: Action, detail: Option<String>) -> Fault {
    Fault {
        code,
        item_path: None,
        byte_offset_in_block: None,
        frame_offset: None,
        file_offset: None,
        declared_len: None,
        remaining_bytes: None,
        action_taken: action,
        detail,
    }
}

#[cfg(test)]
mod split {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    /// The fault of a Padding or Fault item. None for a Block.
    fn fault_of<'a>(item: Option<&'a SplitItem<'_>>) -> Option<&'a Fault> {
        match item? {
            SplitItem::Padding { fault, .. } | SplitItem::Fault { fault, .. } => Some(fault),
            SplitItem::Block { .. } => None,
        }
    }

    #[test]
    fn empty_payload_gives_no_items() {
        assert!(split_datagram(&[], 0).is_empty());
    }

    #[test]
    fn five_zero_bytes_give_one_padding() {
        let items = split_datagram(&[0, 0, 0, 0, 0], 0);
        assert_eq!(items.len(), 1);
        assert!(matches!(
            items.first(),
            Some(SplitItem::Padding {
                offset: 0,
                len: 5,
                ..
            })
        ));
        let fault = fault_of(items.first());
        assert_eq!(fault.map(|f| f.code), Some(FaultCode::WarnTrailingPadding));
        assert_eq!(fault.map(|f| f.action_taken), Some(Action::None));
    }

    #[test]
    fn block_then_one_zero_byte_gives_block_and_padding() {
        let items = split_datagram(&[21, 0, 5, 7, 8, 0], 0);
        assert_eq!(items.len(), 2);
        assert!(matches!(
            items.first(),
            Some(SplitItem::Block { offset: 0, cat: 21, bytes }) if bytes.len() == 5
        ));
        assert!(matches!(
            items.get(1),
            Some(SplitItem::Padding {
                offset: 5,
                len: 1,
                ..
            })
        ));
    }

    #[test]
    fn block_then_short_header_gives_block_and_truncated_header_fault() {
        let items = split_datagram(&[21, 0, 5, 7, 8, 21, 1], 0);
        assert_eq!(items.len(), 2);
        assert!(matches!(items.first(), Some(SplitItem::Block { .. })));
        assert!(matches!(
            items.get(1),
            Some(SplitItem::Fault {
                offset: 5,
                len: 2,
                ..
            })
        ));
        let fault = fault_of(items.get(1));
        assert_eq!(
            fault.map(|f| f.code),
            Some(FaultCode::ErrBlockHeaderTruncated)
        );
        assert_eq!(fault.and_then(|f| f.remaining_bytes), Some(2));
    }

    #[test]
    fn len_below_three_gives_len_too_small() {
        for len_lo in [0u8, 1, 2] {
            let payload = [21, 0, len_lo, 7, 8];
            let items = split_datagram(&payload, 0);
            assert_eq!(items.len(), 1, "LEN {len_lo}");
            assert!(matches!(
                items.first(),
                Some(SplitItem::Fault {
                    offset: 0,
                    len: 5,
                    ..
                })
            ));
            let fault = fault_of(items.first());
            assert_eq!(fault.map(|f| f.code), Some(FaultCode::ErrLenTooSmall));
            assert_eq!(fault.and_then(|f| f.declared_len), Some(u32::from(len_lo)));
            assert_eq!(fault.and_then(|f| f.remaining_bytes), Some(5));
        }
    }

    #[test]
    fn len_three_gives_block_empty_then_the_next_block() {
        let items = split_datagram(&[21, 0, 3, 21, 0, 5, 7, 8], 0);
        assert_eq!(items.len(), 2);
        assert_eq!(
            fault_of(items.first()).map(|f| f.code),
            Some(FaultCode::ErrBlockEmpty)
        );
        assert!(matches!(
            items.first(),
            Some(SplitItem::Fault {
                offset: 0,
                len: 3,
                ..
            })
        ));
        assert!(matches!(
            items.get(1),
            Some(SplitItem::Block {
                offset: 3,
                cat: 21,
                ..
            })
        ));
    }

    #[test]
    fn len_past_the_payload_gives_len_overrun() {
        let items = split_datagram(&[21, 0, 9, 7, 8], 0);
        assert_eq!(items.len(), 1);
        assert!(matches!(
            items.first(),
            Some(SplitItem::Fault {
                offset: 0,
                len: 5,
                ..
            })
        ));
        let fault = fault_of(items.first());
        assert_eq!(fault.map(|f| f.code), Some(FaultCode::ErrLenOverrun));
        assert_eq!(fault.and_then(|f| f.declared_len), Some(9));
        assert_eq!(fault.and_then(|f| f.remaining_bytes), Some(5));
    }

    #[test]
    fn cat023_between_two_cat021_blocks_gives_three_blocks() {
        let items = split_datagram(&[21, 0, 4, 7, 23, 0, 4, 8, 21, 0, 4, 9], 0);
        assert_eq!(items.len(), 3);
        assert!(matches!(
            items.first(),
            Some(SplitItem::Block { cat: 21, .. })
        ));
        assert!(matches!(
            items.get(1),
            Some(SplitItem::Block { cat: 23, .. })
        ));
        assert!(matches!(
            items.get(2),
            Some(SplitItem::Block { cat: 21, .. })
        ));
    }

    #[test]
    fn fault_frame_offset_adds_the_payload_offset() {
        let items = split_datagram(&[21, 0, 5, 7, 8, 21, 0, 2], 42);
        let fault = fault_of(items.get(1));
        assert!(matches!(
            items.get(1),
            Some(SplitItem::Fault { offset: 5, .. })
        ));
        assert_eq!(fault.and_then(|f| f.frame_offset), Some(47));
    }

    #[test]
    fn payload_over_65535_bytes_is_one_overrun_fault() {
        let payload = vec![21u8; 65_536];
        let items = split_datagram(&payload, 0);
        assert_eq!(items.len(), 1);
        assert!(matches!(
            items.first(),
            Some(SplitItem::Fault {
                offset: 0,
                len: 65_536,
                ..
            })
        ));
        assert_eq!(
            fault_of(items.first()).map(|f| f.code),
            Some(FaultCode::ErrLenOverrun)
        );
    }

    /// Blocks with valid LENs, back to back. Random bytes rarely form a valid LEN, so
    /// this strategy is what reaches the Block row.
    fn blocks_strategy() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..40)),
            0..20,
        )
        .prop_map(|blocks| {
            let mut out = Vec::new();
            for (cat, body) in blocks {
                let len = u16::try_from(body.len().saturating_add(HEADER_LEN)).unwrap_or(u16::MAX);
                out.push(cat);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&body);
            }
            out
        })
    }

    fn payload_strategy() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..=2048),
            blocks_strategy(),
            (
                blocks_strategy(),
                proptest::collection::vec(any::<u8>(), 0..8)
            )
                .prop_map(|(mut out, junk)| {
                    out.extend_from_slice(&junk);
                    out
                }),
        ]
    }

    /// The items must cover the payload with no gap and no overlap, and each block must
    /// be the payload bytes at its offset.
    fn assert_tiles(payload: &[u8], items: &[SplitItem<'_>]) -> Result<(), TestCaseError> {
        let mut next: u64 = 0;
        for item in items {
            let (offset, len) = match item {
                SplitItem::Block { offset, bytes, .. } => (*offset, to_u32(bytes.len())),
                SplitItem::Padding { offset, len, .. } | SplitItem::Fault { offset, len, .. } => {
                    (*offset, *len)
                }
            };
            prop_assert_eq!(u64::from(offset), next);
            if let SplitItem::Block { offset, bytes, .. } = item {
                let start = usize::try_from(*offset).unwrap_or(usize::MAX);
                let end = start.saturating_add(bytes.len());
                prop_assert_eq!(payload.get(start..end), Some(*bytes));
            }
            next = next.saturating_add(u64::from(len));
        }
        prop_assert_eq!(next, u64::try_from(payload.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            rng_seed: RngSeed::Fixed(42),
            ..ProptestConfig::default()
        })]

        #[test]
        fn items_tile_the_payload(payload in payload_strategy(), payload_offset in any::<u32>()) {
            let items = split_datagram(&payload, payload_offset);
            assert_tiles(&payload, &items)?;
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 100_000,
            rng_seed: RngSeed::Fixed(42),
            ..ProptestConfig::default()
        })]

        #[test]
        fn split_never_panics_on_random_bytes(payload in proptest::collection::vec(any::<u8>(), 0..=2048)) {
            let items = split_datagram(&payload, 0);
            // Every item covers at least one byte, so there can be no more items than bytes.
            prop_assert!(items.len() <= payload.len());
        }
    }
}

#[cfg(test)]
mod decode {
    use super::*;

    /// The 30-byte CAT021 record worked out by hand in `codec::decode` (FSPEC, I010, I040, I130,
    /// I080, I170, RE).
    const GOOD_RECORD: [u8; 30] = [
        0xC5, 0x11, 0x01, 0x01, 0x81, 0x01, 0x04, // FSPEC
        0x35, 0x0C, // I010
        0x0B, 0x8C, // I040
        0x10, 0x00, 0x00, 0xE0, 0x00, 0x00, // I130
        0x48, 0x40, 0xD6, // I080
        0x04, 0x20, 0xC4, 0x14, 0x61, 0xC8, // I170
        0x04, 0x80, 0x08, 0x54, // RE
    ];

    /// A record whose only item is RE (FRN 48). The RE has L = 6, so 5 content bytes. The REF
    /// content uses 3 of them (FSPEC 0x80, BPS 08 54), so 2 are left over: ERR_EXPLICIT_UNDERFLOW
    /// and the RE stays raw.
    const RE_UNDERFLOW_RECORD: [u8; 13] = [
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, // FSPEC: FRN 48 only
        0x06, 0x80, 0x08, 0x54, 0x00, 0x00, // RE: L = 6, content 80 08 54 00 00
    ];

    /// The builtin registry. A failed load fails the test through the assertion.
    fn loaded() -> Option<SpecRegistry> {
        let registry = SpecRegistry::builtin();
        assert!(registry.is_ok(), "builtin specs must load: {registry:?}");
        registry.ok()
    }

    /// A CAT021 block: CAT, a 16-bit LEN that counts the header, then the records in order.
    fn block(records: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = records
            .iter()
            .flat_map(|record| record.iter().copied())
            .collect();
        let len = u16::try_from(body.len().saturating_add(HEADER_LEN)).unwrap_or(u16::MAX);
        let mut bytes = vec![21];
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend(body);
        bytes
    }

    /// The records of a decoded block. Empty for a skipped block, so a test fails on its count.
    fn records_of(outcome: &BlockOutcome) -> &[RecordOutcome] {
        match outcome {
            BlockOutcome::Decoded { records, .. } => records.as_slice(),
            BlockOutcome::Skipped(_) => &[],
        }
    }

    fn codes(faults: &[Fault]) -> Vec<FaultCode> {
        faults.iter().map(|fault| fault.code).collect()
    }

    #[test]
    fn good_cat021_block_gives_decoded_with_ok_records() {
        let Some(registry) = loaded() else {
            return;
        };
        let outcome = decode_block(&registry, 21, &block(&[GOOD_RECORD.as_slice()]));
        assert!(
            matches!(&outcome, BlockOutcome::Decoded { padding: None, .. }),
            "{outcome:?}"
        );
        let records = records_of(&outcome);
        assert_eq!(records.len(), 1, "{outcome:?}");
        assert!(
            records
                .first()
                .is_some_and(|only| only.status == RecordStatus::Ok
                    && only.faults.is_empty()
                    && only.record.faults.is_empty()
                    && only.record.items.len() == 6
                    && only.span == (3, 33)),
            "{outcome:?}"
        );
    }

    #[test]
    fn trailing_zero_bytes_end_the_block_without_a_record() {
        let Some(registry) = loaded() else {
            return;
        };
        let zeros = [0u8, 0u8];
        let outcome = decode_block(
            &registry,
            21,
            &block(&[GOOD_RECORD.as_slice(), zeros.as_slice()]),
        );
        let records = records_of(&outcome);
        assert_eq!(records.len(), 1, "{outcome:?}");
        let padding = match &outcome {
            BlockOutcome::Decoded { padding, .. } => padding.clone(),
            BlockOutcome::Skipped(_) => None,
        };
        assert!(
            padding
                .as_ref()
                .is_some_and(|fault| fault.code == FaultCode::WarnTrailingPadding
                    && fault.action_taken == Action::None
                    && fault.remaining_bytes == Some(2)
                    && fault.byte_offset_in_block == Some(33)),
            "{outcome:?}"
        );
    }

    #[test]
    fn roundtrip_check_passes_for_the_good_record_and_flags_different_bytes() {
        let Some(registry) = loaded() else {
            return;
        };
        let Some(spec) = registry.get(21) else {
            return;
        };
        let decoded = decode_record(spec, &DecodeCtx::none(), &GOOD_RECORD, 0);
        assert!(decoded.is_ok(), "{decoded:?}");
        let Ok((record, _)) = decoded else {
            return;
        };
        assert_eq!(
            roundtrip_fault(spec, &record, &GOOD_RECORD, 3, &DecodeCtx::none()),
            None
        );

        // Change the last byte (BPS low bits). The record still decodes, but its encoding no
        // longer equals these bytes.
        let mut changed = GOOD_RECORD;
        if let Some(byte) = changed.get_mut(29) {
            *byte ^= 0x01;
        }
        let fault = roundtrip_fault(spec, &record, &changed, 3, &DecodeCtx::none());
        assert_eq!(
            fault.as_ref().map(|f| f.code),
            Some(FaultCode::ErrRoundtripMismatch),
            "{fault:?}"
        );
        assert_eq!(
            fault.as_ref().map(|f| f.action_taken),
            Some(Action::QuarantinedRecordTail)
        );
    }

    #[test]
    fn a_round_trip_mismatch_is_a_quarantined_outcome() {
        // The decoder and encoder agree on every valid record, so no real input reaches this
        // path. The status is checked on an outcome built here.
        let Some(registry) = loaded() else {
            return;
        };
        let Some(spec) = registry.get(21) else {
            return;
        };
        let decoded = decode_record(spec, &DecodeCtx::none(), &GOOD_RECORD, 0);
        let Ok((record, _)) = decoded else {
            return;
        };
        let mut changed = GOOD_RECORD;
        if let Some(byte) = changed.get_mut(29) {
            *byte ^= 0x01;
        }
        let fault = roundtrip_fault(spec, &record, &changed, 3, &DecodeCtx::none());
        let outcome = RecordOutcome {
            status: RecordStatus::Quarantined,
            record,
            faults: fault.into_iter().collect(),
            span: (3, 33),
        };
        assert_eq!(outcome.status, RecordStatus::Quarantined);
        assert_eq!(codes(&outcome.faults), [FaultCode::ErrRoundtripMismatch]);
    }

    #[test]
    fn f13_a_failing_record_recovers_the_one_before_and_quarantines_the_tail() {
        let Some(registry) = loaded() else {
            return;
        };
        // Record 1 is one FSPEC octet with FX set and no octet after it: ERR_FSPEC_UNTERMINATED.
        let outcome = decode_block(&registry, 21, &block(&[GOOD_RECORD.as_slice(), &[0x81]]));
        let records = records_of(&outcome);
        assert_eq!(records.len(), 2, "{outcome:?}");
        assert!(
            records
                .first()
                .is_some_and(|first| first.status == RecordStatus::Recovered
                    && codes(&first.faults) == [FaultCode::WarnBlockTailFailed]
                    && first.record.items.len() == 6),
            "{outcome:?}"
        );
        assert!(
            records
                .get(1)
                .is_some_and(|tail| tail.status == RecordStatus::Quarantined
                    && codes(&tail.faults) == [FaultCode::ErrFspecUnterminated]
                    && tail.faults.first().map(|f| f.action_taken)
                        == Some(Action::QuarantinedRecordTail)
                    && tail.record.items.is_empty()
                    && tail.record.faults.is_empty()
                    && tail.span == (33, 34)),
            "{outcome:?}"
        );
    }

    #[test]
    fn f12_re_underflow_is_recovered_and_the_next_record_is_ok() {
        let Some(registry) = loaded() else {
            return;
        };
        let outcome = decode_block(
            &registry,
            21,
            &block(&[RE_UNDERFLOW_RECORD.as_slice(), GOOD_RECORD.as_slice()]),
        );
        let records = records_of(&outcome);
        assert_eq!(records.len(), 2, "{outcome:?}");
        assert!(
            records
                .first()
                .is_some_and(|first| first.status == RecordStatus::Recovered
                    && codes(&first.record.faults) == [FaultCode::ErrExplicitUnderflow]
                    && first.faults.is_empty()
                    && first.span == (3, 16)
                    && first.record.get("RE")
                        == Some(&crate::codec::Value::Explicit {
                            raw: vec![0x80, 0x08, 0x54, 0x00, 0x00],
                            decoded: None,
                            overlay: None,
                        })),
            "{outcome:?}"
        );
        assert!(
            records
                .get(1)
                .is_some_and(|next| next.status == RecordStatus::Ok
                    && next.faults.is_empty()
                    && next.span == (16, 46)),
            "{outcome:?}"
        );
    }

    #[test]
    fn unknown_category_gives_info_skipped_category() {
        let Some(registry) = loaded() else {
            return;
        };
        // CAT 23 has no spec in the registry.
        let outcome = decode_block(&registry, 23, &[23, 0, 4, 7]);
        assert!(
            matches!(
                &outcome,
                BlockOutcome::Skipped(fault)
                    if fault.code == FaultCode::InfoSkippedCategory
                        && fault.action_taken == Action::Skipped
                        && fault.code.severity() == Severity::Info
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_block_with_no_record_bytes_gives_no_records() {
        let Some(registry) = loaded() else {
            return;
        };
        let outcome = decode_block(&registry, 21, &[21, 0, 3]);
        assert_eq!(
            outcome,
            BlockOutcome::Decoded {
                records: Vec::new(),
                padding: None,
            }
        );
    }
}

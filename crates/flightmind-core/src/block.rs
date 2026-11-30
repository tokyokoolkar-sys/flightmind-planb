//! Splits a UDP payload into ASTERIX data blocks (ADR-001, recovery state machine A).
//!
//! A block is `CAT (1 byte) | LEN (2 bytes, big-endian, counts the header) | body`.
//! Each block starts where the previous one ends, using only its checked LEN, so a bad
//! LEN stops the split but never moves it onto the wrong bytes.

use crate::fault::{Action, Fault, FaultCode};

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

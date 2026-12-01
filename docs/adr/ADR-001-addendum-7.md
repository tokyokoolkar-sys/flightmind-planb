# ADR-001 addendum 7: streaming envelopes and per-envelope raw bytes
Source: Opus-Architect, gate 6 fix, 2026-12

## Streaming envelopes

Envelopes are written to their files as they are made. No list of envelopes is kept for a frame, so memory does not grow with the records in a frame. A block's decoded records are held until the block ends, because a later failure turns earlier records RECOVERED.

## raw_hex holds only the envelope's own bytes

`raw_hex` holds only the envelope's own bytes, the bytes of `byte_span`: the record for a record envelope, the faulty span for a block fault, null for a frame fault. Repeating the whole block in every record envelope made output grow with the square of the records per block.

## Schema and flat column rename

- The required property `raw_block_hex` is renamed `raw_hex`, with type `["string", "null"]` and pattern `^([0-9a-f]{2})*$`.
- The flat column `raw_block` is renamed `raw_bytes` (binary, nullable, source `raw_hex`). The column count stays 205.

Changed in place at 1.0.0: renaming a required property is breaking, and 1.0.0 has no consumer (addendum 4 precedent).

## Bounds and accepted risk

- Per-block buffer: the decoded records of one block are held until the block ends. Its size is bounded: split_datagram refuses payloads over 65,535 bytes (block.rs MAX_PAYLOAD), a block's LEN is 16 bits, and each decoded record uses at least 2 bytes, so a block holds at most 32,766 decoded records plus the failed tail record. The crafted block of gen_tail_failed (32,745 records) measured a 48.8 MB peak working set on one frame (step 5).
- Superseded by ADR-001 addendum 8 (byte budgets and the per-frame cap). Original text: disk growth on hostile input was accepted by Kool for Work Order 1 (2026-12-02). See the Output files bullet in ADR-001-core-codec.md.


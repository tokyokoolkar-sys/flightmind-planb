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

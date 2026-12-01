# ADR-001 addendum 4: envelope constructors, health, nulls, spans, Explicit items, summary
Superseded in part by addendum 7: raw_block_hex is now raw_hex (the bytes of byte_span)

Source: Opus-Architect answer to the lead, 2026-12-01, to six points that blocked step 13. This file is a condensed copy of the normative rules. The lead saved it so workers read exact rules.

## 1. Constructor signatures (src/envelope.rs)

```rust
pub struct FrameCtx<'a> { pub source_file: &'a str, pub frame: &'a Frame }
pub struct BlockCtx<'a> {
    pub frame: FrameCtx<'a>,
    pub udp: &'a UdpDatagram<'a>,
    pub block_index: u32,   // position of this item in split_datagram's Vec, from 0
    pub offset: u32,        // SplitItem offset, relative to the payload
    pub bytes: &'a [u8],    // SplitItem::Block bytes, or payload[offset..offset+len] for SplitItem::Fault
}
impl Envelope {
    pub fn from_record(ctx: &BlockCtx<'_>, spec: &RegisteredSpec, record_index: u32, outcome: &RecordOutcome) -> Envelope;
    pub fn from_block_fault(ctx: &BlockCtx<'_>, fault: &Fault) -> Option<Envelope>;   // None unless severity Error
    pub fn from_frame_fault(ctx: &FrameCtx<'_>, fault: &Fault) -> Option<Envelope>;   // None unless severity Error
}
```
Padding items take an index slot too; they are always last, so they never shift another item's index.

Field sources (R = record, B = block fault, F = frame fault):
- envelope_version: "1.0.0". source_file: ctx.source_file as given.
- frame_index: frame.index. pcap_ts_ns: frame.ts_ns.to_string() (a String).
- net: R and B from udp (src_ip, dst_ip as strings, both ports, "UDP"). F: null.
- block_index_in_frame: R and B: ctx.block_index. F: null.
- record_index_in_block: R: record_index (index in BlockOutcome::Decoded.records; the quarantined tail keeps its index). B and F: null.
- block_span, byte_span: see section 4.
- asterix: R from spec, outcome.record and summary.rs (section 3, 6). B and F: section 3.
- health: section 2.
- raw_block_hex: R and B: lowercase hex of ctx.bytes (whole block, including its header). F: null.
- items: R: outcome.record.items (partial items for a quarantined record). B and F: {}.

from_record also fills each fault in the record's list whose frame_offset is None and whose byte_offset_in_block is Some(b): frame_offset = payload_offset + offset + b, checked, as u32, None on overflow. WARN_BLOCK_TAIL_FAILED has neither offset and stays as it is. file_offset stays None on record and block faults.

## 2. health.status and health.faults

| Envelope | status | faults |
|---|---|---|
| (a) Record, from any block | outcome.status: Ok -> "OK", Recovered -> "RECOVERED", Quarantined -> "QUARANTINED" | outcome.record.faults in decode order, then outcome.faults. The block's padding fault is in no envelope. |
| (b) Block fault (SplitItem::Fault, QUARANTINED_BLOCK) | "QUARANTINED" | [fault] unchanged |
| (c) Frame fault (ERR_FRAME_MALFORMED, ERR_UDP_TRUNCATED, ERR_IP_FRAGMENTED, ERR_LINKTYPE_MIXED) | "QUARANTINED" | [fault] unchanged |
| (d) INFO_SKIPPED_CATEGORY, INFO_SKIPPED_LINKTYPE, and both kinds of padding (SplitItem::Padding, BlockOutcome::Decoded.padding) | no envelope (constructor returns None) | counted in summary.json by code only |

ADR text edits that follow:
- In "Padding result", replace "the fault is written to faults.jsonl and counted in summary.json" with "the fault is counted in summary.json and produces no envelope".
- Under "Output files", add: "Info faults (INFO_SKIPPED_CATEGORY, INFO_SKIPPED_LINKTYPE) and WARN_TRAILING_PADDING produce no envelope; they are counted in summary.json."

## 3. Envelopes for frame and block faults (asterix object)

| Field | Frame fault | Block fault | Record |
|---|---|---|---|
| category | null | null | spec.spec.category |
| edition | null | null | "{major}.{minor}", e.g. "2.4" |
| ref_edition | null | null | spec.re edition as "1.4", or null if re is None |
| edition_confidence | null | null | 1.0 |
| spec_source | null | null | "asterix-specs" |
| spec_rev | null | null | spec.spec_rev |
| sac, sic | null | null | section 6 |
| tod_seconds, tod_source | null | null | section 6 |
| items | {} | {} | node encoding |
| raw_block_hex | null | hex of ctx.bytes | hex of ctx.bytes |

Schema change (in place, version 1.0.0 has no consumer yet):
```json
"edition_confidence": { "type": ["number", "null"], "minimum": 0, "maximum": 1 },
"spec_source": { "enum": ["asterix-specs", "custom-overlay", null] },
"spec_rev": { "type": ["string", "null"] },
```

## 4. Byte spans (all u64)

P = udp.payload_offset; B = ctx.offset; L = ctx.bytes.len(); (s0, s1) = outcome.span.
- block_span (R and B): start = P + B (checked); length = L.
- byte_span, record: start = P + B + s0 (checked); length = s1 - s0 (checked). s0 counts from the category octet, so it already includes the 3-byte header. Example: payload_offset 42, record span starts at 3 on GOOD_RECORD gives start 45, length 30.
- byte_span, block fault: equals block_span.
- Frame fault: both spans null; the location is in frame_offset and file_offset.
- On overflow, the span is null and no fault is added. Inputs are each at most u32::MAX, so the sum is below 2^34; decode_block never gives s1 < s0.

## 5. Explicit items (RE, SP)

- len = raw.len() + 1.
- raw_hex = lowercase hex of raw (the content after the length octet).
- decoded = the node for the decoded value when Some, otherwise null.
- decode_error is non-null only when record.faults holds a fault with action_taken KEPT_RAW and item_path equal to this item's path. Its text is "{CODE}: {detail}", or "{CODE}" alone when detail is None.
- decode_error is null in the by-design cases: L = 1 (WARN_EXPLICIT_EMPTY), SP without an overlay, Plain, and RE when spec.re is None. Reader's rule: decoded null with decode_error null means "not decoded by design"; decoded null with a string means "decoding was tried and failed".
- overlay: the key is always present; null when no overlay decoded the content (every case in step 13). Step 12 sets "<id>@<version>".
- Schema: overlay added to required in $defs/explicit, and the explicit object is:
```json
"explicit": { "type": "object", "additionalProperties": false, "required": ["len", "raw_hex", "decoded", "decode_error", "overlay"],
  "properties": { "len": { "type": "integer", "minimum": 1, "maximum": 255 },
    "raw_hex": { "type": "string", "pattern": "^([0-9a-f]{2})*$" },
    "decoded": { "oneOf": [ { "type": "null" }, { "$ref": "#/$defs/node" } ] },
    "decode_error": { "type": ["string", "null"] }, "overlay": { "type": ["string", "null"] } } },
```
- The same edits, plus the file_offset line from addendum 3 edit C, go into the schema block in docs/adr/ADR-001-core-codec.md.

## 6. summary.rs (src/summary.rs)

Items in cat021-2.4.json: 010 is a Group with SAC and SIC (8 bits each, Raw). 071, 073 and 077 are each a single top-level Element: 24 bits, ContentQuantity, Unsigned, lsb 1/2^7 s, unit "s". No subfield; the ToD path is the item name.

```rust
pub struct Summary { pub sac: Option<u8>, pub sic: Option<u8>, pub tod_seconds: Option<f64>, pub tod_source: Option<&'static str> }
pub fn summarize(spec: &CategorySpec, record: &Record) -> Summary;
const TOD_SOURCES: [(&str, &str); 3] = [("073", "I073"), ("071", "I071"), ("077", "I077")];
```
- sac = record.element_raw(["010","SAC"]) through u8::try_from(..).ok(); sic the same with "SIC". If 010 is missing (partial quarantined record), both null.
- ToD: take the first source, in order above, where record.element_raw([name]) is Some(raw) AND spec.find([name]) is an Element with a Quantity content. value = raw x lsb as f64, through the same quantity function as the leaf value (no hard-coded 128).
- If value >= 86400.0, skip that source and try the next. If no source is usable, both ToD fields are null. No fault is added.

## Leaf and node encoding rules (for tests/envelope_schema.rs and the envelope writer)

- Leaf raw: a JSON integer when bit_size is 53 or less; otherwise lowercase hex, zero-padded to ceil(bit_size/4) digits.
- value: always present: null for Raw and BDS; sign-extended raw x lsb as f64 for Quantity; the raw value for Table.
- unit appears for Quantity only. label appears only when a Table has an entry for the raw value.
- Dependent content picks its case against the same record, as decode.rs select_content does.
- Shape from the Value: Group and Compound are objects; Extended adds "_ext": groups_present; Repetitive is an array; Explicit follows section 5. "_spare" is the whole spares array, written only when any entry is non-zero.
- If an IR lookup fails, the leaf has value null and raw written by value (integer below 2^53, else hex).
- Item keys: a name made of digits gets an I prefix ("010" -> "I010"). RE and SP stay as they are.

Extra tests for tests/envelope_schema.rs:
- from_block_fault returns None for INFO_SKIPPED_CATEGORY.
- The F12 envelope has items.RE.decode_error starting with "ERR_EXPLICIT_UNDERFLOW", decoded null, overlay null.
- GOOD_RECORD at payload_offset 42 gives byte_span {start 45, length 30}, sac 53, sic 12 (I010 = 35 0C), null ToD.
- Summary unit tests on hand-built Records: 073 raw 460800 gives 3600.0 with source "I073"; 073 raw 11059200 plus 071 raw 128 gives 1.0 with source "I071".
- A walk of the built-in IR asserting every subitem name matches ^[A-Z0-9]+$.

## Not verified (from Opus)

- clippy arithmetic_side_effects and f64 operations: from memory.
- serde_json::Map key order without preserve_order: from memory; no decision depends on it.
- jsonschema behaviour of enum with null plus pattern (draft 2020-12): from memory; the schema test exercises both.
- The EUROCONTROL meanings of I071, I073, I077: not checked; names and lsb come from the vendored JSON.
- span.1 >= span.0 always holds: read from decode_block, not tested.

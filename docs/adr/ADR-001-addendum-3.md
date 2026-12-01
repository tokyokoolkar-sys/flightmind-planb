# ADR-001 addendum 3: fault additions, decoder shapes, splitter padding, frame layer, pcapng

Source: Opus-Architect answer to the lead, 2026-12-01, to three stops (steps 7, 9 and 11). This file is a condensed copy of the normative parts. The lead saved it so workers can read exact types and rules. Where this file and the Opus answer differ, this file was copied from the answer; the lead has not changed any rule.

Two points are for Kool to confirm. Both use the Opus default until he says otherwise:
- Frames whose headers do not parse are quarantined as `ERR_FRAME_MALFORMED`, not passed through.
- Pcap files with the modified magic `0xa1b2cd34` are rejected as `ERR_PCAP_FILE_CORRUPT`.

## Step 5b: fault code and field additions (do first)

File: `src/fault.rs`.
- Add `ErrFrameMalformed` between `ErrExtendedUnterminated` and `ErrFspecEmpty`. Severity Error. Serialises `"ERR_FRAME_MALFORMED"`.
- Add `InfoSkippedLinktype` after `InfoSkippedCategory`. Severity Info. Serialises `"INFO_SKIPPED_LINKTYPE"`.
- Add `pub file_offset: Option<u64>` with `#[serde(skip_serializing_if = "Option::is_none")]` after `frame_offset`, in both `Fault` and `FaultJson`. Copy it in both conversions.
- Update tests: the code list in `every_code_severity_matches_its_prefix` gets the 2 codes; the round-trip and schema-keys tests set `file_offset: Some(1_000_000)` and add `"file_offset"` to the expected keys; `bare_fault` sets `file_offset: None`.
- Check: `cargo test -p flightmind-core --lib fault` shows 7 passed (the count may change with the 2 new codes; report it). Clippy `-D warnings` exits 0.

- Later addition: ErrUnframedTail after ErrUdpTruncated, severity Error.

## ADR text changes (apply to docs/adr/ADR-001-core-codec.md)

- **A.** Under "Decoded value (internal type)", append: "Exact types: see plan step 7 (addendum 3)."
- **B.** In state machine A, replace the frame-level bullets with:
  - The frame's link type differs from the output link type (pcapng with mixed interfaces): `ERR_LINKTYPE_MIXED`, frame quarantined.
  - Link type not in (1, 101, 113, 228, 229): `INFO_SKIPPED_LINKTYPE`, action SKIPPED, frame stays clean.
  - Headers do not parse and the frame cannot be classified as UDP or non-UDP: `ERR_FRAME_MALFORMED`, frame quarantined.
  - UDP length, or the IP length of a UDP packet, is greater than the captured bytes: `ERR_UDP_TRUNCATED`, frame quarantined. A known non-UDP packet cut short passes through.
  - IPv4 fragment (MF set or offset > 0) or IPv6 fragment header: `ERR_IP_FRAGMENTED`, frame quarantined, no reassembly.
  - Below the table: rows are evaluated top to bottom, first match wins. If every remaining byte is `0x00` (a run of any length >= 1), the rest is padding: `Padding` with `WARN_TRAILING_PADDING`, action NONE, frame stays clean. This row is checked before the `P - o < 3` row, so one or two zero bytes are padding, not `ERR_BLOCK_HEADER_TRUNCATED`. Every split fault has action `QUARANTINED_BLOCK`.
- **C.** In `$defs/fault`, add after `frame_offset`: `"file_offset": { "type": ["integer", "null"], "minimum": 0 }`. `file_offset` is the byte position in the input file of the record header (classic) or block (pcapng) at fault. Set on file-level and frame-level faults.
- **D.** In "Output partition": a frame goes to quarantine iff it has a fault of severity Error. Info faults on a frame (`INFO_SKIPPED_LINKTYPE`) leave it in `clean.pcap` and are counted in `summary.json`.
- **E.** In "File-level faults": magic `0xa1b2cd34`, an empty file, a pcapng packet whose interface id has no IDB, an obsolete pcapng Packet Block (type 2), and a timestamp that does not fit classic pcap (seconds > u32::MAX or < 0) are `ERR_PCAP_FILE_CORRUPT`. The input ending inside a record or block after the file header was read is `ERR_UNFRAMED_TAIL` (error), not `ERR_PCAP_FILE_CORRUPT`.
- **F.** Fault table: F1 becomes "the frame is cut short of its IPv4 total length (snaplen), or only the UDP length is too large". F2 adds "(stray bytes non-zero)". Add:
  - F15: IPv4 header with IHL = 4, in a 10-byte Ethernet frame: `ERR_FRAME_MALFORMED`; next frame identical.
  - F16: pcapng with two interfaces (Ethernet, raw IP), a packet on the second: `ERR_LINKTYPE_MIXED`, quarantined; packets on the first stay OK.

## Step 7: decoder value model and decode_record (amended)

Files: `src/codec/mod.rs`, `src/codec/value.rs`, `src/codec/decode.rs`. The coordinator adds `pub mod codec;`.

In `value.rs`, exactly these types:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Raw bits, right-aligned; sign and scaling are applied from the IR when read.
    Element { raw: u64 },
    /// `spares`: one entry per Spare field in field order, zero or not. A spare wider than 64 bits is stored as consecutive 64-bit chunks, most significant first, last chunk the remainder.
    Group { items: Vec<(String, Value)>, spares: Vec<u64> },
    /// Items and spares of the present groups only, in order; groups_present >= 1.
    Extended { groups_present: usize, items: Vec<(String, Value)>, spares: Vec<u64> },
    Repetitive { elements: Vec<Value> },
    /// `raw` is the content after the length octet (0..=254 bytes); L = raw.len() + 1.
    /// `decoded`: RE expansion content as `Value::Compound`; None for Plain, SP without overlay, or a contained inner fault.
    Explicit { raw: Vec<u8>, decoded: Option<Box<Value>> },
    /// Present items in FRN order.
    Compound { items: Vec<(String, Value)> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record { pub items: Vec<(String, Value)>, pub faults: Vec<Fault> }
impl Record {
    pub fn get(&self, name: &str) -> Option<&Value>;
    /// Walks items by name through Group, Extended and Compound; must end on Element. Does not enter Repetitive or Explicit. None if any step is missing.
    pub fn element_raw(&self, path: &[String]) -> Option<u64>;
    /// True if any fault is WarnNoncanonicalFx.
    pub fn has_noncanonical_fspec(&self) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct DecodeCtx { _reserved: () }   // step 12 adds the overlay lookup
impl DecodeCtx { pub fn none() -> DecodeCtx; }

#[derive(Debug, Clone, PartialEq)]
pub struct RecordFault { pub fault: Fault, pub partial: Record }
```

In `decode.rs`: `pub fn decode_record(spec: &RegisteredSpec, ctx: &DecodeCtx, body: &[u8], start: usize) -> Result<(Record, usize), RecordFault>`.
- `body` is `block[3..len]`. Decoding starts at `body[start..]`. The returned usize is bytes consumed, always >= 1.
- `byte_offset_in_block = 3 + start + local offset`, checked arithmetic.
- Every FSPEC and item rule in state machine B, with exact codes.
- RE decodes with `spec.re` (None means it stays raw) inside its own L - 1 window. An inner fault sets `decoded: None`, pushes `ERR_EXPLICIT_CONTENT_INVALID` or `ERR_EXPLICIT_UNDERFLOW` with `KEPT_RAW`, and the record continues.
- SP stays raw. A Fixed FSPEC (REF) uses `bytes` presence bytes with no FX bit.
- Dependent: a `ContextFree` content is checked as soon as the element is read. A `Dependent` element goes to a per-record deferred list. After the record decodes successfully, each deferred entry resolves its paths with `element_raw` against the record being decoded. Raw converts to i64 with try_from; failure or a missing path uses `default`. A case matches when every path value equals its key. When the record fails, deferred checks are skipped.
- `WARN_SPARE_NONZERO` once per non-zero Spare field, with the parent's item_path.
- Repetitive FX and Extended follow the ADR item rows 'Repetitive (FX)' and 'Extended: FX = 1 ...': before reading element or group k >= 2, if `remaining_bits < bits + 1`, fail with `ERR_REP_FX_UNTERMINATED` or `ERR_EXTENDED_UNTERMINATED`.
- Padding follows the ADR 'Padding result' paragraph.
- `decode_record` keeps `#[allow(clippy::result_large_err)]` with this comment above it: `// RecordFault is returned once per failed record; boxing adds an allocation for no measured gain.`

Record keys: IR names exactly ("010", "RE", "SAC"). Step 13 adds the `I` prefix. Names are unique within a parent (loader rule), and for Extended the parent is the whole item.

Check: `cargo test -p flightmind-core --lib codec::decode` passes. It includes the step 7 tests and:
- (a) 150 with IM = 0 and IM = 1, each picking its case;
- (b) a hand-written spec where the Dependent path is missing gives the default;
- (c) a walk of the builtin IR asserting unique names in every Group, in each Extended (all groups together), and in each Compound;
- (d) a 70-bit spare round-trips as 2 chunks (hand-written spec);
- (e) Explicit with L = 255 keeps 254 raw bytes.

## Step 9: block splitter (amended)

File: `src/block.rs`. The coordinator adds `pub mod block;`.

```rust
#[derive(Debug, Clone, PartialEq)]
pub enum SplitItem<'a> {
    Block { offset: u32, cat: u8, bytes: &'a [u8] },
    Padding { offset: u32, len: u32, fault: Fault },   // WARN_TRAILING_PADDING, action NONE
    Fault { offset: u32, len: u32, fault: Fault },     // action QUARANTINED_BLOCK
}
pub fn split_datagram(payload: &[u8], payload_offset: u32) -> Vec<SplitItem<'_>>
```

- Offsets are payload-relative. Every fault sets `frame_offset = payload_offset.checked_add(offset)` (None on overflow), `byte_offset_in_block: None`, `item_path: None`, `file_offset: None`, `detail: None`.
- Rows top to bottom, first match wins:
  - padding (every remaining byte 0x00): `remaining_bytes = len`;
  - `ERR_BLOCK_HEADER_TRUNCATED`: `remaining_bytes = P - o`;
  - `ERR_LEN_TOO_SMALL`: `declared_len`, `remaining_bytes = P - o`, item len `P - o`;
  - `ERR_BLOCK_EMPTY`: `declared_len = 3`, item len 3, continue;
  - `ERR_LEN_OVERRUN`: `declared_len`, `remaining_bytes = P - o`, item len `P - o`.
- Every category yields `Block`. The unknown-category row is step 10.
- A payload over 65,535 bytes is checked before every row and becomes one Fault with `ERR_LEN_OVERRUN` over the whole payload: `offset` 0, `len` and `remaining_bytes` = `u32::try_from(P).unwrap_or(u32::MAX)`, `declared_len: None` (no LEN was read; this is what tells it apart from an ordinary overrun), `frame_offset = Some(payload_offset)`. 65,536 zero bytes therefore give this fault, not Padding.

Tests:
- empty payload gives `[]`;
- 5 zero bytes give one Padding;
- a good block + 1 zero byte gives Block + Padding;
- a good block + `[0x15, 0x01]` gives Block + `ERR_BLOCK_HEADER_TRUNCATED`;
- LEN 0, 1 and 2 each give `ERR_LEN_TOO_SMALL`;
- LEN 3 then a good block gives `ERR_BLOCK_EMPTY` then Block;
- an overrun gives `ERR_LEN_OVERRUN`;
- a CAT023 block between two CAT021 blocks gives 3 Blocks;
- with payload_offset 42, a fault at offset 5 has `frame_offset == Some(47)`;
- the tiling proptest;
- 100,000 random inputs of 0 to 2,048 bytes never panic.

## Step 11a: frame layer, classification, offsets, linktype (classic pcap)

Files: `src/frame.rs`, `src/sink/mod.rs`, `src/sink/pcap_out.rs`. The coordinator adds `pub mod frame; pub mod sink;`.

- `Frame` gains `pub file_offset: u64`, read from `blocks.consumed()` before `next()`. PcapOut ignores it.
- `UdpDatagram` gains `pub payload_offset: u32`, from:
  ```rust
  fn offset_in(outer: &[u8], inner: &[u8]) -> Option<u32> {
      let start = (inner.as_ptr() as usize).checked_sub(outer.as_ptr() as usize)?;
      if start.checked_add(inner.len())? > outer.len() { return None; }
      u32::try_from(start).ok()
  }
  ```
  None gives `ERR_FRAME_MALFORMED` with detail "payload offset not found".
- Signature: `pub fn udp_of(frame: &Frame, file_linktype: i32) -> FrameOutcome<'_>`. The enum stays. Doc comment: "the pipeline quarantines the frame iff `fault.code.severity() == Severity::Error`".
- Every frame fault sets `file_offset: Some(frame.file_offset)`.

Order inside `udp_of`:
1. If `frame.linktype != file_linktype`: `ERR_LINKTYPE_MIXED`, `QUARANTINED_FRAME`.
2. If the link type is not 1, 101, 113, 228 or 229: `INFO_SKIPPED_LINKTYPE`, `SKIPPED`, detail `"link type {n}"`.
3. Strict `SlicedPacket` as now. On Err, first match wins:
   - `SliceError::Len(e)` with layer Ipv4Packet or Ipv6Packet: probe the header at `frame.data.get(e.layer_start_offset..)`.
     - IPv4 (`Ipv4HeaderSlice::from_slice`): MF set or fragment offset > 0 gives `ERR_IP_FRAGMENTED`. Otherwise, a protocol other than UDP gives Passthrough. Otherwise, `e.len_source == LenSource::Slice` gives `ERR_UDP_TRUNCATED`. Any other source (in etherparse 0.21.1 only `Ipv4HeaderTotalLen`: a total length shorter than the header) gives `ERR_FRAME_MALFORMED`.
     - IPv6 (`Ipv6HeaderSlice::from_slice`): next_header 44 gives `ERR_IP_FRAGMENTED`. Otherwise, not UDP gives Passthrough. Otherwise, source `Slice` gives `ERR_UDP_TRUNCATED`, and any other source gives `ERR_FRAME_MALFORMED`. In 0.21.1, Ipv6Packet errors always carry `Slice`.
     - Probe fails: `ERR_FRAME_MALFORMED`.
   - `Len(e)` with layer UdpPayload: `ERR_UDP_TRUNCATED` (the UDP length runs past the IP payload or the capture; F1).
   - `Len(e)` with layer UdpHeader: source `Slice` gives `ERR_UDP_TRUNCATED`. Any other source gives `ERR_FRAME_MALFORMED` (UdpHeaderLen means a UDP length of 1 to 7; Ipv4HeaderTotalLen or Ipv6HeaderPayloadLen means the IP length leaves fewer than 8 bytes).
   - `Len(e)` with layer TcpHeader, Icmpv4, Icmpv4Timestamp, Icmpv4TimestampReply, Icmpv6, Igmp or Arp, or `SliceError::Tcp(_)`: Passthrough.
   - Anything else, including Len on Ethernet2Header, VlanHeader, Ipv4Header, Ipv6Header, IpAuthHeader, the IPv6 extension layers and MACsec: `ERR_FRAME_MALFORMED`, `QUARANTINED_FRAME`.
   - Fields: `ERR_UDP_TRUNCATED` from Len: frame_offset = e.layer_start_offset, declared_len = e.required_len, remaining_bytes = e.len, each via try_from(..).ok(). `ERR_FRAME_MALFORMED` from Len: frame_offset = e.layer_start_offset, declared_len and remaining_bytes None, detail = e.to_string(). `ERR_IP_FRAGMENTED`: frame_offset is the offset of the IP header (IPv4 header, or the fixed IPv6 header). Other errors: frame_offset None, etherparse error text in detail.
4. On Ok, the fragment checks run. `ERR_IP_FRAGMENTED` gets `frame_offset = offset_in(data, ip header slice)`. Non-IP and non-UDP give Passthrough. UDP gives `Udp` with payload_offset.
- File-level faults set `file_offset: Some(offset as u64)` via u64::try_from; the detail text does not repeat the offset.

Tests: update the 5 existing frame tests to `udp_of(&frame, 1)`; the round-trip frames set file_offset 24, 100, 186 for frames of 60, 70 and 80 bytes. New tests:
- a valid UDP frame cut to 50 bytes: `ERR_UDP_TRUNCATED` with `frame_offset == Some(14)`;
- the same cut on a TCP frame: Passthrough;
- IHL = 4: `ERR_FRAME_MALFORMED`;
- a 10-byte Ethernet frame: `ERR_FRAME_MALFORMED`;
- link type 147: `INFO_SKIPPED_LINKTYPE`, severity info;
- `udp_of(&frame_on_101, 1)`: `ERR_LINKTYPE_MIXED`;
- an IPv6 fragment header: `ERR_IP_FRAGMENTED`;
- ARP: Passthrough;
- payload_offset 42 plain, 46 with VLAN;
- a modified-magic file: `ERR_PCAP_FILE_CORRUPT` with `file_offset == Some(0)`;
- a file cut inside record 2 (once inside its data, once inside its 16-byte header): record 1, then `Err(ERR_UNFRAMED_TAIL)` with file_offset at record 2's header, then None.

## Step 11b: pcapng reading

File: `src/frame.rs`.

`FrameReader::new`:
- Classic input: as now.
- First block `NG(SectionHeader)`: read blocks until the first InterfaceDescription. The header comes from it: `big_endian: false`, `nanosecond: true`, version 2.4, thiszone 0, sigfigs 0; snaplen = IDB snaplen, with 0 becoming 262_144; linktype = IDB linktype.
- EOF before any IDB: Ok, linktype 1, snaplen 262_144, and an iterator that yields nothing.
- A packet block before any IDB: `Err(ERR_PCAP_FILE_CORRUPT)`.
- Blocks read on the way are kept, not lost. Store pending state in the reader; do not consume past what was parsed.

Reader state: `interfaces: Vec<Iface { linktype: i32, snaplen: u32, units_per_sec: u64, offset_s: i64 }>`.
- Cleared on every SectionHeader; appended on every InterfaceDescription.
- tsresol from `idb.if_tsresol()`: None gives 6; `Some(Err)` is corrupt. Bit 7 clear gives 10^v (v <= 19); bit 7 set gives 2^(v & 0x7f) (<= 63); anything else is corrupt.
- offset_s from `idb.if_tsoffset()`: None gives 0; `Some(Err)` is corrupt.

EnhancedPacket:
- if_id must index `interfaces`, else `ERR_PCAP_FILE_CORRUPT` and stop.
- `units = (u64::from(ts_high) << 32) | u64::from(ts_low)`.
- `ns = u128(units) * 1e9 / u128(units_per_sec)` (floor), then add `i128(offset_s) * 1e9`. All checked.
- Result must be in `0..=u64::from(u32::MAX) * 1e9 + 999_999_999`, else corrupt.
- `data = packet_data().to_vec()`, origlen from the block, linktype from the interface.

SimplePacket: interface 0 is required (else corrupt). ts_ns = 0. caplen = min(origlen, data.len(), snaplen if snaplen != 0).

Unknown block with type 0x0000_0002 or 0x0200_0000: `ERR_PCAP_FILE_CORRUPT`, detail "obsolete pcapng Packet Block". Other blocks are skipped.
`index` counts packet blocks only, from 0. `file_offset` is the block start.

Tests (pcapng bytes built by a test helper with an endianness flag):
- SHB + IDB (no tsresol) + 2 EPB: header linktype 1, nanosecond, ts_ns = units * 1000;
- tsresol 9 is exact;
- tsresol 0x94 (2^-20) floors;
- tsresol 12 floors;
- tsoffset 100 adds 100e9;
- two IDBs (1, 101) with an EPB on interface 1: linktype 101, and `udp_of(.., 1)` gives `ERR_LINKTYPE_MIXED`;
- if_id 5: Err then None;
- an EPB before any IDB: `new` is Err;
- SHB only: Ok and zero frames;
- IDB snaplen 0: header snaplen 262_144;
- a second section with a different tsresol gives the right ts_ns;
- SPB with snaplen 64 and origlen 100: 64 bytes, ts_ns 0, origlen 100;
- big-endian section gives the same frames as little-endian;
- NRB and ISB blocks ignored, indices consecutive;
- Unknown type 2: corrupt;
- seconds > u32::MAX: corrupt;
- pcapng → PcapOut → classic re-read gives the same data, ts_ns, origlen and linktype.
- a file cut inside the second EPB: one frame, then Err(ERR_UNFRAMED_TAIL) at that block's start, then None.

## Quality bar (steps 5b, 7, 9, 11a, 11b)

- fmt and clippy `-D warnings` exit 0 with the lib lint block unchanged.
- `cargo test -p flightmind-core --lib` gives `test result: ok`, with every test named above present.
- Step 9 tiling proptest and the 100,000 no-panic cases pass.
- `Select-String` on `src/codec/*.rs` and `src/block.rs` for hex literals or the field numbers 010, 040, 130, 131, 080, 170 prints nothing.

## Not doing

IP reassembly; pcapng output; pcapng comments, options or sub-nanosecond timestamps; the modified pcap format; per-frame recovery from a corrupt file structure; output for a 0-byte input; resolving Dependent inside Repetitive or Explicit paths.

## Not verified (from Opus)

- strict SlicedPacket reports a snaplen cut as LenError with layer Ipv4Packet/Ipv6Packet, and layer_start_offset is 14 on Ethernet. Checked on docs.rs 0.21.1 for the types; behaviour is checked by the 11a cut test.
- Ipv4HeaderSlice::protocol, Ipv6HeaderSlice::next_header, IpNumber::UDP, and the IPv4 header accessor: from memory.
- consumed() is cumulative across refills: from memory; the 24/100/186 test checks it.
- pcap-parser PcapNGReader handles a second SHB with a different byte order: not checked; the big-endian test checks it.
- The default snaplen 262,144: from memory.
- The plan's Done means says "All 12 fault classes", but the table has 14 rows (16 after this addendum). The lead should fix the count in the plan.
- The step 6 loader enforces unique names across all groups of an Extended: not seen in the code; step 7 test (c) checks it.

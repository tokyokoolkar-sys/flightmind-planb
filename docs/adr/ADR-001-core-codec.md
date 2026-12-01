# ADR-001: FlightMind plan B core codec

Copied from the Opus design of 2026-12-01 (saved as ADR-001-and-wo1-plan.md in this folder). Status: proposed.

## Design

### Sources and decision basis

**What I read:**
- The brief: `E:\ataspace\playground\flightmind-planb\docs\brief.md`, sections 1 to 5 and 5.2a.
- KiroBrain notes: `PCAP Recordings.md`, `FlightMind Decisions.md`, `Toolchain Status.md`.
- The planb repo itself. It holds only `docs/brief.md`. It has no notes hub and no code.

**Priority I used:** planb has no stated priority. FlightMind's "lowest latency first" belongs to the team repo. I used the brief's invariants as the order: correctness and memory safety first, then the 500 MB ceiling, then simplicity, then speed. This is item 7 in For Kool.

### Spec source (checked this session)

- **Repository:** `zoranbosnjak/asterix-specs`. The LICENSE file, fetched raw, is BSD-3-Clause text with "Copyright (c) 2019, KZPS".
- **CAT021 2.4 is there.** `specs/cat021/` lists `cat-2.4.ast` and `ref-1.4.ast`. The fetched `cat-2.4.ast` starts with `asterix 021 "ADS-B Target Reports" / edition 2.4 / date 2015-06-15`.
- **CAT021 2.4 contents:**
  - 49 UAP (record layout) slots: 42 items, 5 unused `-` slots, then `RE` and `SP`. That means an FSPEC is at most 7 bytes.
  - `RE` is `explicit re` and `SP` is `explicit sp`.
  - `I021/150` AS depends on `150/IM`. This is the JSON tag `Dependent` with `path [["150","IM"]]`, and it changes how a value is read, not its bit size.
  - `I021/250` is `RepetitiveRegular` with `byteSize 1`, holding 64-bit BDS elements.
- **JSON files to vendor:**
  - `https://zoranbosnjak.github.io/asterix-specs/specs/cat021/cats/cat2.4/definition.json`. It has `"category": 21` and `"edition": {"major": 2, "minor": 4}`.
  - `https://zoranbosnjak.github.io/asterix-specs/specs/cat021/refs/ref1.4/definition.json`. It has `"fspecByteSize": 1` and items BPS, SH, NAV, GAO, SGV, STA, TNH, MES.
- **Revision:** the site says the JSON is generated from git revision `5cf64b635424891b9f7e5d8fc51f6531e5790f89`, dated 2026-10-27 (from `gitrev.txt`).
- **No Rust port exists to reuse.** `asterix-libs` has only `haskell` and `python`.

**Decision:** vendor the two JSON files into the core crate. Embed them with `include_str!`, pin them by SHA-256, and parse them once at startup into an internal representation (IR) that the codec walks.

**Rejected alternatives:**
- Generating Rust code at build time from the JSON was rejected. Overlays have to load at runtime anyway, so one interpreter path serves both the built-in spec and overlays.
- Building the JSON from `.ast` with the upstream `aspecs` tool was rejected. It needs a Haskell/nix toolchain this machine does not have.

### ADR-001: module boundaries and dataflow

**Status:** proposed, 2026-12-01. **Scope:** Work Order 1.

```text
input.pcap/.pcapng
  │ frame.rs        pcap-parser streaming reader (bounded buffer) + etherparse slicing
  ▼                 → Frame{index, ts_ns, linktype, bytes, caplen, origlen}
  │                 → UdpDatagram{net 5-tuple, payload (bounded by UDP length), payload_offset}
  │                   or FrameOutcome::Passthrough / FrameFault
  ▼
  │ block.rs        split_datagram(payload) → [Block | Padding | SplitFault]   (state machine A)
  ▼                 decode_block(registry, block) → BlockOutcome{records}     (state machine B)
  │ codec/decode.rs decode_record(spec IR, ctx, bytes) → Result<(Record, consumed), RecordFault>
  │ codec/encode.rs encode_record(spec IR, &Record) → Result<Vec<u8>, EncodeError>
  │                 (runtime round-trip check: OK only if encode(decode(x)) == x)
  ▼
  │ envelope.rs     Record/Fault + provenance → Envelope (serde, JSON Schema 1.0.0)
  │ flat.rs         spec IR → flat column list; Record → flat row (Parquet mapping)
  ▼
  │ sink/           pcap_out.rs (copies input headers byte-for-byte), faults.rs (JSONL),
  │                 envelopes.rs (NDJSON, opt-in), summary.json
  ▼
clean.pcap  quarantine.pcap  faults.jsonl  [envelopes.ndjson]  summary.json
```

**Spec modules:**
- `spec/ir.rs`, `spec/asterix_specs.rs` (JSON to IR) and `spec/builtin.rs` (embedded files plus SHA-256 pins).
- `spec/mod.rs` holds `SpecRegistry`. `spec/overlay.rs` holds the overlay loader (step 12).
- Only `spec/` knows the JSON shape. The codec sees only the IR.

**Module rules:**
- **`bits.rs` is the only module that touches bytes by position.** Every read uses `slice::get` or a checked range and returns `Result`. Crate-level lints in `lib.rs`:
  ```rust
  #![forbid(unsafe_code)]
  #![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]
  ```
  Tests may `allow` these lints.
- **The codec contains no item names and no bit masks.** Item names appear only in `summary.rs`, which pulls SAC/SIC from `I010` and ToD from `I073`, then `I071`, then `I077`, by path.
- **Single-threaded and in input order.** Frames decode independently, so parallel decoding can come later if the benchmark asks for it.
- **The core has no network send code** in Work Order 1. Live output belongs to Work Order 3 and sits behind the safety design below.

**Crates:** one crate, `crates/flightmind-core`, with a lib and a `flightmind` binary. The binary has `required-features = ["cli"]`, so `clap` stays out of the lib that the Tauri shell will link. The Tauri shell is not part of Work Order 1.

**IR (internal representation):**
```rust
pub struct RegisteredSpec { pub spec: CategorySpec, pub re: Option<CategorySpec>, pub spec_rev: String }
pub struct CategorySpec {
    pub kind: SpecKind,                // Basic (category with UAP) | Expansion (REF or SP layout)
    pub category: u8,
    pub edition: Edition,              // { major: u8, minor: u8 }
    pub fspec: FspecKind,              // Basic: always Fx. Expansion: Fixed{bytes} from fspecByteSize, Fx if null/absent
    pub slots: Vec<Option<ItemDef>>,   // FRN order (FRN 1 = slots[0]); None = unused slot
}
pub enum FspecKind { Fx, Fixed { bytes: u8 } }   // Fx: FX = bit 0x01 of each byte, max ceil(slots/7) bytes. Fixed: bytes*8 presence bits, no FX
pub struct ItemDef { pub name: String, pub variation: Variation }
pub enum Field { Spare { bits: u16 }, Item(ItemDef) }
pub enum Variation {
    Element { bit_size: u16, content: Rule<Content> },      // 1..=64 bits
    Group { fields: Vec<Field> },
    Extended { groups: Vec<Vec<Field>> },                   // one FX bit after each group; each group + 1 ≡ 0 mod 8
    Repetitive { kind: RepKind, element: Box<Variation> },  // RepKind::Regular{byte_size: u8 (1..=2)} | Fx
    Explicit { kind: ExplicitKind },                        // Plain | ReservedExpansion | SpecialPurpose
    Compound { slots: Vec<Option<ItemDef>> },               // FSPEC always Fx (asterix-specs Compound has no size)
}
pub enum Rule<T> { ContextFree(T), Dependent { path: Vec<Vec<String>>, cases: Vec<(Vec<i64>, T)>, default: T } }
pub enum Content {
    Raw, Table(Vec<(u64, String)>), String(StrKind), Bds,
    Integer { signed: bool, constraints: Vec<Constraint> },
    Quantity { signed: bool, lsb: Rational, unit: String, constraints: Vec<Constraint> },
}
pub enum StrKind { Ascii, Icao, Octal }
pub enum Constraint { EqualTo(Rational), NotEqualTo(Rational), GreaterThan(Rational), GreaterThanOrEqualTo(Rational), LessThan(Rational), LessThanOrEqualTo(Rational) }
pub struct Rational { num: i64, den: i64 }             // normalised: den > 0, gcd(|num|, den) == 1; built with checked i128 arithmetic
```

**FSPEC kinds.** Source: asterix-specs struct.html (Compound has no size; Expansion `expFspecSize` optional, absent = FX), the .ast files (`compound 1` for REF 1.4, bare `compound` for I021/110, 220, 295 and REF MES), and asterix-libs python `Compound._parse` / `Expansion._parse`. Not checked against the EUROCONTROL PDFs. A nested Compound uses the same FSPEC rules and codes as the root (`ERR_FSPEC_UNTERMINATED`, `ERR_FSPEC_TOO_LONG` at ceil(slots/7) bytes, `ERR_FSPEC_UNDEFINED_FRN`, `ERR_FSPEC_EMPTY`), with `item_path` set. A Fixed FSPEC with no presence bits is `ERR_FSPEC_EMPTY`; a presence bit beyond the defined slots is `ERR_FSPEC_UNDEFINED_FRN`.

**IR loader rules (`SpecError`, raised at startup and never at decode time):**
- The loader walks `serde_json::Value`; `SpecError` carries a JSON pointer (e.g. `/contents/catalogue/16/rule/contents`). Keys it does not use (documentation, title, date, preamble) are ignored; a missing required key is a `SpecError`.
- Top-level tag `AsterixBasic` or `AsterixExpansion`. UAP must be `Uap` (single); slots `UapItem` or `UapItemSpare`. `Uaps` and `UapItemRFS` are `SpecError::Unsupported`.
- Every UAP name resolves to exactly one catalogue item and every catalogue item is used exactly once. Names are unique within their parent.
- Expansion: `fspecByteSize` integer 1..=8 gives `Fixed{bytes}` and items <= 8 × bytes; null or absent gives `Fx`.
- Group, Compound and Explicit contents must be byte-aligned. Group and Extended fields must be Spare, Element or Group.
- Extended is a flat JSON list in which `null` marks an FX bit. It must end with `null`; each segment is non-empty and its bits + 1 ≡ 0 mod 8. An Extended without a trailing `null` is `Unsupported`.
- Repetitive element has a fixed size; Regular: bits ≡ 0 mod 8, byteSize 1..=2; Fx: bits + 1 ≡ 0 mod 8.
- Elements are 1..=64 bits for every content type. Larger is a `SpecError` in Work Order 1.
- Numbers are evaluated exactly into `Rational`: `NumDiv` by zero, `NumPow` with a negative exponent, or any i64 overflow is a `SpecError`. Quantity `lsb` must be > 0.
- `Dependent` is allowed only on content, never on a variation. CAT021 2.4 needs only content-level `Dependent`.
- Nesting is at most 32 variation levels deep (the variation of a catalogue item is level 1). An unknown JSON tag is rejected with its path. Every spec document is first parsed by serde_json, which allows at most 127 nested JSON arrays and objects and has no setter for this; a deeper document fails before the 32-level check runs.
- RE attachment: the REF Expansion's category equals the Basic's, and the Basic has exactly one `ReservedExpansion` slot.

**Decoded value (internal type):**
- Each element stores its raw integer, not a scaled value. Non-zero spare bits are stored too. Together these make byte-exact re-encoding possible.
- Extended items store how many groups were present.
- Explicit items store their raw bytes plus `decoded: Option<Box<Value>>`.
- No FSPEC bytes are stored. A non-canonical FSPEC (last FSPEC byte has no presence bits) raises `WARN_NONCANONICAL_FX`.
- The encoder always writes the minimal FSPEC. A record carrying `WARN_NONCANONICAL_FX` is therefore checked semantically (`decode(encode(v)) == v`), not byte for byte.

**Output partition:**
- Every input frame goes to exactly one of `clean.pcap` or `quarantine.pcap`.
- A frame goes to `quarantine.pcap` iff it has a fault of severity Error. Info faults on a frame (`INFO_SKIPPED_LINKTYPE`) leave it in `clean.pcap` and are counted in `summary.json`.
- Non-UDP frames, unsupported link types and non-021 ASTERIX categories pass through to `clean.pcap` unchanged and are counted. This is item 2 in For Kool.
- Records that decoded from a quarantined frame are still emitted, with status `OK` or `RECOVERED`.
- Output pcap headers are copied from the input. A pcapng input is written as classic pcap with nanosecond timestamps and the first interface's link type. A packet on a different link type gets `ERR_LINKTYPE_MIXED` and goes to quarantine.
- With no faults, `clean.pcap` is byte-identical to a classic pcap input.

**Rejected alternatives:**
- Rewriting a frame so it carries only its good blocks was rejected for Work Order 1. It needs IP/UDP length and checksum rewriting, which is Work Order 3 code (item 1 in For Kool).
- Heuristic resync inside a block (scanning for a plausible FSPEC) was rejected. It can invent records.
- `pcap-file` for reading was rejected. pcap-parser's streaming reader has a fixed buffer (docs.rs 0.17.0, "streaming parsers… do not require to map the entire input"). Writing classic pcap is about 40 lines, so neither pcap crate is needed for output.

### Recovery state machine A: datagram to blocks (`block.rs::split_datagram`)

Offsets are into the UDP payload. The UDP payload is bounded by the UDP length field, never by the frame end, so Ethernet padding is not read as data.

Setup:
- `o = 0`, `P = payload.len()`.
- Frame-level checks happen first:
  - The frame's link type differs from the output link type (pcapng with mixed interfaces): `ERR_LINKTYPE_MIXED`, frame quarantined.
  - Link type not in (1, 101, 113, 228, 229): `INFO_SKIPPED_LINKTYPE`, action SKIPPED, frame stays clean.
  - Headers do not parse and the frame cannot be classified as UDP or non-UDP: `ERR_FRAME_MALFORMED`, frame quarantined.
  - UDP length, or the IP length of a UDP packet, is greater than the captured bytes: `ERR_UDP_TRUNCATED`, frame quarantined. A known non-UDP packet cut short passes through.
  - IPv4 fragment (MF set or offset > 0) or IPv6 fragment header: `ERR_IP_FRAGMENTED`, frame quarantined, no reassembly.

| State and condition | Fault (severity) | Action | Next state |
|---|---|---|---|
| `P - o == 0` | none | none | DONE |
| every remaining byte is `0x00` | `WARN_TRAILING_PADDING` | Padding item; frame stays clean | DONE |
| `P - o < 3` | `ERR_BLOCK_HEADER_TRUNCATED` (error), with `remaining_bytes` | remaining bytes become a SplitFault | DONE |
| read `cat = p[o]`, `len = be16(p[o+1..o+3])`; `len < 3` | `ERR_LEN_TOO_SMALL` (error), with `declared_len` | rest of datagram becomes a SplitFault (no safe step size) | DONE |
| `len == 3` | `ERR_BLOCK_EMPTY` (error) | 3-byte SplitFault | `o += 3`, back to start |
| `o + len > P` (checked add) | `ERR_LEN_OVERRUN` (error), with `declared_len` and `remaining_bytes` | rest becomes a SplitFault; this covers both truncated UDP and a bad LEN, which cannot be told apart | DONE |
| `cat` not in the registry | `INFO_SKIPPED_CATEGORY` | block counted, not decoded, frame stays clean | `o += len` |
| otherwise | none | yield `Block{offset: o, cat, bytes: p[o..o+len]}` | `o += len` |

Below the table: rows are evaluated top to bottom, first match wins. If every remaining byte is `0x00` (a run of any length >= 1), the rest is padding: `Padding` with `WARN_TRAILING_PADDING`, action NONE, frame stays clean. This row is checked before the `P - o < 3` row, so one or two zero bytes are padding, not `ERR_BLOCK_HEADER_TRUNCATED`. Every split fault has action `QUARANTINED_BLOCK`.

**Containment rule:** block K+1's start depends only on block K's checked `len`. Nothing in state machine B can move `o`.

Consequence: when `len` itself is corrupt, the blocks after it in the same datagram cannot be located. Their bytes are kept in `quarantine.pcap` and named in the fault, so nothing is silently dropped.

### Recovery state machine B: block to records (`decode_block` plus `decode_record`)

The decoder works over `body = block[3..len]`, with `c = 0`. Each `decode_record` call either consumes at least 1 byte or returns an error, so the loop always ends.

**FSPEC rules:**

| Condition | Fault | Record result |
|---|---|---|
| bytes run out while FX = 1 | `ERR_FSPEC_UNTERMINATED` (offset of FSPEC start, bytes read) | fails |
| FX = 1 on FSPEC byte 7 (the UAP is 49 slots) | `ERR_FSPEC_TOO_LONG` | fails |
| a presence bit is set for an unused `-` slot (FRN 43 to 47) | `ERR_FSPEC_UNDEFINED_FRN` (FRN in `detail`) | fails |
| no presence bit in any FSPEC byte (one byte, or several such as `0x01 0x00`) | `ERR_FSPEC_EMPTY`; at record level only, `WARN_TRAILING_PADDING` instead when every byte from the FSPEC start to the end of `body` is `0x00` | fails, or ends cleanly in the padding case |
| at least one presence bit, and the last FSPEC byte (not the only byte) has none, e.g. `0x81 0x00` | `WARN_NONCANONICAL_FX` | continues |

Rows are evaluated top to bottom; first match wins.

**Padding result.** At record level, an FSPEC with no presence bits followed only by `0x00` to the end of `body` makes `decode_record` return `Ok` with a `Record` whose `items` is empty and whose `faults` is exactly one `WARN_TRAILING_PADDING` (action `NONE`, `byte_offset_in_block = 3 + start`, `remaining_bytes = body.len() - start`). Consumed is `body.len() - start`. `decode_block` treats it as the end of the block: no record envelope; the fault is counted in `summary.json` and produces no envelope; the frame stays clean. Padding never applies inside a Compound or an RE window. An all-zero FSPEC there is `ERR_FSPEC_EMPTY`, which inside RE is contained as `ERR_EXPLICIT_CONTENT_INVALID` with `KEPT_RAW`.

**Item rules (items decode in UAP order; every read is bounded by the end of `body`):**

| Condition | Fault | Record result |
|---|---|---|
| Element or Group too short | `ERR_ITEM_TRUNCATED` (`item_path`, need/have bits) | fails |
| Extended: FX = 1 and the next group with its FX bit does not fit in the remaining bytes (none left, or only part of it) | `ERR_EXTENDED_UNTERMINATED` | fails |
| Extended: FX = 1 on the last defined group | `ERR_EXTENDED_TOO_LONG` | fails |
| Repetitive (Regular): read REP; `REP × element_bits` (checked multiply) exceeds the remaining bits. This bound is checked before any allocation. | `ERR_REP_OVERRUN` (rep, element bits, remaining) | fails |
| Repetitive (Regular): REP = 0 | `WARN_REP_ZERO` | continues |
| Repetitive (FX): layout | none | elements are read one after another; each is followed by one FX bit, the low bit of its last octet (element bits + 1 is a multiple of 8, loader rule). FX = 1 means another element follows; FX = 0 ends the item. At least one element is always present. The count is bounded only by `body`; elements are pushed as read, with no allocation sized from an untrusted count. |
| Repetitive (FX): the first element is cut short | `ERR_ITEM_TRUNCATED` | fails |
| Repetitive (FX): FX = 1 and the next element with its FX bit does not fit in the remaining bytes | `ERR_REP_FX_UNTERMINATED` (elements read so far in `detail`) | fails |
| Explicit: L = 0 | `ERR_EXPLICIT_LEN_ZERO` | fails |
| Explicit: L − 1 exceeds the remaining bytes | `ERR_EXPLICIT_OVERRUN` (this is the RE overrun) | fails |
| Explicit: L = 1 | `WARN_EXPLICIT_EMPTY` | continues |
| Explicit inner fault: content decoded only inside its own L − 1 byte window | `ERR_EXPLICIT_CONTENT_INVALID` (inner code and path in `detail`) or `ERR_EXPLICIT_UNDERFLOW` (bytes left over) | contained: raw bytes kept, `action_taken: KEPT_RAW`, record continues because L bounds it |
| a spare is non-zero | `WARN_SPARE_NONZERO` (value preserved) | continues |
| a value is outside a spec constraint (raw for Integer, raw x LSB for Quantity, compared exactly in i128) | `WARN_VALUE_OUT_OF_RANGE`; if the exact comparison overflows i128 the value counts as outside, with `detail` "value could not be compared exactly (i128 overflow)" | continues |

The explicit rows use L, the item's length octet. The length octet counts itself (asterix-libs python `Explicit._parse` reads L × 8 bits including the length octet; `_create` writes len + 1). Not checked against the EUROCONTROL text or by any oracle; sample500, random10k and the 17c sample contain no RE or SP. Covered only by unit tests F11, F12 and the overlay tests.

**Record status:**
- `OK`: the record decoded, it has no error-severity fault, its block parsed to exactly `len`, and the runtime check `encode(record) == bytes` passed. The comparison is semantic when the record carries `WARN_NONCANONICAL_FX`.
- `RECOVERED`: the record decoded and its boundaries are known, but either it holds a contained Explicit fault, or a later record in the same block failed. In the second case each earlier record gets `WARN_BLOCK_TAIL_FAILED`.
- `QUARANTINED`: the failing record plus the rest of its block, emitted as one envelope with `action_taken: QUARANTINED_RECORD_TAIL`. Items decoded before the fault are included for diagnosis and are never re-encoded. A failed round-trip check also lands here, as `ERR_ROUNDTRIP_MISMATCH`, which turns a codec bug into a visible fault.
- Block-level faults from state machine A produce one `QUARANTINED` envelope with `record_index_in_block: null`.

**Overlay lookup:** when SP (or RE) is reached, the decoder looks up an overlay by `(category, edition, kind, SAC/SIC from the already-decoded I010)`. I010 is FRN 1, so it decodes first. If no overlay matches, RE uses the built-in REF 1.4 and SP stays raw.

**File-level faults:**
- An unreadable header gives `ERR_PCAP_FILE_CORRUPT`.
- A record larger than the reader buffer (1 MiB) gives `ERR_PCAP_RECORD_TOO_LARGE`.
- Magic `0xa1b2cd34`, an empty file, a pcapng packet whose interface id has no IDB, an obsolete pcapng Packet Block (type 2), and a timestamp that does not fit classic pcap (seconds > u32::MAX or < 0) are `ERR_PCAP_FILE_CORRUPT`. The input ending inside a record or block after the file header was read is `ERR_UNFRAMED_TAIL` (error), not `ERR_PCAP_FILE_CORRUPT`.
- In all three cases the run stops reading, flushes, renames its outputs and exits with code 3. Classic pcap has no sync marker, so there is no reliable next packet to resume from.

### Fault classes for the acceptance gate

Each fixture is built from known-good CAT021 hex records. For F5 to F12, a good block follows the bad one in the same datagram, and a good frame follows the bad frame.

| # | Fixture | Expected result |
|---|---|---|
| F1 | the frame is cut short of its IPv4 total length (snaplen), or only the UDP length is too large | `ERR_UDP_TRUNCATED`; next frame identical |
| F2 | good block followed by 2 stray bytes (stray bytes non-zero) | block 0 records `OK`; `ERR_BLOCK_HEADER_TRUNCATED`; frame quarantined |
| F3 | LEN = 0, 1, 2 | `ERR_LEN_TOO_SMALL` |
| F4 | LEN greater than remaining bytes | `ERR_LEN_OVERRUN` |
| F5 | FX = 1 on every byte up to the block end | `ERR_FSPEC_UNTERMINATED`; next block identical |
| F6 | 8-byte FSPEC | `ERR_FSPEC_TOO_LONG` |
| F7 | FRN 43 set | `ERR_FSPEC_UNDEFINED_FRN` |
| F8 | I021/130 cut to 3 of its 6 bytes | `ERR_ITEM_TRUNCATED` |
| F9 | I021/040 with FX = 1 on its last extension, and an unterminated variant | `ERR_EXTENDED_TOO_LONG` / `ERR_EXTENDED_UNTERMINATED` |
| F10 | I021/250 with REP = 200 and one element present | `ERR_REP_OVERRUN` |
| F11 | RE with L = 0; RE with L greater than remaining | `ERR_EXPLICIT_LEN_ZERO` / `ERR_EXPLICIT_OVERRUN` |
| F12 | RE underflow (FSPEC 0x80 with L = 6); RE inner overrun (BPS + SH flagged, L covers only BPS) | `RECOVERED`, RE kept raw, next record in the block `OK` |
| F13 | block with record 0 good and record 1 bad | record 0 `RECOVERED` + `WARN_BLOCK_TAIL_FAILED`; tail `QUARANTINED`; next block identical |
| F14 | trailing zero bytes; a CAT023 block between two CAT021 blocks; an IPv4 fragment | `WARN_TRAILING_PADDING` (clean); `INFO_SKIPPED_CATEGORY` (clean, both CAT021 blocks `OK`); `ERR_IP_FRAGMENTED` |
| F15 | IPv4 header with IHL = 4, in a 10-byte Ethernet frame | `ERR_FRAME_MALFORMED`; next frame identical |
| F16 | pcapng with two interfaces (Ethernet, raw IP), a packet on the second | `ERR_LINKTYPE_MIXED`, quarantined; packets on the first stay OK |

"Identical" means equal to the result of decoding that block or frame on its own.

### Custom overlay format (`schemas/overlay-1.0.0.schema.json`)

- Overlays are JSON only (item 6 in For Kool).
- The `layout` reuses the asterix-specs JSON shape, so overlays and the built-in spec go through one loader.
- Kinds `sp` and `re` are enabled in Work Order 1. Kind `category` is defined in the schema but rejected with `OverlayError::KindNotEnabled`, because of the locked "CAT021 v2.4 only" scope.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/tokyokoolkar-sys/flightmind-planb/schemas/overlay-1.0.0.schema.json",
  "title": "FlightMind spec overlay 1.0.0",
  "type": "object",
  "additionalProperties": false,
  "required": ["overlay_format", "id", "version", "target", "kind", "layout"],
  "properties": {
    "overlay_format": { "const": "1.0.0" },
    "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,63}$" },
    "version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" },
    "title": { "type": "string", "maxLength": 200 },
    "license": { "type": "string", "maxLength": 100 },
    "target": {
      "type": "object", "additionalProperties": false, "required": ["category", "edition"],
      "properties": {
        "category": { "type": "integer", "minimum": 0, "maximum": 255 },
        "edition": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+$" }
      }
    },
    "kind": { "enum": ["sp", "re", "category"] },
    "match": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "sac_sic": {
          "type": "array", "minItems": 1, "maxItems": 256,
          "items": { "type": "array", "minItems": 2, "maxItems": 2,
                     "prefixItems": [ { "type": "integer", "minimum": 0, "maximum": 255 },
                                      { "type": "integer", "minimum": 0, "maximum": 255 } ] }
        }
      }
    },
    "layout": {
      "type": "object", "additionalProperties": false, "required": ["tag", "contents"],
      "properties": {
        "tag": { "enum": ["AsterixExpansion", "Variation", "AsterixBasic"] },
        "contents": { "type": "object", "$comment": "asterix-specs JSON; validated by the Rust loader" }
      }
    }
  }
}
```

**Loader rules (fail closed, at startup):**
- Pairing: `kind: sp` and `kind: re` need `AsterixExpansion`. `kind: category` needs `AsterixBasic`. `Variation` is reserved and rejected with `LayoutNotSupported` in Work Order 1. The old tag `Expansion` gives `UnknownLayoutTag`.
- `target` must match a loaded spec, which in Work Order 1 means `21` / `"2.4"`.
- Two overlays with the same `(target, kind)` and overlapping `match` raise `ERR_OVERLAY_CONFLICT` and the run refuses to start. No `match` counts as global.
- An overlay with a `match` beats a global overlay, and a global overlay beats the built-in spec.
- Overlays cannot replace standard catalogue items.
- Directory handling: files matching `*.overlay.json` directly in `--overlay-dir`, no recursion, at most 1 MB each, sorted by name.
- IR limits apply: nesting at most 32 variation levels, numeric elements at most 64 bits, `RepetitiveRegular` byteSize at most 2.
- serde_json's limit of 127 nested JSON arrays and objects applies first and gives OverlayError::Format ("recursion limit exceeded"). For nested Groups it allows at most 23 levels. Cheaper shapes such as nested Repetitives can still reach the 32-level check, which gives OverlayError::Spec.
- Envelopes from an overlay carry `spec_source: "asterix-specs"` and the built-in `spec_rev`. The overlay label is in `explicit.overlay`.

### Canonical Record Envelope (`schemas/envelope-1.0.0.schema.json`)

Changes from the brief's example, each with its reason:
- **`pcap_ts_ns` is a decimal string.** About 1.8e18 is beyond 2^53, so a JavaScript number in the TypeScript UI would lose precision.
- **Both spans are added:** `block_span` and `byte_span`, each counted in captured-frame bytes, so 42 is the first UDP payload byte on Ethernet/IPv4.
- **Leaves keep their raw value.**
- **`edition_confidence` is a constant 1.0** with edition `"2.4"` assumed, not detected. Work Order 2 replaces it with the edition fingerprinter.
- `raw_hex` holds only the envelope's own bytes, the bytes of `byte_span`: the record for a record envelope, the faulty span for a block fault, null for a frame fault. Repeating the whole block in every record envelope made output grow with the square of the records per block (addendum 7).

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/tokyokoolkar-sys/flightmind-planb/schemas/envelope-1.0.0.schema.json",
  "title": "FlightMind Canonical Record Envelope 1.0.0",
  "type": "object", "additionalProperties": false,
  "required": ["envelope_version", "provenance", "asterix", "health", "raw_hex"],
  "properties": {
    "envelope_version": { "const": "1.0.0" },
    "provenance": {
      "type": "object", "additionalProperties": false,
      "required": ["source_file", "frame_index", "block_index_in_frame", "record_index_in_block", "pcap_ts_ns", "net", "block_span", "byte_span"],
      "properties": {
        "source_file": { "type": "string", "minLength": 1 },
        "frame_index": { "type": "integer", "minimum": 0 },
        "block_index_in_frame": { "type": ["integer", "null"], "minimum": 0 },
        "record_index_in_block": { "type": ["integer", "null"], "minimum": 0 },
        "pcap_ts_ns": { "type": "string", "pattern": "^-?[0-9]{1,19}$" },
        "net": { "oneOf": [ { "type": "null" }, { "$ref": "#/$defs/net" } ] },
        "block_span": { "$ref": "#/$defs/span" },
        "byte_span": { "$ref": "#/$defs/span" }
      }
    },
    "asterix": {
      "type": "object", "additionalProperties": false,
      "required": ["category", "edition", "ref_edition", "edition_confidence", "spec_source", "spec_rev", "sac", "sic", "tod_seconds", "tod_source", "items"],
      "properties": {
        "category": { "type": ["integer", "null"], "minimum": 0, "maximum": 255 },
        "edition": { "type": ["string", "null"], "pattern": "^[0-9]+\\.[0-9]+$" },
        "ref_edition": { "type": ["string", "null"], "pattern": "^[0-9]+\\.[0-9]+$" },
        "edition_confidence": { "type": ["number", "null"], "minimum": 0, "maximum": 1 },
        "spec_source": { "enum": ["asterix-specs", "custom-overlay", null] },
        "spec_rev": { "type": ["string", "null"] },
        "sac": { "type": ["integer", "null"], "minimum": 0, "maximum": 255 },
        "sic": { "type": ["integer", "null"], "minimum": 0, "maximum": 255 },
        "tod_seconds": { "type": ["number", "null"], "minimum": 0, "exclusiveMaximum": 86400 },
        "tod_source": { "enum": ["I073", "I071", "I077", null] },
        "items": { "type": "object", "propertyNames": { "pattern": "^(I[0-9]{3}|RE|SP)$" }, "additionalProperties": { "$ref": "#/$defs/node" } }
      }
    },
    "health": {
      "type": "object", "additionalProperties": false, "required": ["status", "faults"],
      "properties": {
        "status": { "enum": ["OK", "RECOVERED", "QUARANTINED"] },
        "faults": { "type": "array", "items": { "$ref": "#/$defs/fault" } }
      }
    },
    "raw_hex": { "type": ["string", "null"], "pattern": "^([0-9a-f]{2})*$" },
    "suppressed": {
      "type": "object", "additionalProperties": false, "required": ["recovered", "quarantined"],
      "properties": { "recovered": { "type": "integer", "minimum": 0 }, "quarantined": { "type": "integer", "minimum": 0 } }
    }
  },
  "$defs": {
    "span": { "type": ["object", "null"], "additionalProperties": false, "required": ["start", "length"],
              "properties": { "start": { "type": "integer", "minimum": 0 }, "length": { "type": "integer", "minimum": 0 } } },
    "net": { "type": "object", "additionalProperties": false, "required": ["src_ip", "dst_ip", "src_port", "dst_port", "protocol"],
             "properties": { "src_ip": { "type": "string" }, "dst_ip": { "type": "string" },
                             "src_port": { "type": "integer", "minimum": 0, "maximum": 65535 },
                             "dst_port": { "type": "integer", "minimum": 0, "maximum": 65535 },
                             "protocol": { "const": "UDP" } } },
    "leaf": { "type": "object", "additionalProperties": false, "required": ["raw"],
              "properties": { "raw": { "type": ["integer", "string"] }, "value": { "type": ["number", "string", "null"] },
                              "unit": { "type": "string" }, "label": { "type": "string" } } },
    "explicit": { "type": "object", "additionalProperties": false, "required": ["len", "raw_hex", "decoded", "decode_error", "overlay"],
                  "properties": { "len": { "type": "integer", "minimum": 1, "maximum": 255 },
                                  "raw_hex": { "type": "string", "pattern": "^([0-9a-f]{2})*$" },
                                  "decoded": { "oneOf": [ { "type": "null" }, { "$ref": "#/$defs/node" } ] },
                                  "decode_error": { "type": ["string", "null"] }, "overlay": { "type": ["string", "null"] } } },
    "node": { "anyOf": [ { "$ref": "#/$defs/leaf" }, { "$ref": "#/$defs/explicit" },
                         { "type": "array", "items": { "$ref": "#/$defs/node" } },
                         { "type": "object", "propertyNames": { "pattern": "^([A-Z0-9]+|_ext|_spare)$" },
                           "properties": { "_spare": { "type": "array", "items": { "type": ["integer", "string"] } } } } ] },
    "fault": { "type": "object", "additionalProperties": false, "required": ["code", "severity", "action_taken"],
               "properties": { "code": { "type": "string", "pattern": "^(ERR|WARN|INFO)_[A-Z0-9_]+$" },
                               "severity": { "enum": ["error", "warning", "info"] },
                               "item_path": { "type": ["string", "null"] },
                               "byte_offset_in_block": { "type": ["integer", "null"], "minimum": 0 },
                               "frame_offset": { "type": ["integer", "null"], "minimum": 0 },
                               "file_offset": { "type": ["integer", "null"], "minimum": 0 },
                               "declared_len": { "type": ["integer", "null"], "minimum": 0 },
                               "remaining_bytes": { "type": ["integer", "null"], "minimum": 0 },
                               "action_taken": { "enum": ["QUARANTINED_FRAME", "QUARANTINED_BLOCK", "QUARANTINED_RECORD_TAIL", "KEPT_RAW", "SKIPPED", "NONE"] },
                               "detail": { "type": ["string", "null"] } } }
  }
}
```

**Fault severity.** `Fault` does not store severity. Serialisation writes `severity` from `FaultCode::severity()` (prefix rule); deserialisation rejects a `severity` that contradicts `code`.

**Node encoding rules:**

| Node type | JSON form |
|---|---|
| Element | leaf `{raw, value, unit?, label?}`. `raw` is an integer up to 53 bits, otherwise a lowercase hex string (I021/250 BDS is 64 bits). |
| Group | object of subitem name to node; `_spare` only when a spare is non-zero: an array of the spares in field order, each an integer below 2^53, otherwise 16 lowercase hex digits |
| Extended | the same object, plus `_ext: <groups present>` |
| Repetitive | array of nodes |
| Explicit | `explicit` object |
| Compound | object of the subitems present |

`value` by content type:
- Table: the raw value, with `label` from the table.
- Quantity: raw × the exact rational LSB, as f64.
- String (ICAO 6-bit or octal): a string.
- Raw and BDS: `null`.
- Dependent content resolves its path against the same record. If the path is missing, the default content applies.

**Output files:**
- `faults.jsonl` has one envelope per `RECOVERED` or `QUARANTINED` record, block or frame, up to 64 of each status per frame. A frame over the cap gets one cap line (`WARN_FAULT_LINES_SUPPRESSED`) after its last envelope (addendum 8).
- Warnings on `OK` records are counted in `summary.json` only, so a file full of warnings does not produce gigabytes of output.
- `--envelopes <file>` writes every envelope. It is opt-in: at about 1.5 KB per record (estimate), 10M records would be about 15 GB.
- Info faults (`INFO_SKIPPED_CATEGORY`, `INFO_SKIPPED_LINKTYPE`) and `WARN_TRAILING_PADDING` produce no envelope; they are counted in `summary.json`.
- Envelopes are written to their files as they are made. No list of envelopes is kept for a frame, so memory does not grow with the records in a frame. A block's decoded records are held until the block ends, because a later failure turns earlier records RECOVERED (addendum 7).
- **Byte budgets (addendum 8).** `faults.jsonl` and `envelopes.ndjson` each stop at a byte budget, 1 GB by default (`--max-fault-bytes`, `--max-envelope-bytes`). A line is written only when it fits whole. A run that completes with a budget reached exits 4, and `run.json` (`faults_output`, `envelopes_output`) says which budget and at which frame. A full disk is an I/O error (exit 1) that names the output path; `.partial` files are kept until the next run.

### Flat columnar mapping (Parquet / Arrow)

- One row per envelope.
- Parquet is analysis-only. Re-encoding always starts from `raw_bytes` (the record's own bytes), never from the decoded Parquet columns.
- The column list is produced by `flat_columns(&RegisteredSpec) -> Vec<ColumnDef>` in `flat.rs`, so it follows the spec instead of being typed by hand. `flatten(&[ColumnDef], &Envelope) -> Result<Vec<FlatValue>, FlatError>` gives one dense row per envelope: cell `i` belongs to column `i`.

| Group | Columns (Arrow type) |
|---|---|
| Provenance | `envelope_version` utf8-dict; `source_file` utf8-dict; `frame_index` uint64; `block_index_in_frame` uint16?; `record_index_in_block` uint16?; `pcap_ts_ns` timestamp(ns, UTC); `src_ip`, `dst_ip` utf8-dict?; `src_port`, `dst_port` uint16?; `protocol` utf8-dict?; `block_start`, `block_length`, `byte_start`, `byte_length` uint32? |
| ASTERIX summary | `category` uint8?; `edition`, `ref_edition` utf8-dict?; `edition_confidence` float32?; `spec_source`, `spec_rev` utf8-dict?; `sac`, `sic` uint8?; `tod_seconds` float64?; `tod_source` utf8-dict? |
| Health | `status` utf8-dict; `fault_count` uint16; `first_fault_code` utf8-dict?; `faults_json` utf8 |
| Raw | `raw_bytes` binary (the bytes of byte_span) |
| Item leaves | `i021_<item>_<sub>[_<sub>…]`, lowercase, e.g. `i021_130_lat`, `i021_040_atp`, `i021_re_bps_bps`. Quantity → float64. Raw, Integer and Table → int64 (uint64 for unsigned values over 63 bits). String → utf8. All nullable. |
| Not flattened | Repetitive items become `i021_<item>_json` utf8 (`i021_110_tid_json`, `i021_250_json`). SP becomes `i021_sp_hex` utf8, or flattened with an `i021_sp_<overlayid>_` prefix when an overlay is active. |

Explicit items: every Explicit item (RE, SP, Plain) gets `<prefix>_hex` utf8 from its raw bytes (`i021_re_hex`, `i021_sp_hex`). RE also gets its REF leaves when the REF layout is attached. They are named `i<category>_re_` plus the REF path in lower case (`i021_re_bps_bps`, `i021_re_mes_sum_m5`).
Nullable (`?` in the table): a column is nullable when its envelope field can be null. Item leaves are all nullable. `faults_json` is not.
Rule for flattening: everything is flattened except Repetitive items. Column names must be unique, and every leaf outside a Repetitive item maps to exactly one column. Step 11 tests both.

### LLM-analysis safety design (applies to Work Order 3 and any LLM feature)

Threats and controls, each enforced in code outside the model:

1. **An LLM triggers live UDP output or mutation, putting false surveillance data on a real network.**
   - The LLM tool surface holds read-only queries only. No send, write or apply tool is ever registered. A test enumerates the tool registry and fails if anything other than read tools exists.
   - Live send needs a `LiveSendGrant`. Only the Tauri command handler creates one, after a native confirmation dialog in which the user types the destination. The grant lasts one session.
   - Default destination allow-list: `127.0.0.1` and `239.255.0.0/16`. Multicast TTL is 1. Broadcast and non-allow-listed hosts are rejected.
   - Live output has a rate cap and a visible banner while it runs.
   - Test marking is on by default: live-output records get I021/040 `SIM=1` and `TST=1`, re-encoded. It can be turned off only by explicit user action (item 8 in For Kool).
   - Work Order 1 contains no send code at all, which step 12 checks.
2. **Prompt injection from packet contents** (callsign I021/170, SP bytes, overlay titles, file names).
   - The LLM gets envelopes as delimited JSON data.
   - LLM output is parsed only as (a) prose with citations or (b) a proposed patch in the patch schema. A patch goes to a review queue that a human applies.
   - Instructions found in data are never executed.
3. **Made-up findings.** Every claim must cite `(source_file, frame_index, record_index_in_block)`. The app checks that each citation exists and shows "not enough evidence" otherwise.
4. **Data leaving the machine.**
   - LLM analysis is off by default. It shows which fields will be sent.
   - The key comes from the OS keychain or an environment variable, never the bundle.
   - The Tauri capability and CSP allow only the configured LLM host.
5. **Mutated files mistaken for real recordings.** Mutated output is named `*.mutated.pcap` and comes with a manifest listing the source SHA-256 and the applied patches.

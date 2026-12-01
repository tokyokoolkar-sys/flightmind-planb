# ADR-001 and Work Order 1 plan: FlightMind plan B core codec, quarantine cleaner, spec overlay format

The spec source is checked. `zoranbosnjak/asterix-specs` is BSD-3-Clause and has CAT021 edition 2.4 (dated 2015-06-15) and REF 1.4 as auto-generated JSON. Nothing below has been built or run; each step says what should happen and how to check it.

## Done means

Running `flightmind clean <input.pcap> --out <dir>` on any classic pcap or pcapng file up to 2 GB has these results:
- It finishes without a panic and with peak memory at or below 500 MB.
- It writes `clean.pcap` and `quarantine.pcap`. Together they hold every input frame exactly once. It also writes `faults.jsonl` with exact byte offsets for every fault.
- A bad block never changes how any later block or frame decodes.
- Every record marked `OK` has passed an encode-and-compare round trip.
- All 16 fault classes are handled as specified. The fault table below lists F1 to F14, and ADR-001-addendum-3 adds F15 and F16.
- No CAT021 item layout is written by hand. All of it comes from the pinned asterix-specs JSON or from a JSON overlay file.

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
- `spec/overlay.rs` holds the overlay loader and `SpecRegistry`.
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
pub enum Variation {
    Element { bit_size: u16, content: Rule<Content> },
    Group { fields: Vec<Field> },                      // Field::Spare(u16 bits) | Field::Item(ItemId)
    Extended { groups: Vec<Vec<Field>> },              // each group + 1 FX bit ≡ 0 mod 8 (loader checks)
    Repetitive { kind: RepKind, element: Box<Variation> }, // RepKind::Regular{byte_size: u8 (1..=2)} | Fx
    Explicit { kind: ExplicitKind },                   // ReservedExpansion | SpecialPurpose | Plain
    Compound { fspec: FspecKind, slots: Vec<Option<ItemId>> }, // FspecKind::Fx | Fixed{bytes}
}
pub enum Rule<T> { ContextFree(T), Dependent { path: Vec<Vec<String>>, cases: Vec<(Vec<i64>, T)>, default: T } }
pub enum Content { Raw, Table(Vec<(u64, String)>), String(StrKind), Integer{signed: bool}, Quantity{signed: bool, lsb: Rational, unit: String, constraints: Vec<Constraint>}, Bds }
```

**IR loader rules (`SpecError`, raised at startup and never at decode time):**
- Group, Compound and Explicit contents must be byte-aligned.
- Numeric elements may be at most 64 bits. Larger elements must be Raw or String content.
- `Dependent` is allowed only on content, never on a variation. CAT021 2.4 needs only content-level `Dependent`.
- Nesting is at most 32 levels deep.
- An unknown JSON tag is rejected with its path.

**Decoded value (internal type):**
- Each element stores its raw integer, not a scaled value. Non-zero spare bits are stored too. Together these make byte-exact re-encoding possible.
- Extended items store how many groups were present.
- Explicit items store their raw bytes plus `decoded: Option<Box<Value>>`.
- No FSPEC bytes are stored. A non-canonical FSPEC (last FSPEC byte has no presence bits) raises `WARN_NONCANONICAL_FX`.
- The encoder always writes the minimal FSPEC. A record carrying `WARN_NONCANONICAL_FX` is therefore checked semantically (`decode(encode(v)) == v`), not byte for byte.

**Output partition:**
- Every input frame goes to exactly one of `clean.pcap` or `quarantine.pcap`.
- A frame goes to `quarantine.pcap` if any block in it has a fault of severity `error`.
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
  - UDP length is greater than the captured bytes: `ERR_UDP_TRUNCATED`, frame quarantined.
  - IPv4 fragment: `ERR_IP_FRAGMENTED`, frame quarantined, no reassembly.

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
| no presence bits at all | `ERR_FSPEC_EMPTY`, or `WARN_TRAILING_PADDING` if the rest of the body is all zeros | fails, or ends cleanly in the padding case |
| last FSPEC byte has no presence bits (but not the only byte) | `WARN_NONCANONICAL_FX` | continues |

**Item rules (items decode in UAP order; every read is bounded by the end of `body`):**

| Condition | Fault | Record result |
|---|---|---|
| Element or Group too short | `ERR_ITEM_TRUNCATED` (`item_path`, need/have bits) | fails |
| Extended: bytes run out while FX = 1 | `ERR_EXTENDED_UNTERMINATED` | fails |
| Extended: FX = 1 on the last defined group | `ERR_EXTENDED_TOO_LONG` | fails |
| Repetitive (Regular): read REP; `REP × element_bits` (checked multiply) exceeds the remaining bits. This bound is checked before any allocation. | `ERR_REP_OVERRUN` (rep, element bits, remaining) | fails |
| Repetitive (Regular): REP = 0 | `WARN_REP_ZERO` | continues |
| Repetitive (FX): bytes run out while FX = 1 | `ERR_REP_FX_UNTERMINATED` | fails |
| Explicit: L = 0 | `ERR_EXPLICIT_LEN_ZERO` | fails |
| Explicit: L − 1 exceeds the remaining bytes | `ERR_EXPLICIT_OVERRUN` (this is the RE overrun) | fails |
| Explicit: L = 1 | `WARN_EXPLICIT_EMPTY` | continues |
| Explicit inner fault: content decoded only inside its own L − 1 byte window | `ERR_EXPLICIT_CONTENT_INVALID` (inner code and path in `detail`) or `ERR_EXPLICIT_UNDERFLOW` (bytes left over) | contained: raw bytes kept, `action_taken: KEPT_RAW`, record continues because L bounds it |
| a spare is non-zero | `WARN_SPARE_NONZERO` (value preserved) | continues |
| a scaled value is outside a spec constraint | `WARN_VALUE_OUT_OF_RANGE` | continues |

The explicit rows use L, the item's length octet. The length octet counts itself (from memory; checked in step 5 and step 14).

**Record status:**
- `OK`: the record decoded, it has no error-severity fault, its block parsed to exactly `len`, and the runtime check `encode(record) == bytes` passed. The comparison is semantic when the record carries `WARN_NONCANONICAL_FX`.
- `RECOVERED`: the record decoded and its boundaries are known, but either it holds a contained Explicit fault, or a later record in the same block failed. In the second case each earlier record gets `WARN_BLOCK_TAIL_FAILED`.
- `QUARANTINED`: the failing record plus the rest of its block, emitted as one envelope with `action_taken: QUARANTINED_RECORD_TAIL`. Items decoded before the fault are included for diagnosis and are never re-encoded. A failed round-trip check also lands here, as `ERR_ROUNDTRIP_MISMATCH`, which turns a codec bug into a visible fault.
- Block-level faults from state machine A produce one `QUARANTINED` envelope with `record_index_in_block: null`.

**Overlay lookup:** when SP (or RE) is reached, the decoder looks up an overlay by `(category, edition, kind, SAC/SIC from the already-decoded I010)`. I010 is FRN 1, so it decodes first. If no overlay matches, RE uses the built-in REF 1.4 and SP stays raw.

**File-level faults:**
- An unreadable header gives `ERR_PCAP_FILE_CORRUPT`.
- A record larger than the reader buffer (1 MiB) gives `ERR_PCAP_RECORD_TOO_LARGE`.
- In both cases the run stops reading, flushes, renames its outputs and exits with code 3. Classic pcap has no sync marker, so there is no reliable next packet to resume from.

### Fault classes for the acceptance gate

Each fixture is built from known-good CAT021 hex records. For F5 to F12, a good block follows the bad one in the same datagram, and a good frame follows the bad frame.

| # | Fixture | Expected result |
|---|---|---|
| F1 | snaplen cuts the UDP payload | `ERR_UDP_TRUNCATED`; next frame identical |
| F2 | good block followed by 2 stray bytes | block 0 records `OK`; `ERR_BLOCK_HEADER_TRUNCATED`; frame quarantined |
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
        "tag": { "enum": ["Expansion", "Variation", "Basic"] },
        "contents": { "type": "object", "$comment": "asterix-specs JSON; validated by the Rust loader" }
      }
    }
  }
}
```

**Loader rules (fail closed, at startup):**
- Pairing: `kind: sp` needs `Expansion` or `Variation`. `kind: re` needs `Expansion`. `kind: category` needs `Basic`.
- `target` must match a loaded spec, which in Work Order 1 means `21` / `"2.4"`.
- Two overlays with the same `(target, kind)` and overlapping `match` raise `ERR_OVERLAY_CONFLICT` and the run refuses to start. No `match` counts as global.
- An overlay with a `match` beats a global overlay, and a global overlay beats the built-in spec.
- Overlays cannot replace standard catalogue items.
- Directory handling: files matching `*.overlay.json` directly in `--overlay-dir`, no recursion, at most 1 MB each, sorted by name.
- IR limits apply: nesting at most 32 levels, numeric elements at most 64 bits, `RepetitiveRegular` byteSize at most 2.
- Envelopes from an overlay keep `spec_source: "asterix-specs"` and the built-in `spec_rev` (addendum 5, B4). The overlay label is in `items.<KEY>.overlay`.

### Canonical Record Envelope (`schemas/envelope-1.0.0.schema.json`)

Changes from the brief's example, each with its reason:
- **`pcap_ts_ns` is a decimal string.** About 1.8e18 is beyond 2^53, so a JavaScript number in the TypeScript UI would lose precision.
- **Both spans are added:** `block_span` and `byte_span`, each counted in captured-frame bytes, so 42 is the first UDP payload byte on Ethernet/IPv4.
- **Leaves keep their raw value.**
- **`edition_confidence` is a constant 1.0** with edition `"2.4"` assumed, not detected. Work Order 2 replaces it with the edition fingerprinter.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/tokyokoolkar-sys/flightmind-planb/schemas/envelope-1.0.0.schema.json",
  "title": "FlightMind Canonical Record Envelope 1.0.0",
  "type": "object", "additionalProperties": false,
  "required": ["envelope_version", "provenance", "asterix", "health", "raw_block_hex"],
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
        "edition_confidence": { "type": "number", "minimum": 0, "maximum": 1 },
        "spec_source": { "enum": ["asterix-specs", "custom-overlay"] },
        "spec_rev": { "type": "string" },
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
    "raw_block_hex": { "type": ["string", "null"], "pattern": "^([0-9a-f]{2})*$" }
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
    "explicit": { "type": "object", "additionalProperties": false, "required": ["len", "raw_hex", "decoded", "decode_error"],
                  "properties": { "len": { "type": "integer", "minimum": 1, "maximum": 255 },
                                  "raw_hex": { "type": "string", "pattern": "^([0-9a-f]{2})*$" },
                                  "decoded": { "oneOf": [ { "type": "null" }, { "$ref": "#/$defs/node" } ] },
                                  "decode_error": { "type": ["string", "null"] }, "overlay": { "type": ["string", "null"] } } },
    "node": { "anyOf": [ { "$ref": "#/$defs/leaf" }, { "$ref": "#/$defs/explicit" },
                         { "type": "array", "items": { "$ref": "#/$defs/node" } },
                         { "type": "object", "propertyNames": { "pattern": "^([A-Z0-9]+|_ext|_spare)$" } } ] },
    "fault": { "type": "object", "additionalProperties": false, "required": ["code", "severity", "action_taken"],
               "properties": { "code": { "type": "string", "pattern": "^(ERR|WARN|INFO)_[A-Z0-9_]+$" },
                               "severity": { "enum": ["error", "warning", "info"] },
                               "item_path": { "type": ["string", "null"] },
                               "byte_offset_in_block": { "type": ["integer", "null"], "minimum": 0 },
                               "frame_offset": { "type": ["integer", "null"], "minimum": 0 },
                               "declared_len": { "type": ["integer", "null"], "minimum": 0 },
                               "remaining_bytes": { "type": ["integer", "null"], "minimum": 0 },
                               "action_taken": { "enum": ["QUARANTINED_FRAME", "QUARANTINED_BLOCK", "QUARANTINED_RECORD_TAIL", "KEPT_RAW", "SKIPPED", "NONE"] },
                               "detail": { "type": ["string", "null"] } } }
  }
}
```

**Node encoding rules:**

| Node type | JSON form |
|---|---|
| Element | leaf `{raw, value, unit?, label?}`. `raw` is an integer up to 53 bits, otherwise a lowercase hex string (I021/250 BDS is 64 bits). |
| Group | object of subitem name to node; `_spare: [u64…]` only when a spare is non-zero |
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
- `faults.jsonl` has one envelope per `RECOVERED` or `QUARANTINED` record or block.
- Warnings on `OK` records are counted in `summary.json` only, so a file full of warnings does not produce gigabytes of output.
- `--envelopes <file>` writes every envelope. It is opt-in: at about 1.5 KB per record (estimate), 10M records would be about 15 GB.

### Flat columnar mapping (Parquet / Arrow)

- One row per envelope.
- Parquet is analysis-only. Re-encoding always starts from `raw_block` plus the record's byte span, never from Parquet columns.
- The column list is produced by `flat_columns(&RegisteredSpec) -> Vec<ColumnDef>` in `flat.rs`, so it follows the spec instead of being typed by hand. `flatten(&[ColumnDef], &Envelope) -> Result<Vec<FlatValue>, FlatError>` gives one dense row per envelope: cell `i` belongs to column `i`.

| Group | Columns (Arrow type) |
|---|---|
| Provenance | `envelope_version` utf8-dict; `source_file` utf8-dict; `frame_index` uint64; `block_index_in_frame` uint16?; `record_index_in_block` uint16?; `pcap_ts_ns` timestamp(ns, UTC); `src_ip`, `dst_ip` utf8-dict?; `src_port`, `dst_port` uint16?; `protocol` utf8-dict?; `block_start`, `block_length`, `byte_start`, `byte_length` uint32? |
| ASTERIX summary | `category` uint8?; `edition`, `ref_edition` utf8-dict?; `edition_confidence` float32?; `spec_source`, `spec_rev` utf8-dict?; `sac`, `sic` uint8?; `tod_seconds` float64?; `tod_source` utf8-dict? |
| Health | `status` utf8-dict; `fault_count` uint16; `first_fault_code` utf8-dict?; `faults_json` utf8 |
| Raw | `raw_block` binary? (not hex) |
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

## Plan

All paths are relative to `E:\ataspace\playground\flightmind-planb`. A "pass" means the stated output, copied verbatim into the step report.

**1. Toolchain and workspace scaffold**
- Files: `Cargo.toml` (workspace), `rust-toolchain.toml`, `crates/flightmind-core/Cargo.toml`, `crates/flightmind-core/src/lib.rs`, `crates/flightmind-core/src/bin/flightmind.rs`, `LICENSE` (Apache-2.0 full text), `deny.toml`, `.gitignore` (`target/`, `out/`).
- Change:
  - Edition 2021, with `rust-toolchain.toml` pinned to the installed stable version.
  - `lib.rs` carries the lint block from the ADR.
  - Feature `cli = ["dep:clap"]`, with the bin set to `required-features = ["cli"]`.
  - Dependencies, pending Kool's approval in item 4: `serde` (derive), `serde_json`, `thiserror`, `sha2`, `pcap-parser = "0.17.0"`, `etherparse = "0.21.1"`, optional `clap` (derive). Dev: `proptest`, `jsonschema`.
  - `deny.toml` allows MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib and denies GPL/AGPL/LGPL.
- Check: `cargo --version; cargo build --workspace --all-features; cargo clippy --workspace --all-targets --all-features -- -D warnings; cargo deny check licenses`. Pass: all exit 0, and cargo-deny prints `licenses ok`. If `cargo` is missing, stop and report (Toolchain Status does not list Rust).
- Independent: yes.

**2. Vendor the spec files**
- Files: `crates/flightmind-core/specs/asterix-specs/cat021-2.4.json`, `ref021-1.4.json`, `LICENSE`, `SOURCE.md`; `THIRD_PARTY_NOTICES.md`.
- Change:
  - Download the two `definition.json` URLs above and the raw LICENSE from `https://raw.githubusercontent.com/zoranbosnjak/asterix-specs/master/LICENSE`.
  - Fetch `https://zoranbosnjak.github.io/asterix-specs/gitrev.txt` at the same time.
  - `SOURCE.md` records the URLs, the gitrev, the download date and the SHA-256 of each file.
  - If gitrev is no longer `5cf64b6…`, record the new value and note it in the report. Do not hunt for the old one.
  - Copy the BSD-3 text into `THIRD_PARTY_NOTICES.md`.
- Check: `Get-FileHash crates/flightmind-core/specs/asterix-specs/*.json -Algorithm SHA256` matches `SOURCE.md`, and `python -c "import json;d=json.load(open('crates/flightmind-core/specs/asterix-specs/cat021-2.4.json'));c=d['contents'];print(c['category'],c['edition'])"` prints `21 {'major': 2, 'minor': 4}`.
- Independent: yes.

**3. Write ADR-001 into the repo**
- Files: `docs/adr/ADR-001-core-codec.md`.
- Change: copy the Design section above verbatim.
- Check: `Test-Path docs/adr/ADR-001-core-codec.md` prints `True`.
- Independent: yes.

**4. Bit reader and writer**
- Files: `crates/flightmind-core/src/bits.rs`, `lib.rs` (`pub mod bits;`).
- Change:
  - `BitReader<'a>::{new(&'a [u8]), bit_pos(), remaining_bits(), read_bits(n: u32) -> Result<u64, BitError>, read_u8(), read_bytes(n) -> Result<&'a [u8], BitError>, sub_reader(n_bytes) -> Result<BitReader<'a>, BitError>}`.
  - `BitError::{Short{need_bits, have_bits}, Misaligned{bit_pos}, BadWidth{n}}`. `n` must be in 1..=64.
  - On any error the position is unchanged.
  - `BitWriter::{new(), write_bits(value, n) -> Result<(), BitError::ValueTooWide{..}>, write_bytes(&[u8]), into_bytes() -> Result<Vec<u8>, BitError>}`.
  - `pub const FX_BIT: u8 = 0x01;` lives here only.
- Check: `cargo test -p flightmind-core --lib bits` passes. Required tests:
  - read across byte boundaries;
  - reading at the end returns `Short` and leaves the position unchanged;
  - `n = 0` and `n = 65` return `BadWidth`;
  - `sub_reader` past the end returns `Short`;
  - a proptest that `write_bits` then `read_bits` gives back the input for random widths.
- Independent: yes (after 1).

**5. Fault types**
- Files: `crates/flightmind-core/src/fault.rs`, `lib.rs`.
- Change:
  - `FaultCode` enum with every code named in the ADR, serialised `SCREAMING_SNAKE_CASE`.
  - `FaultCode::severity()` is derived from the prefix (`Err*` → error, `Warn*` → warning, `Info*` → info).
  - `Action` enum serialised as in the schema.
  - `Fault { code, item_path: Option<String>, byte_offset_in_block: Option<u32>, frame_offset: Option<u32>, declared_len: Option<u32>, remaining_bytes: Option<u32>, action_taken: Action, detail: Option<String> }`.
- Check: `cargo test -p flightmind-core --lib fault` passes. A test asserts `serde_json::to_string(&FaultCode::ErrLenOverrun)` equals `"\"ERR_LEN_OVERRUN\""`, and that every variant's severity matches its prefix.
- Independent: yes (after 1).

**6. Spec IR and asterix-specs loader**
- Files: `src/spec/mod.rs`, `src/spec/ir.rs`, `src/spec/asterix_specs.rs`, `src/spec/builtin.rs`.
- Change:
  - The IR as in the ADR, with `SpecError` carrying the JSON path.
  - Serde structs mirror the JSON `tag` / `contents` shape. Map each tag seen in the vendored files. Tags I saw: `Element`, `Group`, `Item`, `Spare`, `Repetitive`, `RepetitiveRegular`, `Explicit`, `ReservedExpansion`, `SpecialPurpose`, `Compound`, `ContextFree`, `Dependent`, `ContentRaw`, `ContentTable`, `ContentQuantity`, `ContentBds`, `BdsWithAddress`, `NumInt`, `NumDiv`, `UapItem`.
  - Find the remaining tags (for Extended, string, integer, power, Fx repetitive, and the unused UAP slot) by reading the file. Any tag the loader does not know is a `SpecError`, not a guess.
  - `builtin.rs` uses `include_str!` and checks the SHA-256 against `SOURCE.md` values written as consts.
  - `SpecRegistry::builtin() -> Result<SpecRegistry, SpecError>` loads CAT021 2.4 with REF 1.4 attached to `RE`.
- Check: `cargo test -p flightmind-core --lib spec` passes, with tests asserting:
  - 44 catalogue items;
  - 49 UAP slots, of which 42 are items, 5 are unused, and the last two are `RE` and `SP`;
  - REF 1.4 has `Fixed{bytes: 1}` and 8 items;
  - item `150` subitem `AS` is `Dependent` with path `[["150","IM"]]`;
  - item `250` is `Regular{byte_size: 1}` with a 64-bit element;
  - the embedded SHA-256 matches;
  - an Extended group that is not byte-aligned, in a hand-written test JSON, gives `SpecError`.
- Independent: no (needs 1 and 2).

**7. Decoder: value model and `decode_record`**
- Files: `src/codec/mod.rs`, `src/codec/value.rs`, `src/codec/decode.rs`.
- Change:
  - `Value` and `Record` as in the ADR.
  - `pub fn decode_record(spec: &CategorySpec, ctx: &DecodeCtx, body: &[u8], start: usize) -> Result<(Record, usize), RecordFault>`, where `RecordFault { fault: Fault, partial: Record }`.
  - Implement every FSPEC and item rule in state machine B, with the exact codes and offsets (`byte_offset_in_block` = `3 + start + local offset`).
  - Explicit L counts itself.
  - RE content decodes with the REF IR inside its own window. Inner faults are contained as specified.
  - `DecodeCtx` carries the overlay lookup. In this step it is always "no overlays".
- Check: `cargo test -p flightmind-core --lib codec::decode` passes. Required tests:
  - A hand-built CAT021 record with I010, I040 (one extension), I130, I080, I170 and RE (BPS only). Its expected values are worked out in the test comments from the spec text, not from the decoder.
  - One test per fault row in state machine B.
  - A REP = 255 case that does not allocate before the bound check (assert the error, no OOM).
- Independent: no (needs 4, 5, 6).

**8. Encoder and round-trip properties**
- Files: `src/codec/encode.rs`, `tests/roundtrip.rs`.
- Change:
  - `encode_record(spec, &Record) -> Result<Vec<u8>, EncodeError>`. It writes the minimal FSPEC, preserved spares, the stored extension count, REP, and Explicit as `L = 1 + content length` (from `decoded` if Some, else `raw`).
  - `EncodeError::{ValueTooWide{path, bits}, ExplicitTooLong{path, len}, BlockTooLong{len}}`.
  - `encode_block(cat: u8, records: &[Vec<u8>]) -> Result<Vec<u8>, EncodeError>`, where a block over 65535 bytes is an error.
  - A proptest value generator walks the IR: random present items, random raw values within each bit width, extension counts, REP 0 to 4, RE decoded.
- Check: `cargo test -p flightmind-core --test roundtrip` passes, with `PROPTEST_CASES=10000` set in the test config:
  - `decode(encode(v)) == v`;
  - `encode(decode(encode(v))) == encode(v)`;
  - for the step 7 hand-built record, `encode(decode(x)) == x` byte for byte.
- Independent: no (needs 7).

**9. Block splitter (state machine A)**
- Files: `src/block.rs` (splitter part).
- Change: `pub fn split_datagram(payload: &[u8]) -> Vec<SplitItem<'_>>`, where `SplitItem::{Block{offset: u32, cat: u8, bytes: &[u8]}, Padding{offset, len}, Fault{fault: Fault, offset, len}}`. Exactly the table in state machine A, using checked arithmetic. The registry check for unknown categories happens in step 10.
- Check: `cargo test -p flightmind-core --lib block::split` passes. Required tests:
  - one test per row of the table;
  - a proptest that the items' spans tile `payload` exactly, with no gaps or overlaps;
  - 100,000 random byte strings (0 to 2,048 bytes) never panic.
- Independent: no (needs 5).

**10. Block decode, statuses and runtime round-trip check**
- Files: `src/block.rs` (decode part).
- Change:
  - `pub fn decode_block(registry: &SpecRegistry, cat: u8, bytes: &[u8]) -> BlockOutcome`, where `BlockOutcome::{Skipped(Fault), Decoded{records: Vec<RecordOutcome>}}` and `RecordOutcome { status, record: Record, faults: Vec<Fault>, span: (u32, u32) }`.
  - Record loop and status rules as in state machine B, including `WARN_BLOCK_TAIL_FAILED`.
  - For each candidate `OK` record, `encode_record` is compared with its input bytes (semantically when `WARN_NONCANONICAL_FX` is set). A mismatch gives `ERR_ROUNDTRIP_MISMATCH` and status `QUARANTINED`.
- Check: `cargo test -p flightmind-core --lib block::decode` passes, covering F13, F12 (next record `OK`) and an unknown category (`INFO_SKIPPED_CATEGORY`).
- Independent: no (needs 8 and 9).

**11. Frame layer and pcap writer**
- Files: `src/frame.rs`, `src/sink/mod.rs`, `src/sink/pcap_out.rs`.
- Change:
  - Reading: `pcap_parser::create_reader(1 << 20, file)`. `Incomplete` calls `refill`, `Eof` stops, and any other error becomes `ERR_PCAP_FILE_CORRUPT` or `ERR_PCAP_RECORD_TOO_LARGE` with the file offset.
  - Link types: Ethernet (1) uses `SlicedPacket::from_ethernet`; Linux SLL (113) uses `from_linux_sll`; raw IP (101, 228, 229) uses `from_ip`. Others become passthrough with `INFO_SKIPPED_LINKTYPE`.
  - `udp_of(&Frame) -> FrameOutcome::{Udp(UdpDatagram), Passthrough, Fault(Fault)}`.
  - The payload is bounded by the UDP length field. A UDP length beyond the captured bytes gives `ERR_UDP_TRUNCATED`. IPv4 MF set or fragment offset > 0 gives `ERR_IP_FRAGMENTED`.
  - `PcapOut` writes a classic pcap global header copied from the input (or the nanosecond magic `0xA1B23C4D` for pcapng input) and record headers in the input's byte order.
  - Files open with `create_new(true)` as `<name>.partial`. `finish()` renames them to the final names.
- Check: `cargo test -p flightmind-core --lib frame` passes. Required tests:
  - a 60-byte padded Ethernet frame with a 10-byte ASTERIX payload yields a 10-byte payload;
  - a truncated UDP case;
  - a VLAN-tagged frame;
  - writing then re-reading 3 frames gives identical bytes and timestamps.
  
  Also confirm whether pcap-parser exposes the raw legacy header fields used here. If it does not, stop and report.
- Independent: no (needs 5).

**12. Overlay loader and registry**
- Files: `src/spec/overlay.rs`, `schemas/overlay-1.0.0.schema.json`, `overlays/examples/example-sp.overlay.json`, `tests/overlay.rs`.
- Change:
  - Schema file as above. `Overlay` serde struct with `deny_unknown_fields`.
  - `SpecRegistry::with_overlay_dir(path) -> Result<SpecRegistry, OverlayError>` follows the loader rules above.
  - `DecodeCtx` lookup by `(cat, edition, kind, sac, sic)`.
  - SP decodes under the overlay inside its Explicit window, with the same containment as RE.
  - The example overlay: SP as an `Expansion` with `fspecByteSize 1` and one 16-bit Raw item, matched to SAC/SIC `[0, 0]`.
- Check: `cargo test -p flightmind-core --test overlay` passes. Required tests:
  - the example validates against the schema (dev-dependency `jsonschema`);
  - an SP record with SAC/SIC 0/0 decodes under the overlay, and 1/1 stays raw;
  - two conflicting overlays give `ERR_OVERLAY_CONFLICT`;
  - `kind: category` gives `KindNotEnabled`;
  - a 2 MB file is rejected;
  - nesting deeper than 32 is rejected.
- Independent: no (needs 7).

**13. Envelope types, JSON conversion and schema test**
- Files: `src/envelope.rs`, `src/summary.rs`, `schemas/envelope-1.0.0.schema.json`, `tests/envelope_schema.rs`.
- Change:
  - Serde structs matching the schema, built by `Envelope::from_record(...)`, `Envelope::from_block_fault(...)` and `Envelope::from_frame_fault(...)`.
  - `pcap_ts_ns` is serialised as a string. Item JSON follows the node encoding rules.
  - `summary.rs` extracts SAC/SIC and ToD (`I073`, then `I071`, then `I077`).
- Check: `cargo test -p flightmind-core --test envelope_schema` passes. Envelopes for the step 7 record, an F12 record, an F4 block fault and an F1 frame fault all validate against the schema file. `pcap_ts_ns` `"1796058000123456789"` survives a parse-and-serialise round trip.
- Independent: no (needs 7 and 11).

**14. Flat column mapping**
- Files: `src/flat.rs`, `docs/flat-columns-cat021-2.4.md`, `tests/flat.rs`.
- Change:
  - `flat_columns(&RegisteredSpec) -> Vec<ColumnDef{name, arrow_type, nullable, source_path, source}>` and `flatten(&[ColumnDef], &Envelope) -> Result<Vec<FlatValue>, FlatError>`, per the mapping table.
  - A test writes the Markdown table into the doc file so the doc cannot drift.
- Check: `cargo test -p flightmind-core --test flat` passes. Required tests:
  - column names are unique;
  - every non-repetitive leaf path in CAT021 2.4 plus REF 1.4 maps to exactly one column;
  - `i021_130_lat` exists as float64;
  - `i021_250_json` exists;
  - running the test twice leaves the doc file unchanged (`git diff --exit-code docs/flat-columns-cat021-2.4.md`).
- Independent: no (needs 6 and 13).

**15. Pipeline and CLI**
- Files: `src/clean.rs`, `src/sink/faults.rs`, `src/sink/envelopes.rs`, `src/bin/flightmind.rs`.
- Change:
  - `run_clean(input: &Path, out_dir: &Path, opts: CleanOptions) -> Result<Summary, PipelineError>`.
  - CLI: `flightmind clean <INPUT> --out <DIR> [--overlay-dir <DIR>] [--envelopes <FILE>]`, `flightmind decode <INPUT> --ndjson <FILE>` (all envelopes) and `flightmind spec check` (loads the registry and prints the gitrev and overlays).
  - Refuse to start if an output exists, if an output path equals the input, or if the input is missing. These exit with code 2 and a plain message.
  - Write `.partial` files and rename them only on success. On Ctrl-C the `.partial` files stay as they are.
  - `summary.json` holds frames in, clean, quarantined, passthrough; records by status; faults by code; spec rev; overlays; duration in ms.
  - Exit codes: 0 completed (with or without faults), 2 usage or config error, 3 stopped on a file-level fault.
- Check: `cargo run --release --features cli -- clean crates/flightmind-core/tests/data/mini.pcap --out out/mini` exits 0, and `summary.json` frames_in equals clean + quarantined. `mini.pcap` is 3 frames, built by the step 16 fixture builder; until then, write it from the step 7 hex. Running the same command again exits 2. Then:
  
  `Get-ChildItem -Recurse crates -Filter *.rs | Select-String -Pattern 'unsafe \{|unsafe fn|unsafe impl|UdpSocket|send_to'`
  
  must print nothing. And:
  
  `Select-String -Path crates/flightmind-core/src/codec/*.rs,crates/flightmind-core/src/block.rs -Pattern '0x[0-9A-Fa-f]{2}|"(010|040|130|131|080|170)"'`
  
  must print nothing. That second check proves there are no hard-coded bit masks or item layouts.
- Independent: no (needs 10, 11, 12, 13).

**16. Fault-injection suite**
- Files: `tests/support/fixtures.rs`, `tests/fault_classes.rs`.
- Change:
  - The builder makes classic pcap files with Ethernet/IPv4/UDP frames (correct IP checksum) around CAT021 hex blocks.
  - One fixture per F1 to F14, each with the neighbour-block and next-frame layout described above the fault table.
  - The asserts run through `run_clean` into a temp dir and check:
    - the expected codes and offsets;
    - neighbour-block and next-frame envelopes equal the ones from decoding them standalone;
    - frame partition counts;
    - `size(clean) + size(quarantine) == size(input) + 24`.
- Check: `cargo test -p flightmind-core --test fault_classes` shows at least 14 tests and `test result: ok`.
- Independent: no (needs 15).

**17. Real data and differential oracle**
- Files: `tools/oracle/README.md`, `tools/oracle/compare.py`, `tests/real_sample.rs` (marked `#[ignore]`, reads `FLIGHTMIND_SAMPLE_PCAP`).
- Change:
  - **(a) Real sample.** `run_clean` on `E:\ataspace\playground\PCAP\01\ADSB_COMSOFT_20261001-00.pcap`. Report counts by status and by fault code. Expected: 1,017,761 records, all `OK`, and `clean.pcap` with the same SHA-256 as the input. The KiroBrain note says the Croatia decoder reported no errors on this file. Any record that is not `OK` must be explained using the oracle.
  - **(b) Oracle, ast-tool-py** (same spec source, so it catches codec bugs). Install it in a fresh venv. Run `ast-tool-py random | head` for 10,000 records and `ast-tool-py decode` on the same input. First run `ast-tool-py --help` and `ast-tool-py decode --help` and copy their output into the README. `compare.py` matches by record order and compares present items and every element's raw integer.
  - **(c) Oracle, Croatia decoder** (independent XML spec, GPL, run out of process only). Run `./asterix.exe -P -jh -f <500-packet sample>` from `asterix-decoder\install`. Compare the fields both decoders output.
  - If either tool cannot output raw element values in a form `compare.py` can read, stop and report. Do not write a heuristic matcher.
- Check: `$env:FLIGHTMIND_SAMPLE_PCAP='E:\ataspace\playground\PCAP\01\ADSB_COMSOFT_20261001-00.pcap'; cargo test --release -p flightmind-core --test real_sample -- --ignored` passes, and `python tools/oracle/compare.py ...` prints `mismatches: 0` for (b) and (c).
- Independent: no (needs 15).

**18. Performance and memory**
- Files: `crates/flightmind-core/examples/concat_pcap.rs` (joins classic pcaps that share a header; dev-only).
- Change: none to the core unless a threshold fails. If one fails, stop and report the numbers.
- Check:
  - `Measure-Command { cargo run --release --features cli -- clean E:\ataspace\playground\PCAP\01\ADSB_COMSOFT_20261001-00.pcap --out out/h00 }` takes 30 s or less. This threshold is an estimate; report the real number.
  - Build a file of at least 2 GB with `cargo run --release --example concat_pcap -- out/big.pcap <15 hour files of day 01>`. Then run:
    
    `$p = Start-Process -FilePath target\release\flightmind.exe -ArgumentList 'clean','out\big.pcap','--out','out\big' -PassThru; $p.WaitForExit(); $p.PeakWorkingSet64`
    
    It should print 524288000 (500 MB) or less, and the run should exit 0.
  - If `PeakWorkingSet64` reads 0 after exit, poll `$p.PeakWorkingSet64` every second while the process runs and report the maximum.
- Independent: no (needs 15).

**19. Parquet writer (only if Kool says yes to item 3)**
- Files: `src/sink/parquet.rs`.
- Change: `--parquet <FILE>` writes row groups of 65,536 rows using `flat_columns`. Adds the `arrow` and `parquet` crates.
- Check: `python -c "import duckdb;print(duckdb.sql(\"select status,count(*) from 'out/h00/records.parquet' group by 1\"))"` matches the counts in `summary.json`, and peak memory from step 18 stays at or below 500 MB.
- Independent: no (needs 14, 15, 18).

### Dependency order and parallel waves

| Wave | Steps that can run in parallel |
|---|---|
| A | 1, 2, 3 |
| B | 4, 5, 6 (6 needs 1 and 2) |
| C | 7 (needs 4, 5, 6), 9 (needs 5), 11 (needs 5) |
| D | 8, 12, 13 (each needs 7; 13 also needs 11) |
| E | 10 (needs 8 and 9), 14 (needs 6 and 13) |
| F | 15 (needs 10, 11, 12, 13) |
| G | 16, 17, 18 (each needs 15) |
| H | 19 (only if approved) |

## Quality bar

- `cargo fmt --all -- --check` exits 0.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` exits 0, with the `lib.rs` lint block present (no unsafe, no indexing or slicing, no unwrap, expect or panic, no unchecked arithmetic).
- `cargo test --workspace --all-features` gives `test result: ok`, including:
  - round-trip proptests at 10,000 cases;
  - 100,000 random-bytes cases with no panic;
  - all 14 fault-class tests;
  - both schema-validation tests;
  - the overlay tests;
  - the flat-mapping test.
- `cargo deny check licenses` gives `licenses ok`, with no GPL in the dependency tree.
- The step 15 `Select-String` checks print nothing.
- Real-data run (step 17a): the counts are reported, and every non-`OK` record is explained.
- Oracle (step 17b and 17c): `mismatches: 0`.
- Performance (step 18): one hour file in 30 s or less, and the 2 GB file at 500 MB peak working set or less. Report real numbers either way.

## Not doing

- The Tauri shell and the TypeScript UI.
- Edition fingerprinting (Work Order 2). Edition is assumed to be 2.4 and `edition_confidence` is fixed at 1.0.
- Rewriting a frame so `clean.pcap` keeps only its good blocks, and IP/UDP checksum rewriting (Work Order 3).
- Live UDP output, the mutator and the restamper. Their safety design is above; nothing is built.
- IP fragment reassembly and UDP checksum validation.
- Resync after a corrupt `LEN` or inside a block.
- Bit-span offsets for click-to-highlight. These are internal additions in Work Order 2 and do not change envelope 1.0.0.
- Categories other than 021 and editions other than 2.4.
- YAML overlays.
- Parallel decoding.
- Deduplicating repeated packets or reordering out-of-order timestamps.
- CI publishing. `tauri-action` is not verified, as you noted.

## For Kool

1. **What `clean.pcap` holds for a frame with one bad block among good ones.**
   - (a) The whole frame goes to quarantine, and its good records are still emitted as `OK` envelopes.
   - (b) The frame is rewritten without the bad block, with IP/UDP lengths and checksums recomputed.
   - Pick: (a) now, (b) in Work Order 3, where the checksum code lives. The real hour file has one block per packet, so this only matters for multi-block senders.
2. **Frames that are not CAT021** (non-UDP, other link types, CAT023 and other categories).
   - (a) Pass through to `clean.pcap` and count them.
   - (b) Quarantine them.
   - (c) Drop them.
   - Pick: (a). Clean then means "nothing broken removed", and clean plus quarantine still add up to the whole input.
3. **Parquet writer.**
   - (a) In Work Order 1 (step 19, adds the `arrow` and `parquet` crates).
   - (b) In Work Order 2, alongside the storage choice.
   - Pick: (b). Work Order 1 still ships the column mapping and its test.
4. **New dependencies:**
   - Libraries: `serde`, `serde_json`, `thiserror`, `sha2`, `pcap-parser 0.17.0`, `etherparse 0.21.1`, `clap`.
   - Dev-only: `proptest`, `jsonschema`.
   - Tool: `cargo-deny`.
   - Pick: approve all. `pcap-file` is no longer needed.
5. **Real-data fixture.**
   - (a) Keep recordings outside the repo and point tests at them with `FLIGHTMIND_SAMPLE_PCAP`.
   - (b) Commit a 500-packet sample to planb.
   - Pick: (a). The planb repo may be public, and the data is yours.
6. **Overlay file format.**
   - (a) JSON only.
   - (b) JSON and YAML.
   - Pick: (a). It is one parser and it is the same shape as asterix-specs.
7. **Priority order for planb.**
   - (a) Correctness, then the RAM ceiling, then simplicity, then speed.
   - (b) FlightMind's latency first.
   - Pick: (a). Under (b) I would add parallel frame decoding after step 18.
8. **Live-output test marking (Work Order 3).**
   - (a) SIM=1 and TST=1 on by default, removable only by explicit user action.
   - (b) Off by default.
   - Pick: (a).
9. **Notes hub.** planb has no notes. Should Haiku create `docs/index.md` with links to the brief, ADR-001 and the spec `SOURCE.md`? Pick: yes.

## Not verified

- **Brief issue and bug numbers:** `CroatiaControlLtd/asterix` #252, #241, #184, #230, #225, #82, #239, #147, #83, #185, #199, #198, #222, #201, #197, #249, #194, #187, and Wireshark #12267, #17226, #18789. None were opened. The design relies on none of them; they are motivation only.
- **asterix-tool (`ast-tool-py`):** its license (the brief says BSD-3; I did not open its LICENSE), its CLI flags, its input and output formats, and whether `random` can emit CAT021 2.4 records. Step 17 checks these.
- **Explicit length octet counts itself.** This is from memory, not from the EUROCONTROL text. Steps 7 and 17b check it.
- **JSON tag names I did not see:** Extended, Fx repetitive, string and integer content, power numbers, unused UAP slots. I also did not see the top-level `tag` of both files (I saw only `contents`). Step 6 reads them from the file.
- **The github.io JSON is the latest build, not a pinned commit.** Gitrev `5cf64b6…` was current when I fetched it.
- **pcap-parser details:** how it handles a record larger than its buffer, and whether it exposes the legacy header fields needed for byte-exact copies. Step 11 checks this.
- **etherparse bounds the UDP payload by the UDP length field and ignores Ethernet padding.** Step 11 tests this.
- **Clippy lint names** (`indexing_slicing`, `arithmetic_side_effects`): from memory. Step 1 shows them working or not.
- **Licenses** of `serde`, `serde_json`, `thiserror`, `sha2`, `clap`, `proptest`, `jsonschema`, `arrow`, `parquet`: from memory. Step 1's `cargo deny` checks them.
- **`tauri-action`:** not verified, as instructed.
- **Rust is installed on this machine:** unknown. Toolchain Status does not list it.
- **Thresholds and sizes:** 30 s per hour file, about 1.5 KB per envelope, and peak memory well under 500 MB are all estimates until step 18 runs.
- **Whether the real recordings contain RE, SP, multi-record blocks or non-canonical FSPECs:** unknown. Hour 00 of 2026-10-01 has one record per block, per KiroBrain `PCAP Recordings.md`.
- **The ICAO 6-bit character table and the reading of CAT021 2.4 UAP slots 43 to 47 as unused:** the slots come from the fetched `.ast`. The character table is from memory.
- **PowerShell `PeakWorkingSet64` still readable after the process exits:** from memory. Step 18 gives a fallback.
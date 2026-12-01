# ADR-001 addendum 6: flat column mapping (step 14)
Superseded in part by addendum 7: column raw_block is now raw_bytes

Source: Opus-Architect answer to the lead, 2026-12-01, to four points that blocked step 14. Condensed copy of the normative rules.

Kool to confirm (defaults in use):
1. I021/150 AS: one column `i021_150_as` (NM/s when `i021_150_im` is 0, Mach when 1). Not two columns.
2. `i021_re_hex` is always present, even when the spec has no REF layout.

## Coverage

The 42 unmapped leaves are I021/150/AS (1) and the REF 1.4 leaves (41). 162 existing columns + `i021_150_as` + `i021_re_hex` + 41 RE leaves = 205 columns.

## P1: I021/150 AS (Dependent element)

- Column `i021_150_as`, float64, nullable. Source `asterix.items.I150.AS.value`.
- Fill: the leaf `value`. Null when the item is absent, and null when the default Raw case applies (not reachable with this spec: IM is 1 bit and both values have a case).
- Raw value: no column, like every other Quantity leaf. It stays in the envelope (`I150.AS.raw`).
- General rule for any Dependent element: collect the contents of every case plus the default and drop the Raw ones. If none remain, use `leaf_type(Raw)`. If every remaining content gives the same `Some((type, field))` from `leaf_type`, use it. Otherwise use `(unsigned_type(bit_size), LeafField::Raw)`.

## P2: REF 1.4 (RE)

- Signature: `pub fn flat_columns(spec: &RegisteredSpec) -> Vec<ColumnDef>`.
- Every Explicit item (RE, SP, Plain) always gets `<prefix>_hex`, utf8, from `raw_hex`. So `i021_re_hex` and `i021_sp_hex`.
- RE also gets its REF leaf columns, only when `spec.re` is Some. REF is used at the top level only; inner calls get None.
- Prefix: `i{category:03}_re_` + the REF path in lower case, e.g. `i021_re_bps_bps`, `i021_re_mes_sum_m5`. The `i021_` prefix comes from `spec.spec.category` via `format!("i{:03}_", ..)`.
- Source path: `asterix.items.RE.decoded.<KEY>...<.value|.raw>`.
- Column order: slot order, depth first. RE hex and RE leaves sit at FRN 48, before `i021_sp_hex`.

## P3: flatten returns one dense row

- `pub fn flatten(columns: &[ColumnDef], envelope: &Envelope) -> Result<Vec<FlatValue>, FlatError>`.
- On Ok: `len == columns.len()`, and cell i belongs to columns[i].

## P4: nullable flags

Use the flags derived from the envelope (the ADR table predates addendum 4).
- Nullable (15): src_ip, dst_ip, src_port, dst_port, protocol, block_start, block_length, byte_start, byte_length, edition, ref_edition, edition_confidence, spec_source, spec_rev, raw_block.
- Not nullable: faults_json (health.faults is always an array).
- A null in a non-nullable column is a bug, returned as FlatError (no FaultCode).

## Step 14 types

```rust
pub struct ColumnDef { pub name: String, pub arrow_type: ColumnType, pub nullable: bool, pub source_path: String, pub source: ColumnSource }
pub enum ColumnSource { Fixed(FixedColumn), Leaf { steps: Vec<Step>, field: LeafField }, Json { steps: Vec<Step> }, Hex { steps: Vec<Step> } }
pub enum Step { Key(String), Decoded }      // Decoded: enter an explicit's "decoded"
pub enum LeafField { Raw, Value }
pub enum FixedColumn { EnvelopeVersion, SourceFile, FrameIndex, BlockIndexInFrame, RecordIndexInBlock, PcapTsNs, SrcIp, DstIp, SrcPort, DstPort, Protocol, BlockStart, BlockLength, ByteStart, ByteLength, Category, Edition, RefEdition, EditionConfidence, SpecSource, SpecRev, Sac, Sic, TodSeconds, TodSource, Status, FaultCount, FirstFaultCode, FaultsJson, RawBlock }

pub enum FlatValue { Null, Int(i64), UInt(u64), Float(f64), Str(String), Bytes(Vec<u8>), TimestampNs(i64) }
impl FlatValue { pub fn fits(&self, ty: ColumnType) -> bool }   // Null fits all; Int-Int64; UInt-Uint8/16/32/64; Float-Float32/64; Str-Utf8/Utf8Dict; Bytes-Binary; TimestampNs-TimestampNsUtc
#[derive(Debug, Clone, PartialEq, thiserror::Error)] #[error("column {column}: {detail}")]
pub struct FlatError { pub column: String, pub detail: String }
```

Fixed columns:
- Option None gives Null. pcap_ts_ns: parse i64 (failure is FlatError). raw_block: hex-decode raw_block_hex (bad hex is FlatError). faults_json: serde_json::to_string of health.faults.
- fault_count: u16::try_from(len).unwrap_or(u16::MAX). first_fault_code: code_name(faults[0].code), or Null when empty.
- status: "OK" / "RECOVERED" / "QUARANTINED".
- Spans (u64) to Uint32 with u32::try_from; overflow gives Null.
- edition_confidence: Float.
- `code_name` in envelope.rs becomes pub(crate).

Item columns walk `steps` from envelope.asterix.items:
- Missing key or JSON null gives Null. A non-object where an object is needed is FlatError.
- Decoded: the current node must be an object. If its "overlay" is non-null, the cell is Null. Otherwise continue into "decoded".
- Leaf: read node[field]. Missing or null gives Null. Otherwise convert by arrow_type:
  - Float64: as_f64. Failure is FlatError.
  - Int64: as_i64 for a JSON number. For a JSON string: Raw field, u64::from_str_radix(s, 16) then i64::try_from; Value field, parse::<i64>().
  - Uint64: as_u64 for a number; hex (Raw) or decimal (Value) for a string.
  - Utf8: the text. Any other combination is FlatError.
- Json: Str(serde_json::to_string(node)). Hex: node["raw_hex"] must be a string, else FlatError.

## Tests (tests/flat.rs)

Copy the helpers GOOD_RECORD, RE_UNDERFLOW_RECORD, block_of, udp_frame, frame_at, envelopes_of from tests/envelope_schema.rs (lines 22 to 139). Do not refactor that file. Expected numbers come from the step 7 test comments.
- GOOD_RECORD: i021_130_lat and i021_130_lon are Float with the step 7 values; i021_re_bps_bps is Float within 1e-9 of BPS raw 0x854 with lsb 1/10; i021_re_hex is Str("800854"); i021_150_as and i021_sp_hex are Null.
- RE_UNDERFLOW_RECORD: every i021_re_* column except i021_re_hex is Null; i021_re_hex is Str("8008540000").
- I150: assert spec.slots[8].name == "150" first. Record 81 40 35 0C 83 20: i021_150_im Int(1), i021_150_as Float(0.8) within 1e-12. Record 81 40 35 0C 04 00: i021_150_im Int(0), i021_150_as Float(0.0625).
- Frame-fault envelope (ERR_UDP_TRUNCATED): Ok; non-nullable columns non-Null; src_ip and raw_block Null.
- Overlay: set items["RE"]["overlay"] = "x@1.0.0" on GOOD_RECORD: RE leaves Null, i021_re_hex unchanged.
- Mismatch: items["I130"]["LAT"]["value"] = "x": Err with column "i021_130_lat".
- For every envelope: every cell fits columns[i].arrow_type; every non-nullable column is non-Null.
- Columns: len == 205; i021_150_as is Float64 with source asterix.items.I150.AS.value; i021_re_bps_bps is Float64; i021_re_hex is Utf8; with spec.re set to None, no name starts with i021_re_ other than i021_re_hex.

## Doc

- render() in tests/flat.rs: replace "Not mapped yet" with: "i021_150_as holds IAS in NM/s when i021_150_im is 0 and Mach when it is 1. Nullable follows the envelope: a column is nullable when its envelope field can be null. i021_re_* leaf columns are null when RE is absent, failed to decode, or was decoded by an overlay; i021_re_hex still holds the RE bytes."
- ADR and plan text: update the flat signatures; add ? to the 15 nullable columns and remove it from faults_json; state the REF prefix rule; state the Explicit _hex rule.
- Check: `cargo test -p flightmind-core --test flat`; then `git add docs/flat-columns-cat021-2.4.md` and rerun; `git diff --exit-code docs/flat-columns-cat021-2.4.md` must exit 0 (stage only, no commit).

## Quality bar

fmt and clippy -D warnings exit 0; `cargo test --workspace --all-features` ok; no indexing, unwrap, or unchecked arithmetic in flat.rs.

## Not doing

Arrow/Parquet types and writer (step 19); flat columns for overlay content; a unit column for I150/AS; refactoring tests/envelope_schema.rs helpers; raw columns for Quantity leaves.

## Not verified (from Opus)

- REF 1.4 leaf names: taken from upstream ref-1.4.ast on GitHub master; the vendored JSON was read only up to SGV/HTS. The mod.rs unit test confirms the 8 REF items and the MES subitems; 41 + 1 = 42 matches the failure count.
- I150 cases (1/2^14 NM/s and 1/1000 Mach) come from upstream cat-2.4.ast, not the vendored JSON. The mod.rs test confirms the case keys [0], [1] and the Raw default.
- FRN 9 = I150 is inferred from column order; the step asserts it.
- The hand-worked values 0x8320 to 0.8 and 0x0400 to 0.0625 are not yet run.
- FlatValue::fits, thiserror on a struct with PartialEq, and i64::from_str_radix usage are from memory.

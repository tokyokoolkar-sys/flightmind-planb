# ADR-001 addendum 5: leaf values, visibility, timestamp bound, overlay loader and SP decoding

Source: Opus-Architect answer to the lead, 2026-12-01, to blocked steps 12 and 13. This file is a condensed copy of the normative rules. Kool has not separately confirmed the two items in "For Kool" below; the Opus defaults apply until he says otherwise.

Kool to confirm (defaults in use):
1. ICAO codes outside the table (in I170): the whole value is null and raw is kept (not `?` substitution, not dropping characters).
2. Overlay file size limit: 1 MiB (1,048,576 bytes). The step 12 test that uses a 2,000,000-byte file is still rejected.

## Part A (step 13)

A1. ContentString leaf value: decoded text, or null when any character code is outside the table.
- ICAO (StrKind::Icao): n = bit_size / 6; if bit_size % 6 != 0, null. Read n 6-bit codes, most significant first. Codes 1..=26 map to 'A'..='Z' (ASCII 0x40 + c). Code 32 maps to ' '. Codes 48..=57 map to '0'..='9' (ASCII value equals the code). Any other code (0, 27..=31, 33..=47, 58..=63) makes the whole value null. Trailing spaces are kept. I170 always gives 8 characters.
- Octal (StrKind::Octal): n = bit_size / 3; if bit_size % 3 != 0, null. Read n 3-bit groups, most significant first, each as '0'..='7'. Always n digits, leading zeros kept. MODE3A raw 4032 (0o7700) gives "7700"; raw 0 gives "0000". The bits before MODE3A are a separate Spare field.
- ASCII (StrKind::Ascii, not used in CAT021): n = bit_size / 8; bytes 0x20..=0x7E become chars; any other byte gives null.
- No unit and no label for String content.
- Function: `fn string_value(kind: &StrKind, raw: u64, bit_size: u16) -> Option<String>` in envelope.rs.
- Source note: the ICAO table is checked against asterix-libs base.py, not the ICAO Annex 10 text.

A2. ContentInteger leaf value: the sign-extended raw integer.
- value = raw_value(raw, bit_size, signed). JSON integer when bit_size <= 53; otherwise the decimal string of the i128. raw_value returning None gives null.
- Constraints do not change the value. The decoder has already raised WARN_VALUE_OUT_OF_RANGE.
- TRB (8 bits, unsigned) gives 0..=255.

A3. Visibility: make these pub(crate) in src/codec/decode.rs, with bodies unchanged:
```rust
pub(crate) fn select_content<'s>(rule: &'s Rule<Content>, record: &Record) -> &'s Content
pub(crate) fn raw_value(raw: u64, bit_size: u16, signed: bool) -> Option<i128>
```
Dependent rules: inside a decoded Explicit, resolve against `Record { items: <that Compound's items>.clone(), faults: Vec::new() }`. At the top level, resolve against the envelope's own record.

A4. pcap_ts_ns bound: keep the schema pattern `^-?[0-9]{1,19}$`. The frame layer already caps the value: pcapng rejects seconds above u32::MAX plus 999,999,999 ns (max 4,294,967,295,999,999,999); classic pcap gives at most 4,294,971,589,967,295,000 (19 digits).
- Doc text for Frame::ts_ns in src/frame.rs: `/// Nanoseconds since the Unix epoch. At most 4_294_971_589_967_295_000 (classic pcap with ts_sec and ts_frac both u32::MAX), so it always has 19 digits or fewer, as envelope-1.0.0 requires.`
- Unit test in frame.rs: `frame_from_record(0, 0, &header_us, u32::MAX, u32::MAX, 0, &[])` gives ts_ns == 4_294_971_589_967_295_000 (microsecond header). The nanosecond-header case gives 4_294_967_299_294_967_295.
- Test in tests/envelope_schema.rs: an envelope with pcap_ts_ns "4294971589967295000" validates.

## Part B (step 12, overlays)

B1. DecodeCtx borrows the registry's overlays. src/codec/value.rs:
```rust
use crate::spec::overlay::LoadedOverlay;
#[derive(Debug, Clone, Copy, Default)]
pub struct DecodeCtx<'r> { overlays: &'r [LoadedOverlay] }
impl DecodeCtx<'static> { pub fn none() -> DecodeCtx<'static> { DecodeCtx { overlays: &[] } } }
impl<'r> DecodeCtx<'r> {
    pub fn with_overlays(overlays: &'r [LoadedOverlay]) -> DecodeCtx<'r> { DecodeCtx { overlays } }
    pub fn overlays(&self) -> &'r [LoadedOverlay] { self.overlays }
}
```
In src/spec/mod.rs: add `overlays: Vec<LoadedOverlay>` to SpecRegistry (builtin() sets Vec::new()); add `pub fn decode_ctx(&self) -> DecodeCtx<'_>` and `pub fn overlays(&self) -> &[LoadedOverlay]`.
Every signature that takes the context writes `ctx: &DecodeCtx<'_>`.
block.rs: decode_block uses `let ctx = registry.decode_ctx();`. roundtrip_fault gains `ctx: &DecodeCtx<'_>` and uses it for the re-decode, instead of DecodeCtx::none().

B2. SAC and SIC on Cx before the first top-level Explicit item.
- New fields on Cx: `overlays: &'s [LoadedOverlay]`, `category: u8`, `edition: &'s Edition`, `source: Option<(u8, u8)>`. decode_record sets them from ctx.overlays(), spec.spec.category, &spec.spec.edition, and source None.
- In decode_items, inside the loop over selected items, before decode_variation:
```rust
if path.is_empty() && cx.source.is_none() && !cx.overlays.is_empty()
    && matches!(item.variation, Variation::Explicit { .. }) {
    cx.source = match crate::summary::sac_sic(items) { (Some(sac), Some(sic)) => Some((sac, sic)), _ => None };
}
```
- src/summary.rs: `pub(crate) fn sac_sic(items: &[(String, Value)]) -> (Option<u8>, Option<u8>)`. Find ("010", Group{items}), then ("SAC" or "SIC", Element{raw}), then u8::try_from(raw).ok(). summarize uses the same function.
- If I010 is absent or SAC/SIC do not fit u8, source is None. Only a global overlay then applies. I010 cannot be present but faulty: a fault there fails the record before any Explicit item.
- The inner Cx in an Explicit window gets overlays: &[], the same category and edition, and source None. Overlays do not nest.

B3. decode_reserved is renamed decode_window; the body stays the same:
`fn decode_window<'s>(cx: &mut Cx<'s>, layout: &'s CategorySpec, window: &[u8], window_base: usize, path: &str, offset: Option<u32>) -> Option<Box<Value>>`
Only the parameter name (re to layout) and the inner-Cx fields from B2 change. RE behaviour does not change. Existing codec::decode tests pass with only `overlay: None` or `..` added to Value::Explicit patterns.

B4. SP rule, in decode_explicit after the L = 1 early return:
```rust
let overlay_kind = match kind { ExplicitKind::SpecialPurpose => Some(OverlayKind::Sp), ExplicitKind::ReservedExpansion => Some(OverlayKind::Re), ExplicitKind::Plain => None };
let overlay = overlay_kind.and_then(|k| select(cx.overlays, cx.category, cx.edition, k, cx.source));
let layout = match (kind, overlay) { (_, Some(o)) => Some(&o.layout), (ExplicitKind::ReservedExpansion, None) => cx.re, _ => None };
let decoded = layout.and_then(|l| decode_window(cx, l, window, window_base, path, offset));
Ok(Value::Explicit { raw, decoded, overlay: overlay.map(|o| Arc::clone(&o.label)) })
```
- The L = 1 early return gives Value::Explicit { raw, decoded: None, overlay: None } with WARN_EXPLICIT_EMPTY.
- SP with no applicable overlay: no fault; decode_error null.
- An applied overlay that fails: ERR_EXPLICIT_CONTENT_INVALID or ERR_EXPLICIT_UNDERFLOW with KEPT_RAW and item_path "SP"; the record becomes RECOVERED, as with RE.
- Value::Explicit becomes `Explicit { raw: Vec<u8>, decoded: Option<Box<Value>>, overlay: Option<Arc<str>> }`.
- Encoder: encode_variation passes `if overlay.is_some() { None } else { decoded.as_deref() }` to encode_explicit. Doc: "An Explicit decoded by an overlay is written from raw; the encoder has no overlay specs."
- Replace the addendum-4 section 5 overlay bullet with: "overlay: the key is always present. It is the label `<id>@<version>` of the overlay applied to this content, whether decoding succeeded or failed, and null when no overlay was applied. Decoded null, decode_error a string and overlay a string means the overlay was tried and failed."

Lookup in src/spec/overlay.rs:
`pub(crate) fn select<'o>(overlays: &'o [LoadedOverlay], category: u8, edition: &Edition, kind: OverlayKind, source: Option<(u8, u8)>) -> Option<&'o LoadedOverlay>`
Returns the overlay whose sac_sic list contains source; else a global one (sac_sic None); else None.

Envelope: explicit.overlay is the label string. Records keep spec_source "asterix-specs" and the built-in spec_rev. "custom-overlay" is for kind category, which is not enabled.

B5. Overlay types and errors (src/spec/overlay.rs):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind { Sp, Re }
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedOverlay {
    pub file: PathBuf, pub id: String, pub version: String,
    pub label: Arc<str>,                 // "<id>@<version>"
    pub category: u8, pub edition: Edition,
    pub kind: OverlayKind,
    pub sac_sic: Option<Vec<(u8, u8)>>,  // None = global (no "match", or match without sac_sic)
    pub layout: CategorySpec,            // kind Expansion
}
pub const MAX_OVERLAY_BYTES: u64 = 1_048_576;
#[derive(Debug, thiserror::Error)]
pub enum OverlayError {
    #[error("built-in spec failed to load: {0}")] Builtin(#[from] SpecError),
    #[error("cannot read overlay directory {dir}: {source}")] ReadDir { dir: PathBuf, #[source] source: std::io::Error },
    #[error("cannot read overlay {file}: {source}")] Read { file: PathBuf, #[source] source: std::io::Error },
    #[error("overlay {file} is {size} bytes, the limit is 1048576")] TooLarge { file: PathBuf, size: u64 },
    #[error("overlay {file} is not a valid overlay document: {msg}")] Format { file: PathBuf, msg: String },
    #[error("overlay {file}: {field} {rule}")] Field { file: PathBuf, field: &'static str, rule: String },
    #[error("overlay {file}: kind {kind:?} is not enabled in Work Order 1")] KindNotEnabled { file: PathBuf, kind: String },
    #[error("overlay {file}: kind {kind:?} is not one of sp, re, category")] UnknownKind { file: PathBuf, kind: String },
    #[error("overlay {file}: unknown layout tag {tag:?}")] UnknownLayoutTag { file: PathBuf, tag: String },
    #[error("overlay {file}: layout {tag} is not supported yet")] LayoutNotSupported { file: PathBuf, tag: String },
    #[error("overlay {file}: kind {kind} needs layout AsterixExpansion, found {tag}")] LayoutMismatch { file: PathBuf, kind: String, tag: String },
    #[error("overlay {file}: target {category}/{edition} matches no loaded spec")] UnknownTarget { file: PathBuf, category: u8, edition: String },
    #[error("overlay {file}: layout is {layout_category}/{layout_edition}, target is {category}/{edition}")] LayoutTargetMismatch { file: PathBuf, category: u8, edition: String, layout_category: u8, layout_edition: String },
    #[error("overlay {file}: the target spec has no slot for kind {kind}")] NoSlotForKind { file: PathBuf, kind: String },
    #[error("overlay {file}: layout: {source}")] Spec { file: PathBuf, #[source] source: SpecError },
    #[error("overlay {file}: item name {name:?} must match ^[A-Z0-9]+$")] BadItemName { file: PathBuf, name: String },
    #[error("overlay {file}: item {name} has the name of a standard catalogue item")] ReplacesStandardItem { file: PathBuf, name: String },
    #[error("overlay id {id} is used by {first} and {second}")] DuplicateId { id: String, first: PathBuf, second: PathBuf },
    #[error("ERR_OVERLAY_CONFLICT: {first} and {second} both cover kind {kind} for {category}/{edition}: {overlap}")]
    Conflict { first: PathBuf, second: PathBuf, kind: String, category: u8, edition: String, overlap: String },
}
```
- Nesting limit: no separate variant. The existing variation_from_value check gives Spec with SpecError::Invalid { rule: "nesting is deeper than 32 levels" }. A file nested deeper than 127 JSON arrays and objects fails earlier, in serde_json, as Format with "recursion limit exceeded".
- Unknown fields: Format, through deny_unknown_fields on the wrapper structs only (not inside layout.contents).

Loader: `impl SpecRegistry { pub fn with_overlay_dir(dir: &Path) -> Result<SpecRegistry, OverlayError> }`
1. Load the built-in registry.
2. List dir, no recursion. Keep entries where file_type is file and the UTF-8 name ends with ".overlay.json". Skip non-UTF-8 names. Sort by name.
3. metadata().len() > MAX_OVERLAY_BYTES gives TooLarge. Read through take(MAX_OVERLAY_BYTES + 1); more bytes give TooLarge.
4. Deserialize wrapper structs: overlay_format, id, version, title?, license?, target {category: u8, edition}, kind: String, match? {sac_sic?: Vec<(u8, u8)>} (serde rename "match"), layout {tag: String, contents: serde_json::Value}.
5. Hand checks (no regex crate):
   - overlay_format == "1.0.0".
   - id: 2 to 64 chars, first in [a-z0-9], rest in [a-z0-9-].
   - version: three non-empty ASCII digit runs joined by dots. edition: two such runs.
   - title at most 200 chars; license at most 100 (chars().count()).
   - sac_sic: 1 to 256 entries, no pair listed twice.
6. kind "category" gives KindNotEnabled; other than sp or re gives UnknownKind.
7. Layout tag (B6, B7).
8. spec_from_value(&json!({"tag": tag, "contents": contents}), "/layout"); failure gives Spec.
9. Result kind must be Expansion; category and edition must equal the target; the target must match a loaded spec.
10. B8 checks.
11. Every item name at any depth matches ^[A-Z0-9]+$, else BadItemName.
12. After all files: duplicate ids give DuplicateId; pairwise conflicts among overlays with the same (category, edition, kind): two global ones conflict, and two matched ones whose lists share a pair conflict. Overlap text: "both global" or "SAC/SIC 0/0".
13. No matching files: registry with no overlays. Missing directory: ReadDir.

B6. Layout tags use the asterix-specs root tags. In schemas/overlay-1.0.0.schema.json: `"tag": { "enum": ["AsterixExpansion", "Variation", "AsterixBasic"] }`. In overlays/examples/example-sp.overlay.json: "tag": "AsterixExpansion" (was "Expansion"). Pairing rule: kind sp and kind re need AsterixExpansion; kind category needs AsterixBasic; Variation is reserved and rejected in Work Order 1. The old tag "Expansion" gives UnknownLayoutTag.

B7. A Variation layout is rejected with LayoutNotSupported.

B8. Overlays cannot replace standard items (kind sp or re):
- (a) The target Basic spec has exactly one slot whose variation is Explicit{SpecialPurpose} (sp) or Explicit{ReservedExpansion} (re). Otherwise NoSlotForKind.
- (b) No top-level item name in layout.slots equals the name of any top-level slot of the target Basic spec (including "010", "RE", "SP"). Otherwise ReplacesStandardItem.

Overlay lookups are the only place an overlay can change decoding; no other slot is reachable from an overlay.

## Plan for steps 12 and 13 (rules in order)

1. A3: make select_content and raw_value pub(crate) (src/codec/decode.rs).
2. A1, A2: leaf values for String and Integer; A4: the Frame::ts_ns doc text and the two tests; the envelope_schema test with "4294971589967295000".
3. B6: schema tag enum and example tag.
4. B5, B7, B8: src/spec/overlay.rs and the SpecRegistry fields and methods.
5. B1 to B4: decode wiring (value.rs, decode.rs, encode.rs, block.rs, summary.rs sac_sic, envelope.rs overlay key, tests/roundtrip.rs gets `overlay: None`).
6. tests/overlay.rs. Tests (temp dir from std::env::temp_dir() with std::process::id(), removed at the end):
   - the example validates against the schema;
   - record 81 01 01 01 01 01 02 00 00 04 80 AB CD gives SP decoded {DATA16: 0xABCD}, overlay "example-sp@1.0.0", status OK;
   - the same record with I010 01 01 gives decoded None, overlay None, no fault, status OK;
   - SP with L = 5 and one extra byte gives ERR_EXPLICIT_UNDERFLOW with KEPT_RAW, overlay Some, status RECOVERED;
   - two global sp overlays give Conflict;
   - two matching overlays both covering [0,0] give Conflict;
   - one global plus one matched load; the matched one is picked for 0/0 and the global one for 5/5;
   - kind "category" gives KindNotEnabled;
   - a 2,000,000-byte file gives TooLarge;
   - nesting, through an overlay file. Builders: group(inner) = {"tag":"Group","contents":[{"tag":"Item","contents":{"name":"G","rule":{"tag":"ContextFree","contents":inner}}}]}; rep(inner) = {"tag":"Repetitive","contents":{"type":{"tag":"RepetitiveRegular","contents":{"byteSize":1}},"variation":inner}}; leaf = {"tag":"Element","contents":{"bitSize":8,"rule":{"tag":"ContextFree","contents":{"tag":"ContentRaw","contents":[]}}}}. Each result replaces /layout/contents/items/0/rule/contents of the example document.
     - 23 nested Groups around leaf load.
     - 24 nested Groups around leaf give OverlayError::Format whose msg contains "recursion limit exceeded".
     - 32 nested Repetitives around leaf give OverlayError::Spec whose source.to_string() contains "nesting is deeper than 32 levels".
   - nesting, unit test in src/spec/asterix_specs.rs: variation_from_value on 31 nested Groups around leaf (32 levels) is Ok; 32 nested Groups around leaf (33 levels) is Err(SpecError::Invalid { rule: "nesting is deeper than 32 levels", .. }). Build the Value in code (serde_json::json! or Value construction), not from text.
   - an unknown top-level key gives Format;
   - tag "Expansion" gives UnknownLayoutTag; "Variation" gives LayoutNotSupported;
   - a layout item named "010" gives ReplacesStandardItem;
   - a matched kind-re overlay decodes the RE under the overlay.

Quality bar: fmt and clippy -D warnings exit 0; cargo test --workspace --all-features ends with test result ok; the step 15 Select-String on codec/*.rs and block.rs prints nothing new (no item names in decode.rs).

Not doing: Variation layouts; kind category overlays; encoding overlay content from its decoded value; flat columns for overlays; YAML overlays; a separate fault code for an SP with no SAC/SIC.

Not verified (from Opus):
- ICAO table and octal rule: checked against asterix-libs base.py, not ICAO Annex 10.
- The github.io definition.json files show StringICAO in CAT021 (I170) and StringOctal (I070 MODE3A); REF has StringOctal only. Check: Select-String on the vendored specs for StringICAO and StringOctal.
- Rust details from memory: Default for &[T]; child-module access to private fields of the parent; elided_lifetimes_in_paths is allow-by-default.
- A4 numbers worked out by hand, not run.
- Existing tests after decode.rs line 911 and asterix_specs.rs after line 828 were not read; Value::Explicit patterns in them need overlay or .. added.

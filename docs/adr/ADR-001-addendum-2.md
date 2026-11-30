# ADR-001 addendum 2: FSPEC kinds, fault severity, revised step 5a and step 6

Source: Opus-Architect answer to the lead, 2026-12-01, to two decisions that blocked step 6. This file is a condensed copy of that answer. The lead saved it here so that workers can read the exact text.

Kool needs to confirm nothing before step 6.

## Decision 1: FSPEC kind for each root and each Compound

| Structure | FSPEC kind | Max FSPEC bytes |
|---|---|---|
| CAT021 2.4 root (49 UAP slots) | `Fx` | 7 |
| I021/110 (2 slots) | `Fx` | 1 |
| I021/220 (4 slots) | `Fx` | 1 |
| I021/295 (slot count from the file; 23 from memory) | `Fx` | 4 if it has 23 slots |
| REF 1.4 root (8 items) | `Fixed{bytes: 1}`, no FX bit, 8 presence bits | 1 |
| REF MES (6 slots) | `Fx` | 1 |

Basis: asterix-specs `struct.html` defines `Compound` with no size. Only `Expansion` has `expFspecSize`, which is optional: a size means fixed with no FX bit, no size means FX. The `.ast` files use `compound 1` for REF 1.4 and a bare `compound` for 110, 220, 295 and MES. asterix-libs `Compound._parse` always reads the FX bit. Not checked against the EUROCONTROL PDFs.

The root is a `CategorySpec` struct with its own `fspec: FspecKind`, not a `Variation::Compound`. A Basic spec is always `Fx`. An Expansion spec is `Fixed{bytes}` when `fspecByteSize` is an integer, and `Fx` when it is null or absent. `Variation::Compound` loses its `fspec` field. Root and Compound share the slot shape `Vec<Option<ItemDef>>`.

`ItemId` is replaced by owned `ItemDef` values in a tree. Nesting is capped at 32 levels.

## Decision 2: severity in the fault JSON

Keep the envelope schema. `Fault` does not store severity. Serialisation writes `severity` from `FaultCode::severity()`. Deserialisation rejects a `severity` that contradicts `code`.

Exact code to add to `src/fault.rs`:

```rust
/// How serious a fault is. Derived from the prefix of its [`FaultCode`]; serialised lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Error, Warning, Info }

// On the existing struct (fields unchanged):
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(into = "FaultJson", try_from = "FaultJson")]
pub struct Fault { /* unchanged */ }

/// JSON form of [`Fault`], matching `$defs/fault` in envelope-1.0.0. `severity` is written from `code`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultJson {
    code: FaultCode,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")] item_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] byte_offset_in_block: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")] frame_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")] declared_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")] remaining_bytes: Option<u32>,
    action_taken: Action,
    #[serde(skip_serializing_if = "Option::is_none")] detail: Option<String>,
}

/// A fault read from JSON whose `severity` contradicts its `code`.
#[derive(Debug, thiserror::Error)]
#[error("severity {found:?} does not match code {code:?} (expected {expected:?})")]
pub struct SeverityMismatch { pub code: FaultCode, pub expected: Severity, pub found: Severity }

impl From<Fault> for FaultJson { /* copy fields; severity: f.code.severity() */ }
impl TryFrom<FaultJson> for Fault { type Error = SeverityMismatch; /* Err if j.severity != j.code.severity() */ }
```

`FaultJson` is `pub` so the `TryFrom` impl does not trigger private-interface lints under `-D warnings`. Its fields stay private.

Other step 6 decisions:
- ContentInteger constraints are kept: `Integer { signed: bool, constraints: Vec<Constraint> }`. Without this, `WARN_VALUE_OUT_OF_RANGE` could never fire for 220/TRB (`>= 0`, `<= 15`).
- Rational is `i64` numerator and denominator, exact and normalised. Intermediates are `i128` with checked operations. Overflow is a `SpecError` at startup. Rejected: f64 (rounds `1/10`) and a bignum crate.

## Found while checking

The asterix-libs Python reference reads `Explicit` as `L * 8` bits including the length octet, and writes `len + 1`. So the length octet counts itself, per the reference code. Not checked against the EUROCONTROL text. Step 17 checks it against real data.

## ADR-001-core-codec.md text changes

**A.** In "Spec modules", replace the line "`spec/overlay.rs` holds the overlay loader and `SpecRegistry`." with:
```
- `spec/mod.rs` holds `SpecRegistry`. `spec/overlay.rs` holds the overlay loader (step 12).
```

**B.** Replace the code block under "**IR (internal representation):**" with:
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

**C.** Add after the IR block:
```
**FSPEC kinds.** Source: asterix-specs struct.html (Compound has no size; Expansion `expFspecSize` optional, absent = FX), the .ast files (`compound 1` for REF 1.4, bare `compound` for I021/110, 220, 295 and REF MES), and asterix-libs python `Compound._parse` / `Expansion._parse`. Not checked against the EUROCONTROL PDFs. A nested Compound uses the same FSPEC rules and codes as the root (`ERR_FSPEC_UNTERMINATED`, `ERR_FSPEC_TOO_LONG` at ceil(slots/7) bytes, `ERR_FSPEC_UNDEFINED_FRN`, `ERR_FSPEC_EMPTY`), with `item_path` set. A Fixed FSPEC with no presence bits is `ERR_FSPEC_EMPTY`; a presence bit beyond the defined slots is `ERR_FSPEC_UNDEFINED_FRN`.
```

**D.** Replace the "IR loader rules" bullets with:
```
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
- Nesting is at most 32 levels deep. An unknown JSON tag is rejected with its path.
- RE attachment: the REF Expansion's category equals the Basic's, and the Basic has exactly one `ReservedExpansion` slot.
```

**E.** In the item rules table, replace the `WARN_VALUE_OUT_OF_RANGE` row with:
```
| a value is outside a spec constraint (raw for Integer, raw × LSB for Quantity, compared exactly) | `WARN_VALUE_OUT_OF_RANGE` | continues |
```

**F.** Replace "The length octet counts itself (from memory; checked in step 5 and step 14)." with:
```
The length octet counts itself (asterix-libs python `Explicit._parse` reads L × 8 bits including the length octet; `_create` writes len + 1). Not checked against the EUROCONTROL text; step 17 checks it against real data.
```

**G.** Add after the envelope JSON schema block:
```
**Fault severity.** `Fault` does not store severity. Serialisation writes `severity` from `FaultCode::severity()` (prefix rule); deserialisation rejects a `severity` that contradicts `code`.
```

## Revised step 5a (addendum to step 5)

- Files: `crates/flightmind-core/src/fault.rs`.
- Add exactly the Decision 2 definitions above. The `Fault` fields stay unchanged. The existing 3 tests stay.
- Add 4 tests:
  1. `ErrLenOverrun`, `WarnRepZero` and `InfoSkippedCategory` serialise with `"severity"` equal to `"error"`, `"warning"` and `"info"`.
  2. `{"code":"ERR_LEN_OVERRUN","severity":"info","action_taken":"NONE"}` fails to deserialise.
  3. The same JSON without `severity` fails to deserialise.
  4. A fully populated fault serialises to exactly these keys: `code, severity, item_path, byte_offset_in_block, frame_offset, declared_len, remaining_bytes, action_taken, detail`.
- Check: `cargo test -p flightmind-core --lib fault` shows 7 passed. `cargo clippy --workspace --all-targets --all-features -- -D warnings` exits 0.
- Independent of step 6.

## Revised step 6: spec IR and asterix-specs loader

- Files:
  - `crates/flightmind-core/src/spec/mod.rs`
  - `crates/flightmind-core/src/spec/ir.rs`
  - `crates/flightmind-core/src/spec/asterix_specs.rs`
  - `crates/flightmind-core/src/spec/builtin.rs`
  - `crates/flightmind-core/src/lib.rs` (add `pub mod spec;`). The coordinator makes this edit.
  - `.gitattributes` (new), one line: `crates/flightmind-core/specs/asterix-specs/* -text`, so a Windows checkout cannot change line endings and break the SHA-256 pins.

**6.0 Inventory first.** Run this from the repo root before writing code, and paste the output into the report:

```python
import json, collections
base = 'crates/flightmind-core/specs/asterix-specs/'
for f in ['cat021-2.4.json', 'ref021-1.4.json']:
    d = json.load(open(base + f, encoding='utf-8'))
    tags = collections.Counter(); comps = []; ext_bad = []; var_dep = []; maxb = [0]
    def walk(o, path):
        if isinstance(o, dict):
            t = o.get('tag')
            if isinstance(t, str):
                tags[t] += 1
                c = o.get('contents')
                if t == 'Compound': comps.append((path, len(c), sum(x is None for x in c)))
                if t == 'Extended' and (not c or c[-1] is not None): ext_bad.append(path)
                if t == 'Element': maxb[0] = max(maxb[0], c['bitSize'])
            n = o.get('name')
            p = path + '/' + n if isinstance(n, str) else path
            if isinstance(n, str) and isinstance(o.get('rule'), dict) and o['rule'].get('tag') == 'Dependent': var_dep.append(p)
            for v in o.values(): walk(v, p)
        elif isinstance(o, list):
            for v in o: walk(v, path)
    walk(d, '')
    c = d['contents']
    print(f, 'top tag:', d.get('tag'))
    if 'uap' in c:
        u = c['uap']['contents']
        print('  catalogue:', len(c['catalogue']), 'uap tag:', c['uap']['tag'], 'uap slots:', len(u),
              'non-item FRNs:', [i + 1 for i, x in enumerate(u) if x['tag'] != 'UapItem'], 'last two:', [x.get('contents') for x in u[-2:]])
    if 'items' in c:
        print('  items:', [x['name'] if x else None for x in c['items']], 'fspecByteSize:', c.get('fspecByteSize'))
    print('  compounds (path, slots, null slots):', comps)
    print('  extended without trailing null:', ext_bad)
    print('  variation-level Dependent:', var_dep)
    print('  max element bits:', maxb[0])
    print('  tags:', sorted(tags.items()))
```

Expected:
- **cat021:** top tag `AsterixBasic`, catalogue 44, uap tag `Uap`, uap slots 49, non-item FRNs `[43, 44, 45, 46, 47]`, last two `['RE', 'SP']`, compounds `[('/110', 2, 0), ('/220', 4, 0), ('/295', 23, 0)]`. The 23 is from memory.
- **ref021:** top tag `AsterixExpansion`, items `['BPS','SH','NAV','GAO','SGV','STA','TNH','MES']`, `fspecByteSize: 1`, compounds `[('/MES', 6, 0)]`.
- **Both:** no Extended without trailing `null`, no variation-level `Dependent`, max element bits 64 or less.

Report every value that differs from this list.

**Stop and report** if any of these appear: an Extended without trailing `null`; a variation-level `Dependent`; an element over 64 bits; `Uaps` or `UapItemRFS`; a top tag other than the two expected; a tag whose JSON shape is not listed below.

**Change**

- `ir.rs`: the IR exactly as in edit B. All types derive `Debug, Clone, PartialEq`; `Rational` also derives `Copy, Eq`. Also add:
  - `Rational::new(num: i64, den: i64) -> Option<Rational>`. Returns `None` when `den == 0` or the normalised parts do not fit i64. Normalises in i128: sign moves to the numerator, then both parts are divided by their gcd (Euclid with `checked_rem`).
  - `Rational::integer(n: i64) -> Rational`, plus `num()` and `den()`.
  - `checked_div(self, rhs) -> Option<Rational>`, computing (a·d)/(b·c) in i128.
  - `Rational::checked_pow(base: i64, exp: u32) -> Option<Rational>`.
  - `pub fn fx_max_bytes(slots: usize) -> usize`, which is ceil(slots / 7) with checked arithmetic.
  - `Variation::bit_size(&self) -> Option<u32>`: `Some` for Element and Group (checked sum), `None` otherwise.
  - `CategorySpec::find(&self, path: &[&str]) -> Option<&ItemDef>`, walking slots, Group, Extended and Compound children by name.
- `asterix_specs.rs`:
  - `pub fn parse_spec(json: &str) -> Result<CategorySpec, SpecError>`.
  - `pub(crate) fn spec_from_value(v: &serde_json::Value, path: &str) -> Result<CategorySpec, SpecError>`.
  - `pub(crate) fn variation_from_value(v: &Value, path: &str, depth: u8) -> Result<Variation, SpecError>`. Step 12 reuses it.
  - Walk `Value` with `.get()` only, never `v["k"]`.
  - `SpecError` (thiserror, `Debug, PartialEq`) has variants `Json{path, msg}`, `UnknownTag{path, tag}`, `Unsupported{path, what}`, `Invalid{path, rule}`, `HashMismatch{name, expected, actual}`. Paths are JSON pointers.
  - Apply every loader rule in edit D.
- JSON shapes to map. Each node is `{"tag": T, "contents": C}`:
  - `NonSpare`: `{name, rule}`, where `rule` is `ContextFree` holding a variation.
  - `Element`: `{bitSize, rule}`, where `rule` is `ContextFree` or `Dependent` holding content.
  - `Group`: `C` is a list of `Spare` (`C` = bits) or `Item` (`C` = NonSpare).
  - `Extended`: a list of `Spare`, `Item` or `null`.
  - `Repetitive`: `{type, variation}`, where `type` is `RepetitiveRegular` with `{byteSize}`, or `RepetitiveFx` with `[]`.
  - `Explicit`: `C` is `null` (Plain), or `ReservedExpansion` / `SpecialPurpose` with `[]`.
  - `Compound`: a list of NonSpare or `null`.
  - `Dependent`: `{path: [[str]], default: content, cases: [[[int], content]]}`.
  - `ContentRaw []`. `ContentTable`: `[[int, str]]`. `ContentString`: `StringAscii`, `StringICAO` or `StringOctal`.
  - `ContentInteger`: `{signedness, constraints}`. `ContentQuantity`: `{signedness, lsb, unit, constraints}`.
  - `ContentBds`: `BdsWithAddress` or `BdsAt`, both mapped to `Content::Bds`.
  - `Signed` / `Unsigned`.
  - `NumInt` (integer), `NumDiv {numerator, denominator}`, `NumPow {base, exponent}`.
  - Constraints: `EqualTo`, `NotEqualTo`, `GreaterThan`, `GreaterThanOrEqualTo`, `LessThan`, `LessThanOrEqualTo`, each holding a Number.
  - `Uap`: a list of `UapItem` (`C` = name) or `UapItemSpare []`.
  - Basic `contents`: `{category, edition{major, minor}, catalogue, uap}`.
  - Expansion `contents`: `{category, edition, fspecByteSize, items}`.
- `builtin.rs`:
  - `include_str!("../../specs/asterix-specs/cat021-2.4.json")` and the same for `ref021-1.4.json`.
  - Consts `CAT021_SHA256`, `REF021_SHA256` (uppercase hex from `SOURCE.md`) and `SPEC_REV = "5cf64b635424891b9f7e5d8fc51f6531e5790f89"`.
  - `fn check_sha256(name: &str, bytes: &[u8], expected: &str) -> Result<(), SpecError>`, compared case-insensitively.
- `mod.rs`:
  - `pub struct SpecRegistry { categories: Vec<RegisteredSpec> }`.
  - `SpecRegistry::builtin() -> Result<SpecRegistry, SpecError>` checks both hashes, parses both files, and attaches REF to CAT021 per the RE rule.
  - `SpecRegistry::get(&self, cat: u8) -> Option<&RegisteredSpec>`, `None` for unknown categories.
  - Calling `builtin()` twice gives equal results. No interior mutability, so the registry is `Send + Sync`.

**Check.** `cargo test -p flightmind-core --lib spec` must pass these tests:

- Builtin counts:
  1. `builtin()` is Ok and `get(21)` is Some. `get(23)` is None.
  2. CAT021: `kind == Basic`, `category == 21`, `edition == 2.4`, `fspec == Fx`, 49 slots, 44 `Some`, `None` at FRN 43 to 47, slot 48 `RE` as `Explicit{ReservedExpansion}`, slot 49 `SP` as `Explicit{SpecialPurpose}`, and `fx_max_bytes(49) == 7`.
  3. REF: `kind == Expansion`, edition 1.4, `fspec == Fixed{bytes: 1}`, 8 `Some` slots named BPS, SH, NAV, GAO, SGV, STA, TNH, MES.
- Compounds:
  4. A recursive count gives 3 Compounds in CAT021 and 1 in REF.
  5. `110` has slots TIS and TID. `220` has WS, WD, TMP, TRB. `295` has the slot count from 6.0. MES has SUM, PNO, EM1, XP, FOM, M2.
  6. `fx_max_bytes` is 1 for 110, 220 and MES, and ceil(n / 7) for 295.
- Content details:
  7. `220/TRB` is `Integer{signed: false, constraints: [GreaterThanOrEqualTo(0), LessThanOrEqualTo(15)]}`.
  8. `150/AS` is `Dependent` with path `[["150","IM"]]`, default `Raw`, and the case count from the file (expected 2, keys `[0]` and `[1]`).
  9. `250` is `Repetitive{Regular{byte_size: 1}}` with element `Element{bit_size: 64, Bds}`.
  10. `230` has `lsb == Rational::new(1,100)`. `295/AOS` has `lsb == 1/10` and `LessThanOrEqualTo(51/2)`. REF `BPS/BPS` has `lsb == 1/10` and constraints `>= 0`, `<= 819/2`.
- Rational:
  11. `new(2,4) == new(1,2)`.
  12. `new(1,-2)` has num -1 and den 2.
  13. `new(1,0)` is None.
  14. `new(i64::MIN, -1)` is None.
  15. `checked_div` by zero is None.
  16. `checked_pow(2,62)` is Some and `checked_pow(2,63)` is None.
- Hashes:
  17. The consts equal the computed hashes, and the text of `SOURCE.md` (via `include_str!`) contains both consts and `SPEC_REV`.
  18. `check_sha256` on mutated bytes gives `HashMismatch`.
- Hand-written JSON (`serde_json::json!` over a minimal valid Basic). Each case returns the stated error, with its path ending at the bad node:
  19. An Extended segment of 3 bits plus `null` gives `Invalid`.
  20. An Extended without trailing `null` gives `Unsupported`.
  21. Tag `"Foo"` gives `UnknownTag`.
  22. A variation-level `Dependent` gives `Unsupported`.
  23. `UapItemRFS` gives `Unsupported`.
  24. A UAP name missing from the catalogue gives `Invalid`, and so does a catalogue item missing from the UAP.
  25. An Expansion with 9 items and `fspecByteSize` 1 gives `Invalid`.
  26. An Expansion with `fspecByteSize: null` loads, with `fspec == Fx`.
  27. Nesting 33 deep gives `Invalid`.
  28. `bitSize` 65 gives `Invalid`.
  29. `NumDiv` by 0 gives `Invalid`.
  30. `lsb` 0 gives `Invalid`.
  31. A compile-time assertion that `SpecRegistry: Send + Sync`.

Also run, and paste each output:
- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --all-features -- -D warnings`, both exit 0.
- `cargo test -p flightmind-core --lib`: all tests pass.
- `git check-attr text crates/flightmind-core/specs/asterix-specs/cat021-2.4.json` prints `...: text: unset`. If planb is not a git repo, report that.
- `Get-FileHash crates/flightmind-core/specs/asterix-specs/*.json -Algorithm SHA256`, matching `SOURCE.md`.

**Quality bar.** Step 6 has no `v["key"]` indexing, `unwrap`, `expect` or unchecked arithmetic in `src/spec/`. The lib lint block enforces this, and clippy shows it.

**Not doing:** FSPEC decoding, decode-time constraint checks, `Dependent` resolution (step 7); overlay loading (step 12); keeping `documentation` and `title` text; `Uaps`, `UapItemRFS`, elements over 64 bits, and Extended without a trailing FX bit (each a clear `SpecError`); envelope schema changes.

**Not verified (from Opus):**
- The EUROCONTROL PDFs were not opened. The FSPEC kinds and "L counts itself" rest on asterix-specs documentation, the `.ast` files and the asterix-libs Python code.
- 295 has 23 slots (from memory; step 6.0 counts them).
- FRN 43 to 47 are unused (from the earlier ADR; step 6.0 prints them).
- 150/AS has exactly 2 cases (seen partially).
- The exact JSON for `StringICAO`, `RepetitiveFx`, `BdsAt` and `NumPow` is from the Haskell type names and upstream field names; step 6.0 lists every tag.
- The vendored files equal the github.io build fetched on 2026-12-01 (tied by the SHA-256 pins).
- Lint and toolchain details are from memory (private-interface lint behaviour, clippy `indexing_slicing`, sha2 0.10 formatting).
- Whether planb is a git repo is unknown; step 6 reports it.

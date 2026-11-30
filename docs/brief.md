# FlightMind: Grounded Problem Report & Multi-Agent Architecture Brief

> **Document Purpose:** Drop-in engineering dossier for **Haiku-Lead** (orchestration, triage, verification) to brief **Opus-Architect** (system design, binary framing, invariants).

> **Product:** **FlightMind** — A modular ("Frankenstein") open-source ASTERIX + PCAP workstation covering decoding, encoding, fault-tolerant cleaning, event inspection, mutation, and replay.

> **Spec Pre-Flight Warning:** Standard EUROCONTROL ADS-B Target Reports (`EUROCONTROL-SPEC-0149-12`) are **CAT021 Edition 2.4** (dated 15 June 2015, REF Edition 1.4). No standard EUROCONTROL CAT027 Edition 2.4 exists in the public registry. **Haiku-Lead must confirm with the user whether `CAT027 v2.4` is a typo for `CAT021 v2.4` or a custom/proprietary extension before dispatching Opus.**

---

## 1. Grounded Problem Evidence (Verified Field Failures)

Every requirement in this brief maps to documented failures in production open-source ASTERIX tooling (`CroatiaControlLtd/asterix`, Wireshark's `libwireshark` dissector, and `OpenATSGmbH/jASTERIX`).

| Problem Domain | Concrete Documented Evidence | Operational Impact |
| --- | --- | --- |
| **Silent Data Loss on Malformed `RE` / `SP` Fields** | `CroatiaControlLtd/asterix#252` (CAT021/RE wrong length silently skips to the next datablock); `#241` (CAT048 `SP` item mis-parsing in Final format); `#184` (multi-record datablock corruption when I010 is absent). | Engineers lose valid surveillance records inside the same datablock with zero diagnostic trace. |
| **Memory-Safety Crashes on Corrupt Frames** | `CroatiaControlLtd/asterix#230` (unexpected `SIGSEGV` during message parse); `#225` (segmentation fault parsing CAT062); `#82` (lack of structured error reporting in Python wrapper). | Batch PCAP pipelines abort mid-file; unsafe to run on untrusted or noisy field captures. |
| **Manual Spec Drift & Bit-Mask Bugs** | Wireshark `#12267` (CAT048 `RE` and `SP` fields swapped); `#17226` (CAT010 `I010/041` WGS-84 LSB coded as $180 / 2^{25}$ instead of $180 / 2^{31}$); `#18789` (CAT048/055 Mode 1 octal bit-mask mismatch vs. ICD); `CroatiaControlLtd/asterix#239` (stale CAT004 `RE`) and `#147` (missing BDS 1.0/1.7 definitions). | Hand-transcribed C/XML decoders rot against EUROCONTROL PDFs and silently output wrong coordinates or flight codes. |
| **Multi-Edition & Mixed-Stream Blindness** | `CroatiaControlLtd/asterix#83` (parallel decoding of different category versions); `#185` (auto-matching proper category description); `#199` (edition version mismatch on CAT021). | Operators must guess whether a PCAP stream is v2.1, v2.4, or v2.6 and manually toggle global configs. |
| **Stripped L3/L4 Network Provenance** | `CroatiaControlLtd/asterix#198` (request to preserve source/destination IP in decoded output); `#222` & `#201` (missing programmatic filtering on decoded records and `RE` subfields). | Impossible to correlate a malformed ASTERIX frame back to the exact sensor IP, UDP multicast group, or PCAP packet index. |
| **Relative Timestamps & Replay Drift** | ASTERIX Time-of-Day fields count seconds since midnight (`CroatiaControlLtd/asterix` history & `#197`). | Replaying historical PCAPs or analyzing captures spanning UTC midnight breaks live trackers and time-series viewers. |
| **Build & Packaging Friction** | `CroatiaControlLtd/asterix#249` (`pip install` failure), `#194` (Windows build pain), `#187` (Conda packaging). | High setup tax for ATC analysts who just want to inspect, clean, and re-export a PCAP. |

> **Verification status:** The issue and bug numbers above are from the original brief. They have not been checked against the upstream trackers.

---

## 2. Unfilled Market Gaps (FlightMind's Wedge)

Existing public tools split into **CLI-only pipe utilities** (`ast-tool-py`), **heavy C++ analytical suites** (COMPASS / `jASTERIX`), or **packet-only dissectors** (Wireshark). None deliver an integrated **decode → diagnose → clean/mutate → re-encode → replay** loop.

1. **Blast-Radius-Isolated "Diff & Quarantine" Cleaner:** Parse at the ASTERIX Data Block boundary (`CAT [1B] + LEN [2B]`). When an inner `FSPEC`, `SP`, or `RE` length breaks, never `SIGSEGV` and never silently drop. Emit a structured fault record with exact byte offsets, route the bad block to `quarantine.pcap` + `faults.jsonl`, and write verified blocks to `clean.pcap`.
2. **Network-to-Surveillance Correlation Envelope:** Bind every decoded ASTERIX record to its PCAP 5-tuple (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `pcap_ts_ns`, `frame_index`, `block_offset`). Enables queries like *"show all CAT021 `RE` length faults originating from `239.x.x.x` / SAC 12 SIC 4."*
3. **Zero-Config Edition Fingerprinter:** Score candidate schemas from `asterix-specs` against the first $N$ datablocks of each `(src_ip, dst_ip, dst_port, cat)` flow. Rank editions by `(zero_trailing_bytes, valid_fspec_chain, valid_value_ranges)` so mixed-edition PCAPs decode automatically.
4. **Visual Packet Mutator & Fuzzer:** Edit any field in the Event Viewer (or inject deliberate defects: truncated `RE`, bad `LEN`, spoofed `SAC/SIC`, out-of-order timestamps), re-encode to binary ASTERIX, and write back to PCAP or live UDP multicast to stress-test downstream trackers.
5. **Midnight-Safe UTC Restamper & Jitter-Preserving Replay:** Rewrite ASTERIX Time-of-Day items and PCAP packet headers relative to a target UTC epoch while preserving original inter-packet deltas ($\Delta t$) and supporting `0.5x–10x` playback multipliers.
6. **Spec-Driven Zero-Hand-Coding Core:** Eliminate PDF transcription bugs permanently by ingesting machine-readable `zoranbosnjak/asterix-specs` definitions directly (plus a pluggable overlay slot for proprietary `SP` fields or custom categories like a private `CAT027`).

---

## 3. Frankenstein Donor Map & License Firewall

Stitching public repos requires strict license hygiene so copyleft licenses do not accidentally lock down FlightMind's core.

| Donor Repo | License | Verified Capabilities to Harvest | Integration Seam |
| --- | --- | --- | --- |
| **`zoranbosnjak/asterix-specs`** | **BSD-3-Clause** | Authoritative machine-readable EUROCONTROL ASTERIX category & `REF` specs (actively maintained through 2026). | **Compile-time / Runtime Schema Source** — single source of truth for all standard categories. |
| **`zoranbosnjak/asterix-libs`** + **`asterix-tool`** (`ast-tool-py`) | **BSD-3-Clause** | Python `libasterix` bindings, `(t_mono, t_utc, channel, data)` event pipeline model, `random` fuzzer, `decode`, `to-udp` multicast/unicast sender, full variation AST (`Element`, `Group`, `Extended`, `Repetitive`, `Explicit`, `Compound`). | **Direct Import / Reference Engine** — harvest event-loop patterns, UDP replay mechanics, and Python decode/encode reference. |
| **`wcampbell0x2a/asterix-rs`** (`asterix` crate) & **`freeasterix/freeasterix`** | **MIT** (`asterix` crate) | Memory-safe Rust binary serialization/deserialization without C++ `SIGSEGV` risks. | **High-Speed Core / PyO3 or WASM Kernel** — model memory-safe framing and zero-copy parsing off these crates. |
| **`OpenATSGmbH/jASTERIX`** | **GPL-3.0** | Battle-tested C++ PCAP framing edge cases (`ioss` / special framing fixes in COMPASS) and `--encode_flat_zip` columnar JSON pattern for Pandas/Apache Arrow. | **LICENSE FIREWALL:** Do **not** link statically if FlightMind is MIT/Apache/proprietary. Use only as an optional external CLI sidecar (`subprocess`) for differential cross-validation, or replicate the flat-columnar Arrow output pattern independently. |

> **Architectural Rule (License Firewall):** Keep FlightMind's core strictly **BSD/MIT/Apache**. Any GPL-3.0 tool (`jASTERIX`, `CroatiaControlLtd/asterix`) may only be invoked as an optional out-of-process **Differential Oracle** during CI testing (comparing FlightMind's decoded output against an external CLI oracle to catch bit-mask regressions).

---

## 4. Technical Architecture Spec (For Opus-Architect)

### 4.1 System Pipeline (Modular Stages)

```text
[PCAP / PCAPNG / Live UDP]
          │
          ▼
  (1) L2-L4 Framing Layer  ──► Preserves 5-tuple, pcap_ts_ns, frame_idx, raw UDP payload
          │
          ▼
  (2) DataBlock Splitter   ──► Enforces CAT(1B) + LEN(2B) hard boundary; catches truncated UDP
          │
          ▼
  (3) Edition Fingerprinter──► Scores candidate asterix-specs editions per (flow_id, cat)
          │
          ▼
  (4) Fault-Tolerant Codec ──► Spec-driven Decode/Encode (Element/Group/Extended/Repetitive/Explicit/Compound)
          │                    + Custom Overlay Registry (for proprietary SP / custom CAT027)
          ├──[status == OK]────────► Clean Stream  ──► clean.pcap / Parquet / Event Viewer
          └──[status == FAULT]─────► Quarantine    ──► quarantine.pcap + faults.jsonl (exact byte offsets)
          │
          ▼
  (5) Mutator & Replayer   ──► Edit JSON / Inject Faults ──► Re-encode ──► UTC Restamp ──► UDP Multicast / PCAP
```

### 4.2 Canonical Record Envelope Schema (Contract Between All Modules)

Every stage reads and emits this exact envelope so the Cleaner, Event Viewer, Mutator, and Re-Encoder share one data contract:

```json
{
  "envelope_version": "1.0.0",
  "provenance": {
    "source_file": "capture_2026_12_01.pcapng",
    "frame_index": 4821,
    "block_index_in_frame": 0,
    "record_index_in_block": 2,
    "pcap_ts_ns": 1796058000123456789,
    "net": {
      "src_ip": "10.20.4.15",
      "dst_ip": "239.10.21.1",
      "src_port": 50120,
      "dst_port": 8600,
      "protocol": "UDP"
    },
    "byte_span": { "start": 42, "length": 87 }
  },
  "asterix": {
    "category": 21,
    "edition": "2.4",
    "ref_edition": "1.4",
    "edition_confidence": 1.0,
    "spec_source": "asterix-specs|custom-overlay",
    "sac": 12,
    "sic": 4,
    "tod_seconds": 43215.125,
    "items": {
      "I010": { "SAC": 12, "SIC": 4 },
      "I040": { "...": "..." },
      "RE": { "...": "..." },
      "SP": { "raw_hex": "088040..." }
    }
  },
  "health": {
    "status": "OK | RECOVERED | QUARANTINED",
    "faults": [
      {
        "code": "ERR_RE_LENGTH_OVERRUN",
        "item_path": "CAT021/RE/BPS",
        "byte_offset_in_block": 79,
        "declared_len": 14,
        "remaining_bytes": 6,
        "action_taken": "QUARANTINED_BLOCK"
      }
    ]
  },
  "raw_block_hex": "150057..."
}
```

### 4.3 Hard Engineering Invariants (Opus Must Enforce)

1. **Zero-Crash Memory Safety:** No unchecked pointer arithmetic or unguarded slice indexing on `LEN`, `FSPEC` FX-extension chains, `Repetitive` counters (`REP`), or `Explicit` (`RESP`) length octets. All parsing must return typed `Result<Record, Fault>` errors.
2. **Blast-Radius Containment:** A malformed record inside Data Block $K$ must never corrupt parsing of Data Block $K+1$ in the same UDP datagram (use the outer 2-byte `LEN` header to resync), nor corrupt Packet $P+1$.
3. **Round-Trip Fidelity Invariant:** For every `status == OK` record:
   * `decode(encode(decode(raw_bytes))) == decode(raw_bytes)` (semantic identity).
   * Byte-exact preservation `encode(decode(raw_bytes)) == raw_bytes` whenever no fields were mutated and canonical FX padding rules match; flag any non-canonical source padding as an informational lint warning `WARN_NONCANONICAL_FX`.
4. **Spec-Overlay Extensibility:** Custom/proprietary items (`SP` fields or non-standard categories like a private `CAT027`) load from a versioned JSON/YAML overlay directory without touching core codec code.
5. **Midnight Rollover Determinism:** The UTC Restamper derives absolute packet timestamps from `pcap_ts_ns`, detects `tod_seconds` wrap-around (`86400.0 -> 0.0`) explicitly rather than assuming monotonic growth, and updates both PCAP headers and target Time-of-Day items atomically.
6. **Columnar Analytics Export:** Support flat-table export (Parquet / Apache Arrow / NDJSON) alongside PCAP so the Event Viewer stays responsive at 1M+ records via virtualized scrolling and indexed filtering (DuckDB / SQLite / Polars).

---

## 5. Haiku-Lead → Opus-Architect Delegation Playbook

### 5.1 Role Boundaries

| Agent | Owns | Must NOT Do |
| --- | --- | --- |
| **Haiku-Lead** (Orchestrator) | Pre-flight user clarification; repo scaffolding; fetching/pinning `asterix-specs` JSON snapshots; generating synthetic corrupted PCAP fixtures; running CI test suites; reviewing Opus's outputs against Acceptance Criteria; compressing context between sessions. | Inventing binary framing shortcuts, modifying byte-level FSPEC/RE state machines without Opus's spec, or merging GPL-3.0 code into core modules. |
| **Opus-Architect** (Principal Engineer) | Designing the core codec IR & fault-recovery state machine; defining the Canonical Envelope & Parquet schema; designing the Edition Fingerprinter scoring algorithm; designing the Mutator/Re-Encoder round-trip engine & UTC Restamper; writing ADRs (Architecture Decision Records). | Boilerplate UI styling, repetitive fixture wiring, or open-ended web research already resolved in Sections 1–3. |

### 5.2 Haiku-Lead Pre-Flight Checklist (Ask User Before Calling Opus)

Before dispatching Work Order 1 to Opus, Haiku-Lead must lock down these 4 parameters from the user:

1. **Category Confirmation:** Is the target `CAT021 v2.4` (standard ADS-B) or a custom/proprietary `CAT027 v2.4` (and if custom, do you have the ICD/bit-layout table)?
2. **Primary Stack:** What language/UI stack is FlightMind currently written in (e.g., Python + FastAPI/React, Electron/Tauri + Rust, PySide/Qt)?
3. **Target Scale:** Typical PCAP size to handle smoothly in the Event Viewer (e.g., 50 MB / ~100k packets vs. 5 GB / 10M+ packets)?
4. **License Goal:** Permissive open-source (MIT/Apache/BSD), GPL, or internal proprietary? (Enforces the Section 3 License Firewall.)

---

#### 5.2a Locked Parameters (confirmed by Kool)
- **Category:** CAT021 v2.4. CAT027 is not used.
- **Stack:** Cargo workspace. `flightmind-core` (pure Rust lib and CLI) plus a Tauri v2 desktop shell with a TypeScript UI.
- **Scale:** Tier 2, up to 2 GB (about 10M records), streaming ingest, 500 MB RAM ceiling.
- **License:** Apache-2.0 (Kool, this session). Replaces the earlier `MIT OR Apache-2.0` proposal.
- **Live output and mutation:** both in scope (Kool, this session). The LLM risk still needs a design.
- **Crate versions checked on crates.io (2026-12-01):**
  - `etherparse` latest 0.21.1 (MIT OR Apache-2.0).
  - `pcap-file` latest 3.0.0 (MIT only, not dual).
  - `pcap-parser` latest 0.17.0 (MIT/Apache-2.0).
  - `tauri-action` not checked.

## 5.3 Ready-to-Dispatch Work Orders (Haiku-Lead → Opus-Architect)

Haiku-Lead should pass these sequentially. Do not proceed to Work Order N+1 until Work Order N's **Acceptance Gate** passes.

#### Work Order 1: Core Codec Engine, Fault-Tolerant Cleaner & Spec Overlay

```markdown
ROLE: Principal Systems Architect (Opus)

PROJECT: FlightMind — Phase 1 Architecture (Framing, Spec-Driven Codec & Quarantine Cleaner)

CONTEXT:
- Grounded failures to eliminate: silent drops on malformed CAT021/RE lengths (CroatiaControlLtd/asterix#252), SIGSEGV crashes on bad frames (#225, #230), stripped L3/L4 PCAP provenance (#198), and manual PDF-to-code bit-mask bugs (Wireshark #12267, #17226, #18789).
- Donor inputs: `zoranbosnjak/asterix-specs` (BSD-3-Clause) as schema source; `asterix-tool` variation AST model; `asterix-rs` (MIT) safe-parsing patterns. Strictly enforce License Firewall (no GPL-3.0 code in core).
- Stack: [HAIKU: INSERT CONFIRMED STACK & TARGET CATEGORY/EDITION]

DELIVERABLES REQUIRED:
1. ADR-001: Module boundaries and dataflow from PCAP/PCAPNG reader -> DataBlock splitter -> Spec-driven Codec -> Clean/Quarantine writer.
2. Exact binary recovery state machine for:
   - Truncated UDP / invalid `LEN` headers
   - Unterminated `FSPEC` FX chains
   - `Explicit` (`RESP`) length overruns & underflows
   - Multi-record datablock partial failures
3. Schema definition for the `custom-overlay` spec format (supporting proprietary `SP` fields or custom categories).
4. Canonical Record Envelope specification (JSON Schema + flat columnar mapping for Arrow/Parquet) preserving full PCAP 5-tuple and byte spans.

ACCEPTANCE GATE (Verified by Haiku-Lead):
- Architecture handles 10 synthetic fault classes without throwing unhandled exceptions or dropping neighboring valid datablocks.
- Zero manual bit-mask hardcoding for standard EUROCONTROL items.
- Differential test harness spec defined to validate outputs against an external CLI oracle (`ast-tool-py` or isolated `jASTERIX` subprocess).
```

#### Work Order 2: Auto-Edition Fingerprinter & High-Speed Event Viewer Backend

```markdown
ROLE: Principal Systems Architect (Opus)

PROJECT: FlightMind — Phase 2 Architecture (Edition Fingerprinting & Indexed Event Viewer)

CONTEXT:
- Solves mixed-edition PCAP streams (CroatiaControlLtd/asterix#83, #185) and enables correlated filtering across both L3/L4 network metadata (#198) and ASTERIX surveillance items (#222, #201).
- Builds directly on Work Order 1's Canonical Record Envelope.

DELIVERABLES REQUIRED:
1. Edition Fingerprinting Algorithm:
   - Flow key definition: `(src_ip, dst_ip, dst_port, category)`
   - Deterministic scoring rubric across candidate `asterix-specs` editions (trailing byte penalty, FSPEC validity, mandatory item presence, plausible physical bounds on lat/lon/FL/ToD).
   - Ambiguity tie-breaker and UI override contract.
2. Event Viewer Query & Indexing Architecture:
   - Storage engine selection for [HAIKU: INSERT TARGET PCAP SCALE] (e.g., DuckDB/Parquet vs. SQLite) supporting sub-100ms filtered pagination and hex-to-field byte highlighting.
   - Filter grammar supporting combined predicates: `net.src_ip == ... AND asterix.sac == ... AND health.status == QUARANTINED`.

ACCEPTANCE GATE (Verified by Haiku-Lead):
- Fingerprinter correctly separates a synthetic PCAP mixing CAT021 v2.1, v2.4, and v2.6 across two UDP multicast groups with >=99% accuracy on a 20-block sample window.
- Every decoded field maps back to exact `[start_bit, end_bit]` offsets in `raw_block_hex` for click-to-highlight in the Event Viewer.
```

#### Work Order 3: Interactive Packet Mutator, Re-Encoder & UTC Restamp Replayer

```markdown
ROLE: Principal Systems Architect (Opus)

PROJECT: FlightMind — Phase 3 Architecture (Mutation, Round-Trip Encoding & Live Replay)

CONTEXT:
- Fills the biggest open-source gap: editing decoded ASTERIX records visually (or fuzzing edge cases), re-encoding cleanly, and replaying historical PCAPs into live testbeds without stale Time-of-Day failures.
- Reference pattern: `zoranbosnjak/asterix-tool` `(t_mono, t_utc, channel, data)` event loop and `to-udp` multicast/unicast transmitter.

DELIVERABLES REQUIRED:
1. Patch & Re-Encode Engine:
   - Diff-patch representation for editing valid fields OR injecting intentional protocol faults (`corrupt_re_len`, `truncate_fspec`, `spoof_sac_sic`, `invalid_crc`).
   - Round-trip verification contract: `decode(encode(decode(x))) == decode(x)` on untouched records, plus explicit recalculation of `LEN`, `FSPEC` FX bits, and UDP/IP checksums when writing back to PCAP.
2. Midnight-Safe UTC Restamper & Replay Scheduler:
   - Algorithm to detect and preserve UTC midnight rollovers across multi-hour PCAPs while shifting all ASTERIX ToD fields + PCAP timestamps to a target epoch.
   - Drift-compensated monotonic replay scheduler supporting `0.25x–10x` speed, original inter-packet jitter preservation, and UDP unicast/multicast routing tables.

ACCEPTANCE GATE (Verified by Haiku-Lead):
- Zero-mutation round-trip test passes 100% semantically across a corpus of valid captures.
- Mutated PCAPs open cleanly in Wireshark with valid IPv4/UDP checksums (except when checksum corruption is explicitly requested).
- Simulated 23:59:50 -> 00:00:10 rollover PCAP replays with <5ms cumulative timing drift.
```

---

## 6. Scope Status (Set by Kool, Not Yet Approved by Opus)

- Live UDP output, mutation and fuzzing: Kool's current wish is to include them, but an earlier decision excluded live output because of LLM analysis risk. Unresolved.
- The core codec may be replaced.
- This project is separate from FlightMind (the team repo). It is a plan B in case the team project is not enough for judges.
- Still open: the four pre-flight answers in section 5.2.

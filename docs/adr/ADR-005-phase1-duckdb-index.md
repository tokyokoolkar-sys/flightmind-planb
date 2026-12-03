# ADR-005: Phase 1 track index in DuckDB

Status: Phase 1 checkpoint. Merged to `main` in PR #1 (merge commit `2cc2ef7`, 2026-12-03).
The two licence exceptions (items 1 and 2 under "Open") are in `deny.toml` and on `main`.
Date: 2026-12-03.
Decisions: Kool. Designs: opus-architect.

## Context

Plan B must let the viewer find a track without reading every envelope line, inside a 500 MB
memory ceiling for ingest. Phase 1 writes a DuckDB index beside `envelopes.ndjson` while
`flightmind clean --index <FILE>` runs. The envelope bytes do not change.

## Decisions from the Phase 1 design

The full text of the Phase 1 design was not saved to a file. The list below was recorded
from the conversation on 2026-12-03. The "Check" column is opus-architect's verdict on
2026-12-03, made against the code.

| # | Decision | Kool | Check (2026-12-03) |
| --- | --- | --- | --- |
| D1 | Keep the `crates/` layout. Move the desktop crate to `apps/flightmind-desktop` after Phase 1 passes. | Approved | Unknown |
| D2 | Licence `MIT OR Apache-2.0`. `LICENSE` renamed to `LICENSE-APACHE`. `LICENSE-MIT` with holder "Choco Munchacho", 2026. | Approved | Confirmed as built |
| D3 | Ask shortcut stays Ctrl+Space. Ctrl+J waits for the AI phase (IME risk, check H8 open). | Approved | Unknown |
| D4 | The Ask pill stays at the bottom of the map until a timeline exists. | Approved | Unknown |
| D5 | The viewer stays on the in-memory `RunIndex` in Phase 1 and moves to DuckDB in Phase 2. | Approved | Corrected: see "Viewer record limit" below |
| D6 | CI is a plain release build plus an exe upload, with no tauri-action. | Approved | Superseded by the CI design |
| D7 | WebView2 offline installer later. | Approved | Unknown |

Corrected D5 (verified in `crates/flightmind-view/src/index.rs`, line 20):
`const MAX_RECORDS: u64 = 5_000_000;`. The in-memory viewer refuses a run with more keyed
records than that. Measured: about 144 bytes per record in memory, and 147 MB for hour 00
(1,017,761 records). The 2.2 GiB run has 43,295,458 rows, so the viewer refuses it until
Phase 2.

## DuckDB decisions

- Crate `duckdb = "=1.20001.0"`, bundled. Optional feature `index`. The `cli` feature enables
  it. The default build has no DuckDB. (Check: confirmed in `flightmind-core/Cargo.toml`.)
- Rejected: one appender for the whole run. It needs a self-referential borrow, and
  `#![forbid(unsafe_code)]` rules out the workaround.
- Rejected: multi-row INSERT per flush. Measured peak 583 MB, and the 2.2 GiB run went past
  48 minutes before it was stopped.
- Rejected: separate pass over the envelopes. That would read 40 to 125 GB of envelopes.
- Kept as fallback: CSV or Parquet staging.
- Appender (Check: confirmed in `index/write.rs`): one appender per 122,880-row batch,
  `CHECKPOINT` every 16 flushes, `max_memory` 192 MB, 2 threads.

## Stress gate fixes

The design text for these was not saved either. Source: conversation record.

- T1: appender write path. T2: a missing index path returns "no index file at this path" with
  exit 1.
- Stop rules used: prefix peak at or under 400 MB; ratio T512/T256 at or under 2.3 (measured
  1.99); projected full run at or under 60 minutes (measured 12.0 minutes).

## Results

- Full 2.2 GiB indexed clean (`fm-run\p1\L4-g7.txt`): exit 0, 720.74 s, peak working set
  298.2 MB. Status counts add up to the index rows: OK 43,243,210 + RECOVERED 0 +
  QUARANTINED 52,248 = 43,295,458.
- Byte identity, 10 MiB seed 7: the four hashes match with and without `--index`
  (`.github/baseline/seed7-10mib.sha256`).
- Index parity: team sample `aircraft=11`, `f0d104 squawk_7700=300`; hour 00 `aircraft=417`.
- Index read on hour 00: open 12.3 ms; every query p95 at or under 6.5 ms.

## Not verified

- `cargo deny check licenses` fails (log `fm-run\p1\deny-licence.log`). See "Open".
- The CI workflow has not run on GitHub.
- UI checks and the desktop smoke test (gate G11) were not rerun after the Phase 1 changes.
- Human checks H1 to H10 in ADR-003 and ADR-004 are open.

## Open

1. Resolved. Licence exception for `tiny-keccak` 2.0.2, licence CC0-1.0. It ships in
   `flightmind.exe`, through DuckDB's Arrow dependency. Approved by Kool on 2026-12-03.
2. Resolved. Licence exception for `webpki-roots` 1.0.12, licence CDLA-Permissive-2.0. It comes
   only through a build script (`libduckdb-sys` to `ureq`). Approved by Kool on 2026-12-03.
3. Resolved 2026-12-03. DuckDB bundled licence: mbedtls under Apache-2.0, as Kool chose. zstd
   under BSD-3-Clause, the only non-GPL option in its source header. Recorded in
   `THIRD_PARTY_NOTICES.md`.
4. Priority order for Plan B. Work Order 1 (2026-12-01) ranks correctness, RAM ceiling,
   simplicity, then speed. The team note `Speed Priority` ranks speed first. Needs Kool's
   decision.
5. Viewer record limit (see Corrected D5). Phase 2 removes the in-memory index.
6. Speed design (2026-12-03): see `fm-run\p2\opus-speed-2026-12-03.md`. Not decided.

# ADR-006: index rows without an envelope for OK records (A2)

Status: accepted on branch `a2-direct-index-rows` (commit `bc70fad`). Gated by opus-gate: PASS.
Merged to `main` in PR #1 (merge commit `2cc2ef7`, 2026-12-03).
Date: 2026-12-03.
Decision: Kool ("Yes", building A2 on a new branch). Design: opus-architect (saved as
`fm-run\p2\opus-a2-2026-12-03.md`, not in the repo).

## Context

`clean` built a full JSON envelope for every record, even when no envelope file was written.
Measured on 256 MiB: the envelope tree (`Envelope::from_record`) cost about 45 s of an 82 s
indexed run. The index row needs only a few fields from the envelope.

## Decision

- When no envelope file is requested, a record with status OK gets its index row from the
  decoded record (`IndexRow::from_record`). `Envelope::from_record` is not called for it.
- A record that needs an envelope keeps the old path: an envelope file is requested, or
  the record is RECOVERED or QUARANTINED and a faults file is requested.
- The fault counts, the status counts and the index sequence come from the same values as
  before. The fault order is the record's faults, then the block's faults.
- `IndexRow::from_record` and `IndexRow::from_envelope` share one function (`from_parts`).
  The six index items are read with the same code as the envelope (`index_items`).

## Results (measured on this machine, 2026-12-03)

| Check | Result |
| --- | --- |
| 256 MiB, index only, new vs pre-change binary | 42.18 s vs 82.25 s; exit 0 both; 4,919,939 rows both |
| Hour 00 (1,017,761 records), index only, new vs pre-change | 17.06 s vs 36.61 s |
| Hour 00, row digests (SHA-256 over every row, seq order) | equal in three runs: new index only, new with envelopes, pre-change index only: `5f7e627b1ed28e964f94201c1e62c45081949ea1e09f0aeff43689f1c763a7f4` |
| 10 MiB seed 7, with envelopes | 4 of 4 hashes equal to the baseline |
| 10 MiB seed 7, index only | 3 of 3 hashes equal to the baseline; summary equal to the pre-change binary except `duration_ms` |
| Team sample viewer parity (`index_parity`, release) | 11 aircraft; test passes |
| `cargo fmt --check`, `clippy -D warnings`, workspace tests, core tests with all features | pass (core: 181 passed) |
| `cargo check -p flightmind-core --no-default-features` | passes, no warnings |
| Clean export of commit `bc70fad` (no uncommitted files) | fmt, clippy, core tests, no-default build pass |

## Consequences

- `clean --index` without `--envelopes` no longer builds envelopes. Runs with `--envelopes`
  cost as before.
- The viewer still reads `envelopes.ndjson`. This change does not alter any output file.
- The new test (`index_rows_equal_with_and_without_envelopes`) covers the mixed case: OK
  rows through the new path and faulted rows through the envelope path. In `clean` the faults
  file is always open, so a faulted record always takes the envelope path. The new path
  handles OK records only.
- The 40 s target for 512 MiB (proposed in `opus-speed-2026-12-03.md`) is not reached yet.
  The new path alone gives about 2 times. The next step is threaded decoding (design P), which
  needs Kool's decision.

## Open

- Threaded decoding (P) and the `--threads` flag: built, see ADR-007.
- Licence exceptions for CC0-1.0 (`tiny-keccak`) and CDLA-Permissive-2.0 (`webpki-roots`):
  resolved, in `deny.toml`, merged with PR #1.
- The viewer refuses runs with more than 5,000,000 keyed records (`MAX_RECORDS`).
- The 2.2 GiB indexed re-check on this code: see the Plan B note for the result.

## Not verified

- Index rows on real data for faulted records through the product path (the new path never
  sees them in `clean`; the scratch comparison in `fm-run\p2` covered them through the shared
  row functions).
- Times for 512 MiB and 2.2 GiB on this code.
- The desktop viewer smoke test (gate G11) after this change.

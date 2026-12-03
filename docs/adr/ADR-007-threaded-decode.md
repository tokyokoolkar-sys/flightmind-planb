# ADR-007: threaded decoding for clean and extract (--threads)

Status: accepted on branch `threaded-decode`. Gated by opus-gate: PASS (no blocking findings).
Merged to `main` in PR #1 (merge commit `2cc2ef7`, 2026-12-03).
Date: 2026-12-03.
Decision: Kool, "OK for all" (2026-12-03), on the intent "parallel decoding, output in frame
order, behind --threads". Design: opus-architect, saved as `fm-run\p3\opus-P-design-2026-12-03.md`
(not in the repo).

## Context

After ADR-006 (index rows without envelopes), decoding is still one core. The 512 MiB indexed
clean ran at 83.51 s on one thread.

## Decision

- Per-frame work is a pure function, `work_frame`. It turns one frame into a `FrameOut`
  (fault codes, frame state, index rows, envelope lines, cap line). It reads no shared state
  that changes.
- `Pipeline::apply` is the only writer. It applies the `FrameOut`s in frame order: counts,
  index sequence, byte budgets, cap lines, routing, file writes.
- With `--threads N` (N > 1): one reader thread cuts the file into batches (at most 512 frames
  or 64 KiB of frame bytes); N workers run `work_frame` on the batches; the calling thread
  applies the results in batch order. Results travel through one channel per batch, queued in
  order. At most 19 batches are in flight.
- `--threads` on `clean` and `extract`, 1 to 64. Default: logical processors, at most 16
  (`DEFAULT_THREADS_MAX`). The library default (`CleanOptions::threads` = 0) stays sequential,
  so callers in the viewer and the desktop app do not change.
- The default of 16 follows the rule Opus set: keep 8 only if 8 is within 5% of the best
  time. Measured: 8 threads took 25.09 s, 16 threads took 20.97 s (20% apart).
- `run.json` does not record the thread count.

## Results (this machine, 20 logical processors, 2026-12-03)

| Run (512 MiB, index only) | Wall time | Peak working set | Rows |
| --- | --- | --- | --- |
| 1 thread | 83.51 s | 258 MB | 9,839,878 |
| 4 threads | 32.14 s | 258 MB | 9,839,878 |
| 8 threads | 25.09 s | 260 MB | 9,839,878 |
| 12 threads | 23.32 s | 261 MB | 9,839,878 |
| 16 threads | 20.97 s | 262 MB | 9,839,878 |

- 2.2 GiB, index only, 16 threads: exit 0, 94.78 s, peak working set 295.2 MB (ceiling 500 MB),
  43,295,458 rows, equal to the status total. Single thread, same code path: 367.98 s.
- Byte identity, 10 MiB seed 7: 4 of 4 with envelopes and 3 of 3 index only, at the default,
  1, 2 and 8 threads. Index rows: 192,187 at every count. Summaries equal to the pre-change
  binary except `duration_ms`.
- Hour 00 (1,017,761 records): index row digests equal at 1, 2 and 8 threads, and the four output
  files equal. The single-hash value at 1 thread is
  `5f7e627b1ed28e964f94201c1e62c45081949ea1e09f0aeff43689f1c763a7f4`, the same as the A2 run.
- `decode` output: SHA-256 `7724EF4A...C8C3F4C`, equal to the baseline `envelopes.ndjson`.
- CLI `extract` on frames 100 to 900 of the 10 MiB file: equal outputs at 1 and 8 threads.
- `--threads 0` and `--threads 65`: exit 2, no output folder created.
- Mutation check (batch frames applied in reverse order, in a scratch copy): the four
  identity tests fail.
- Checks: `cargo fmt --check`, `clippy -D warnings`, workspace tests (384 passed), core tests
  with all features (181 passed).

## Consequences

- `clean` and `extract` use up to 16 threads by default on this machine. Output bytes are the
  same for every count.
- The writer is now the limit. The DuckDB append is most of its time (estimate: 14 s of the
  21 s at 512 MiB). A separate index thread (design O) is not built.
- One change in error order: within one frame, index appends now run before that frame's
  envelope writes. If both fail in the same frame, the error reported may differ. Both still
  exit 1, and no output is written differently when nothing fails.
- The ignored-test check in `.github/workflows/build.yml` compared lines ending in `: test` with
  bare names, so it could not pass. It now strips the suffix (checked locally: seven names on
  each side).

## Open and known gaps

From the gate (not blocking):
- The budget test checks that the envelope budget refuses lines. It does not check the
  faults-file budget.
- `index_only_rows_equal_at_threads_1_and_8` compares rows and aircraft, not `summary.json` or
  `run.json`.
- The fixture never reaches the 64 KiB batch limit (its frames are small), so only the 512-frame
  limit is tested. The real recordings reach it.
- `threads_rows_equal_on_a_real_recording` passes without printing a result when
  `FM_THREADS_PCAP` is not set. It is ignored in ordinary runs and listed in the baseline.
- The digest in that test is SHA-256 of a SHA-256 (the helper hashes its input again). Equal
  values across thread counts are still a valid check.
- The error paths (a writer error, a worker panic, a reader panic, a failed spawn, an aborted
  reader) were read in the code, not run.
- Peak memory with envelopes written was not measured at 2.2 GiB.

Open decisions:
- Design O (index writer on its own thread): not built. Needed only if the writer becomes the
  limit at a higher thread count.
- The DuckDB bundled licence choice: decided 2026-12-03 (mbedtls Apache-2.0, zstd BSD-3-Clause). See `THIRD_PARTY_NOTICES.md`.
- The viewer's record limit (`MAX_RECORDS`, 5,000,000 keyed records) still applies to the viewer.

## Not verified

- Timings on any other machine.
- Behaviour where `available_parallelism` reports 1 (the sequential path; read, not run).

# ADR-001 addendum 9: selective re-run with `flightmind extract`
Source: Opus-Architect design (2026-12-02), approved by Kool with the recommended options:
1. Extract walks from the start of the file and skips decoding before the first frame.
2. Extract's run.json hashes only the bytes of the region, not the whole input.

## Rules
- `flightmind extract <INPUT> --out <DIR> --first-frame A [--last-frame B]` decodes frames A to B, inclusive, counted from 0. Without `--last-frame` the region runs to the end of the file.
- Frames before A are read for framing and skipped: no decode, no output. Parsing stops after frame B: no frame after B is parsed. The reader may already have buffered up to 1 MiB past B from disk (the reader buffer is 1 MiB).
- Regions are whole frames. Each frame's output equals the whole-file run's output for that frame.
- Outputs are the same set as `clean` (clean.pcap, quarantine.pcap, faults.jsonl, summary.json, run.json, and envelopes.ndjson with `--envelopes`). They are written to a new or `--force`-replaced folder.
- Extract's run.json has a `region` object: `first_frame_requested`, `last_frame_requested`, `first_frame`, `last_frame`, `frames_skipped`, `start_offset`, `end_offset`, `first_ts_ns`, `last_ts_ns`, `ended_at` (`last_frame`, `eof` or `stop_fault`), `input_bytes`, and `sha256` (SHA-256 of the input bytes from `start_offset` up to `end_offset`; null when no frame was decoded).
- Extract's run.json has no `input` hash of the whole file (the `input` key is absent). `clean` is unchanged: its run.json keeps `input` and has no `region` key.
- The `region` field is not in `clean`'s output.
- Exit codes are the same as addendum 8: 0 complete, 1 I/O or internal, 2 usage, 3 file-level stop, 4 budget reached. Usage errors are `RegionInvalid` (first after last, checked before any folder is created) and `RegionOutOfRange` (first past the last frame: no frame decoded and no stop). `RegionOutOfRange` is known only after the walk, so `--out` exists by then and stays, empty if it was new. The run removes the `.partial` files it created and changes nothing else: an earlier run's outputs in that folder, run.json included, stay as they were, with or without `--force`.
- With `--force`, the old run.json is removed after the input is read and just before the first output is renamed, in both `clean` and `extract`. A run that fails before that point keeps the old run.json, and the outputs it lists are unchanged. `clean` output bytes are unchanged by this. This supersedes any earlier text on when `--force` removes run.json.
- A file-level stop before or inside the region gives exit 3, with `ended_at` `stop_fault`.
- Budgets (`--max-fault-bytes`, `--max-envelope-bytes`) apply to the region's envelopes only. Frame indexes in `budget_reached_at_frame` are the original indexes.
- `--last-frame` past the end of the file runs to the end and prints `flightmind: region ends at frame <n>, before --last-frame <B>` to stderr. Exit code is unchanged.

## Measured (2026-12-02, one run each, release build)
- Hour-00 recording (1,017,761 frames, 112,440,076 bytes): full `clean` 32.5 s. Extract of the last 1,000 frames 0.1 s.
- Byte identity: `clean` on a 10 MiB generated file gives the same SHA-256 for all four outputs before and after this change.
- Hour-00 real_sample test passes.

## Not doing
- A checkpoint index for seeking. Walking from the start is correct by construction; a seek index is a later decision if the skip cost matters.
- Selection by time range. Pcap timestamps are not guaranteed to increase, so a time range is a filter, not a region.
- Merging region output into an earlier run's folder. Each extract writes its own folder.
- Extract for `decode`.
- `raw_ref` in Plan B. It is not in the planb provenance schema today.

## Open
- Mutation check done: four temporary breaks in clean.rs each make at least one extract test fail (m1 by 8 tests, m2 by 5, m3 and m4 by 1 each). Log: fm-run\extract-mutation\results.md (not in the repo).
- Gap A test: extract_force_first_past_eof_keeps_old_outputs, plus the partial-file check in extract_first_past_eof_is_usage_error. Mutation checks mA1 (no partial cleanup) and mA2 (run.json removed before reading) each fail these tests.
- Gap B tests: extract_fault_budget_keeps_region_prefix_of_whole_file and extract_envelope_budget_keeps_region_prefix_of_whole_file. They check that a budget hit inside a region writes the whole-file run's region lines up to the first refused line, with exact counters and original frame indexes. Mutation check mB1 (budget comparison made strict) fails both.
- Byte identity after the change: the 10 MiB seed-7 file (input SHA-256 718DE593...) gives the same four output hashes as before the change. Note: the envelope lines record the input file name, so the file must have the same name for the hashes to match.
- Not yet verified: extract on UDP or CAT021 frames at the boundaries of a file with faults in the region, beyond what `tests/extract.rs` covers.

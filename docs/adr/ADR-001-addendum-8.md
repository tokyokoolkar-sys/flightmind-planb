# ADR-001 addendum 8: bounded faults.jsonl and envelopes.ndjson

Source: Opus-Architect design, gate-6 disk finding, with Kool's decisions (2026-12-02):
1. Yes to the limit design.
2. The "exact byte offsets for every fault" rule in the plan's Done means gets the exception below.
3. A new exit code for "limit reached".
4. Default limit 1 GB (applies to faults.jsonl and envelopes.ndjson; the lead reads "1GB" as the limit for both files).

## Rules

- Per-frame cap: faults.jsonl holds at most 64 RECOVERED and 64 QUARANTINED envelopes per frame, in decode order. The cap counts each status separately, so a block's QUARANTINED tail is written even after 64 RECOVERED lines.
- Cap line: a frame over the cap gets one extra line after its last envelope: an envelope with code WARN_FAULT_LINES_SUPPRESSED (severity warning), status QUARANTINED, null block and record indexes, null spans and raw_hex, detail "N RECOVERED and M QUARANTINED envelopes of this frame are not in faults.jsonl (cap 64 per status per frame); summary.json counts every record", and a new optional top-level property suppressed: {recovered, quarantined}. The cap line is not counted in faults_by_code and is never written to envelopes.ndjson.
- Byte budget: --max-fault-bytes <BYTES> bounds faults.jsonl and --max-envelope-bytes <BYTES> bounds envelopes.ndjson. Both default to 1,073,741,824 (1 GB). A line is written only if it fits whole. After the first line that does not fit, nothing more is written to that file.
- New exit code 4: the run completed, but a budget was reached (some envelopes were not written). run.json and summary.json say which budget and where. Exit codes: 0 complete, 1 I/O error, 2 usage, 3 file-level stop (incomplete), 4 budget reached.
- Counters do not change: frames_*, records_by_status and faults_by_code count every record and fault.
- faults_output (summary.json and run.json) has: max_bytes, frame_line_cap (64), envelopes, envelopes_written, suppressed_by_frame_cap, suppressed_by_budget, cap_lines_written, cap_lines_suppressed, lines_written, bytes_written, budget_reached, budget_reached_at_frame. envelopes_output has the same shape for envelopes.ndjson (max_bytes, envelopes, envelopes_written, suppressed_by_budget, bytes_written, budget_reached, budget_reached_at_frame).
- Disk full: I/O error, exit 1, naming the output path. No run.json. .partial files kept; the next run removes them.
- Schema: optional top-level suppressed added in place at version 1.0.0. Additive; existing envelopes unchanged (addendum 4 and 7 precedent).
- Done means exception: "writes faults.jsonl with exact byte offsets for every fault" is read as "except envelopes over the per-frame cap or a byte budget, which run.json counts (addendum 8)".

## Not doing
Caps on flightmind decode; a frame-cap flag; size suffixes; free-space checks; compression; a separate limit for the cap line.

## Plan (summary; the worker builds it)
1. fault.rs: WarnFaultLinesSuppressed (WARN_FAULT_LINES_SUPPRESSED, Warning severity); envelope.rs: Suppressed struct, optional suppressed field (skip when None), Envelope::lines_suppressed; schema: optional suppressed property; envelope_schema test.
2. clean.rs: FRAME_LINE_CAP = 64, DEFAULT_MAX_BYTES = 1 GB; CleanOptions gets max_fault_bytes and max_envelope_bytes (Option<u64>); FaultsOutput and EnvelopesOutput structs; per-frame FrameLines counters; emit applies cap, then budget; write_fault_line and write_envelope_line check the whole-line fit; cap_line emits the cap line; summarize checks the invariants; run_clean checks faults.jsonl bytes equal bytes_written before writing summary.json.
3. CLI: --max-fault-bytes and --max-envelope-bytes; stderr messages naming the budget; exit 4 when a budget was reached.
4. Tests: examples/gen_tail_failed.rs two_frames test becomes 132 faults.jsonl lines (66 per frame: 64 RECOVERED, 1 QUARANTINED tail, 1 cap line with recovered 32680); zero-budget test; small-budget test; tests/clean.rs cap-boundary tests (64 exact, 65 gives a cap line); CLI exit 4 test.
5. Measure: gen_tail_failed --frames 10 gives 660 faults lines, under 1 MB; real recordings give suppressed_by_frame_cap 0.
6. ADR: addendum 7 disk bullet superseded by this addendum; core-codec Output files and the embedded schema updated.

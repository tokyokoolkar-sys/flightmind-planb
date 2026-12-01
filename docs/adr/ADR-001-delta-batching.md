# ADR-001 delta: memory ceiling and batching

Source: Opus-Architect answer, 2026-12-01, to Kool's note that CAT021 files are large and the 500 MB ceiling may need batching. This file is a condensed copy of that answer. The full text was given in the chat session and is not saved elsewhere.

Status: approved by Kool with the three picks below. Build not started.

## Answers

(a) Streaming keeps memory under 500 MB for any file size, if these rules hold:
- The pcap-parser read buffer is fixed at 1 MiB and never grown. A block larger than the buffer gives `BufferTooSmall`.
- Output writers are `BufWriter` with 1 MiB buffers.
- The "every input frame exactly once" check uses running counters and a lockstep verifier, not a set or list of frame ids or hashes. A HashSet of 19M indices is about 290 MB (estimate).
- Faults are not collected in a Vec. The summary holds counters only.
- Per-flow statistics are capped at 1,024 flows, with the rest in `other_flows`.
- pcapng interface list is capped at 65,536 entries.
- Each frame is dropped after it is emitted.
- The input file is never read whole or memory-mapped.
- Estimated peak: 30 to 80 MB (estimate, measured by step N4).

(b) No batching into separate pieces. Restart on crash, not resume:
- Outputs are written as `<name>.partial`.
- `run.json` is written last and marks a complete run. It holds counts, input size and SHA-256, and each output's SHA-256.
- Rename order on success: `faults.jsonl`, `quarantine.pcap`, `clean.pcap`, then `run.json`.
- A run that crashed after some renames leaves final outputs without `run.json`. A rerun without `--force` refuses (exit 2) and names the existing file; `--force` replaces them. A full run takes about 1 to 3 minutes for 2 GB (estimate).

(d) Batching is not needed at 2 GB or beyond. Offsets must be u64 everywhere.

## Plan changes (delta)

- **D1 (reader):** fixed 1 MiB reader. File-level faults: ERR_UNFRAMED_TAIL when the input ends inside a record or block after the file header was read; ERR_PCAP_RECORD_TOO_LARGE when a record is larger than the 1 MiB buffer and the input continues past the buffer; ERR_PCAP_FILE_CORRUPT for more than 65,536 interfaces and every other structural fault. Each stops reading. The run then ends with complete false, unframed_tail {offset, length} (offset = the fault file_offset; length = input size minus offset) and stop_fault. The reader takes a File, never a memory map. Check: cargo test -p flightmind-core reader::.
- **D2 (writer):** `.partial` outputs with SHA-256 hashing. `run.json` with counts, hashes, `complete`, `unframed_tail`. Invariant `frames_in == clean + passthrough + quarantined` checked before `run.json`. Existing outputs are not overwritten without `--force`. Check: `cargo test -p flightmind-core writer::`.
- **D3 (exactly-once verifier):** `testkit::verify::verify_partition(input, clean, quarantine)` streams the three files in lockstep and holds one frame per file, so memory is constant. Each input frame must equal the next frame of `clean` or, failing that, of `quarantine` (same timestamp, original length and bytes). It returns Ok(PartitionReport) or the first failure: Lost { frame_index } when an input frame matches neither next frame, and Extra { file, frame_index } when an output still holds frames after the input ends. Dropped, changed, reordered and duplicated frames all fail. A duplicate is reported as Extra when the copy is the last frame of an output, and otherwise as Lost at the first input frame that can no longer be placed. The verifier does not name the duplicated frame, because that needs a set of seen frames, which this check forbids. Built only with the testkit feature. Check: `cargo test -p flightmind-core --features testkit verify::`.
- **N1 (testkit and generator, new):** `gen_big --out <path> --target-bytes <u64> --seed <u64>`. Writes legacy pcap, 1,000-frame cycles (990 valid CAT021, 5 fault frames, 5 CAT048 frames). Prints counts as JSON. Check: a 10 MiB file, clean, then `cargo run --release -p flightmind-core --features testkit --example verify_partition -- <input> <out>\clean.pcap <out>\quarantine.pcap` prints ok frames=<N>, where N is the generator frames count.
- **N3 (peak-memory script, new):** scripts/measure-peak.ps1 samples PeakWorkingSet64 every 100 ms and prints exit code, elapsed seconds and peak MB (1 MB = 1,048,576 bytes). Check: a child pwsh that allocates a 200 MB byte array, writes one byte in every 4 KiB page, then sleeps 1 s, reports exit=0 and peak_working_set_mb above 200. Allocated pages that are never written are not in the working set, so the child must write them. A peak reached in the last 100 ms before a process exits can be missed; the child sleeps for that reason.
- **N4 (measured run, new, last before gate):** generate 220 MiB and 2.2 GiB files in `$env:FLIGHTMIND_SCRATCH`. Pass when both exit 0, big peak is below 500 MB, big peak is at most 1.5 times small peak, run.json counts match the generator, and verifier prints ok.

Quality bar additions: `cargo test -p flightmind-core --all-features` passes; no `read_to_end`, `fs::read`, memmap, or unbounded frame/fault collections outside tests and testkit.

Not doing: resume, parallel or batched decoding, progress bar, Parquet (Work Order 2).

## Kool's picks (approved 2026-12-01)

1. NDJSON envelope output is opt-in with `--envelopes <path>`, off by default.
2. Crash behaviour: restart from scratch, `run.json` as commit marker.
3. Gate at 2.2 GiB, plus one unguarded 4.5 GiB run (needs about 10 GB free disk), to test the 4 GiB boundary.

## Not verified

- All memory and timing figures are estimates until N4 runs.
- The 110 bytes per record figure comes from a KiroBrain compression report. Framing of that file is not confirmed as the same pcap format.
- Windows file cache is not counted in process working set (from memory).
- `PeakWorkingSet64` read after exit needs the `$p.Handle` workaround (from memory).

# ADR-008: the viewer reads index.duckdb
Status: built on branch `viewer-on-index`, not committed, not merged. The parity test passes on the team sample (11 aircraft) and on hour 00 (417 aircraft), with zero differences.
Date: 2026-12-04.
Decision: The viewer reads `index.duckdb` when a run folder has one. The browser server and the desktop app both do this, through `store::open_run`. For the browser server, a `--recording` that fails to link stops the server with exit status 2, because the run is opened before the server listens; the desktop app keeps the run open. A folder with only `envelopes.ndjson` keeps working through the envelope index. An index-only run needs its recording file. The file is linked at open (`--recording`) or chosen in a dialog, and it is never stored. `RecordingFile::open` checks its size and spec revision against `run.json`. A run made with overlays cannot be linked, because the viewer decodes with the built-in specs only.

## What changed
- Overlays (`store.rs`, `IndexStore::link`): `overlays` is read from the top level of `run.json`. A value above 0 refuses the link with HTTP 422 and the message "this run used overlays; its records cannot be re-decoded from the recording". The run stays open. A `run.json` without a usable `overlays` value (a non-negative integer) is refused with `run.json does not record a usable overlays count`.
- Line check (`store.rs`, `line_matches_row`): `record()` also compares the envelope line's `asterix.sac` and `asterix.sic` with the row, and its position (I131, else I130, `LAT/LON/value`) with the row's `lat` and `lon`, as exact f64 values. The line's `provenance.pcap_ts_ns` identifies the frame in the recording. The check compares that value, the position, the SAC/SIC and the ICAO24, and also the health status and time of day.
- Digest cache (`store.rs`, `IndexStore::digests`): a `Mutex<Option<Arc<...>>>` keeps only a successful build. A failed build is retried by the next question. Two questions may build the digests at the same time. The first stored result is kept, and both builds give the same answers.
- Connection limit (`store.rs`, `Gate`): at most 4 DuckDB connections are in use at once. A read waits on a `Condvar` until one is free. The idle pool still keeps at most 4 connections. The slot is released when the read ends, whether it succeeded or failed.
- Squawks: the index path lists every Mode 3/A code on an aircraft's points, the first four by the first point's (frame, block, record), the same rule as the envelope digest. The earlier list of emergency codes only is gone.
- Float parsing: `serde_json` has the `float_roundtrip` feature in `crates/flightmind-view/Cargo.toml`. This was already in the working tree before the final checks. Without it the envelope reader gave lat and lon values one unit in the last place off.
- Desktop startup (`crates/flightmind-desktop/src/lib.rs`, `current_or_startup_run`): a `--recording` at startup no longer stops the open. The folder opens without the recording, then the same `link_recording` step as the dialog runs. A failed link keeps the run open. The error text goes to stderr only, which a release window does not show. The window then asks for the recording. This is an open item, see below.

## Rowid check (F6)
`rowid_order_and_thinning_on_a_real_index` ran on `g22-t16-075551\index.duckdb`, release build:
- `rows=43243210` (track points), `backward_pairs=0`. In rowid order, (icao24, seq) never goes backwards, so the thinning assumption holds.
- The busiest aircraft is `4840d6`, with 43,243,210 points. `thin_fast_equals_fallback=true`: `track_thinned(icao, 19996)` returns 19,994 points equal to the reference rule.
- The reference is a SQL query in the test, not the private `thin_fallback`. The altitude clause was not exercised: this aircraft has no finite altitude, so the lowest and highest altitude seq are both NULL.

## Measurements
Parity, release, `backends_agree_on_a_recording`:

| Recording | Index rows | Records checked | Aircraft | Differences |
| --- | --- | --- | --- | --- |
| Team sample | 6,576 | 2,264 | 11 | 0 |
| Hour 00 | 1,017,761 | 22,319 | 417 | 0 |

Open timing on the 2.2 GiB index-only run `fm-run\p3\g22-t16-075551` (43,295,458 rows, recording `fm-run\p1\big-2g2.pcap`), final build. The test prints its input (`run=`, `recording=`, `index_rows=`). The two measurements below are separate processes of the same build, and are not paired row by row.

Totals, from the test's own printed output (`fm-run\p5\final-s7\timing-direct-2.txt`, three runs): 207.281, 202.538 and 203.791 ms.

Peak working set, measured by `scripts\measure-peak.ps1` (`fm-run\p5\final-s7\timing-peak-2-run1..3.txt`, three runs): 71.6, 69.3 and 71.4 MB. That script does not save the test's printed output, so no total is taken from it.
Bench (`bench_view_queries`, median of 3, open path = open, bounding box, tags, thinned track; final build, `fm-run\p5\final-s7\bench.log`): 4 threads 236.1 ms, 8 threads 152.0 ms, 16 threads 128.8 ms. The viewer opens with 8.

Byte identity (10 MiB seed 7): envelope run 4 of 4 hashes match `seed7-10mib.sha256`; index-only run 3 of 3 match. `run.json` from the new binary equals the one from `flightmind-pre-a2.exe` on the same arguments, after removing `duration_ms` and the whole `outputs."summary.json"` entry, whose hash and length depend on `duration_ms`. Equal in the final run (`fm-run\p5\final-s7\final.log`).

## Deviations from the implementation (each one, and its status)
1. `Backend::Index` holds `Box<IndexStore>` (clippy `large_enum_variant`). Accepted.
2. Bounding box, tag spans, the aircraft list and the tags are read once at open and cached. Accepted: this is the design.
3. A run whose index does not match `run.json` is refused at open. The browser server exits with status 2 and prints `flightmind-view-serve: index.duckdb does not belong to this run`, because it opens the run before it listens. The design said HTTP 422. The desktop app returns 422 with the same text. Accepted; whether the desktop window shows the text is open (see Not verified).
4. `budget_reached_at_frame` on an index run is null: index-only runs have no envelope budget. Accepted.
5. `ok_records` on the index backend is `records_by_status.OK` from `run.json` (all categories); `TrackIndex::ok_records` counts category 21 only. Accepted: only category 21 decodes, and the parity test shows no difference.
6. Link failures: WrongSize and SpecMismatch give 422; other fetch errors give 500. Accepted.
7. The Ask digest cache kept a failed first build, so every later question failed until restart. Fixed (a success only is kept; a failure is retried). No test injects the failure: open.
8. Desktop: `current_or_startup_run` is async; `open_dir_with` keeps its old signature. Accepted.
9. The mismatch test copies a one-frame index into a folder whose `run.json` belongs to a three-frame run, because tests have no DuckDB write API. Accepted.
10. The track thinning guard checks only the rows it returns, so it relies on rowids following `(icao24, seq)`. Checked on the 2.2 GiB index: no backward pair in 43,243,210 points, and the fast path equals the reference rule. Verified for this index. The altitude clause is not exercised by it.
11. DuckDB memory: `max_memory` is set to 192 MB in the open configuration. Accepted.
12. Not verified in this build: the recording dialog, `--recording` at startup and its error text in a real window; a live Ask call; parity on the 2.2 GiB recording (parity was run on the team sample and hour 00 only). Open.

Items 1 to 12 are the list from the step 5 report, as the gate round recorded it. The report itself is not in the repository.
## Not verified
- The recording dialog, `--recording` at startup, and the link-error text in a real window. The desktop tests do not cover startup with a recording. The error is written to stderr, which a release window does not show, so the user sees only the dialog.
- A failed first digest build being retried. No test injects that failure.
- The 4-connection limit under concurrent load.
- The altitude points of the thinning rule on a real index (see the rowid check).
- Parity and timing on the 4.5 GiB recording.
- A live Ask call. No key was used.
- Window timing. The timing test calls the library, not the window.

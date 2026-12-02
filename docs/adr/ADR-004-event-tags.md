# ADR-004: emergency squawk tags, and a full-hour default for envelopes
Status: built and checked on 2026-12-02. Not yet committed. Kool accepted the plan and the recommended choices on 2026-12-02. Supersedes the envelope half of the default in ADR-001 addendum 8 (the faults.jsonl default is unchanged).

## Decisions (approved by Kool, 2026-12-02)
1. Where detection runs: in the viewer's index, as it loads (`crates/flightmind-view/src/detect.rs`, called from `index.rs`). No new file, no second pass, no change to core output.
2. Default envelope budget: 8 GiB (`DEFAULT_MAX_ENVELOPE_BYTES`, 8,589,934,592). The faults.jsonl default stays at 1 GiB. A budget cut still exits 4 with the stderr line.
3. Records that count: OK and RECOVERED. QUARANTINED records are never tagged.
4. One record is enough to tag an aircraft. The chip shows the count.

## Rules
- A record is tagged when `asterix.items.I070.MODE3A.value` is exactly `7500`, `7600` or `7700`, and the record is category 21 with status OK or RECOVERED.
- Tag names: `squawk_7500`, `squawk_7600`, `squawk_7700`. Labels: "Emergency squawk 7500", "... 7600", "... 7700". Meanings: 7500 unlawful interference, 7600 radio failure, 7700 general emergency. The 7700 and 7500 meanings were checked against FAA AIM 4-1-20 and 6-2-2. The 7600 meaning is from the team notes only, not from an ICAO text.
- A tagged record with no ICAO24, or whose aircraft has no track point, counts in `tag_records_unlisted`. Duplicate lines count each time (as `ok_records` does).
- The aircraft list puts tagged aircraft first. Each entry has a `tags` array in kind order. The run summary has `tagged_aircraft` and `tag_records_unlisted`.
- The viewer shows a tag filter (OR across selected tags), a chip on each tagged row, and a banner when `tag_records_unlisted` is above zero.

## Known limit
- An aircraft whose only lines are RECOVERED has no track point (track points still come only from OK lines), so it is not listed; its tags count in `tag_records_unlisted`. Hour 00 has no RECOVERED lines, so this did not affect the checks. Ask if RECOVERED lines should create track points.

## Checks (2026-12-02)
- Byte identity: `clean` on the 10 MiB seed-7 file (input SHA-256 718DE593...) gives the four baseline hashes (`extract-gate\byte-identity-before.txt`). `run.json` shows `max_bytes` 1,073,741,824 for faults and 8,589,934,592 for envelopes.
- `flightmind clean --help` shows the 8 GiB default for `--max-envelope-bytes` and 1 GiB for `--max-fault-bytes`.
- Team sample (synthetic, CC0, copied to `fm-run\detect`): clean gives 6,576 OK records and 300 squawk records. The viewer's real-run test prints `f0d104 DEMO104 squawk_7700=300`, `tagged_aircraft=1`, `tag_records_unlisted=0`, 11 aircraft. The count of 300 matches a text search of the file.
- Fixture test `team_sample_demo104_is_tagged_squawk_7700` (nine unedited lines in `crates/flightmind-view/tests/fixtures/sample-7700`): DEMO104 first with one tag, `squawk_7700`, 3 records; DEMO101 untagged.
- Hour 00, default clean (no budget flag): exit 0, 1,017,761 envelopes, 3,054,805,038 bytes, `budget_reached` false.
- Hour 00 has 0 records with 7500, 7600 or 7700 (text search). The viewer's real-run test: `index_open_ms=24485` (limit 29,400), 417 aircraft, `tagged_aircraft=0`, `tag_records_unlisted=0`.
- Workspace: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` exit 0. View tests pass. UI: typecheck exit 0, 54 tests pass, build exit 0.

## Not verified
- The chips, toggles and banner in a real window (human check H10: open `fm-run\detect\sample` in the desktop app; DEMO104 is first with "Emergency squawk 7700 · 3 records"; the 7700 filter shows only DEMO104).
- Hour 00 has no emergency squawk, so the tag path on a real recording is not shown; the sample covers it.
- Other event rules (go-around, holding) are not built.
- The sample is synthetic; a real recording may carry squawk values that are not in the list above.

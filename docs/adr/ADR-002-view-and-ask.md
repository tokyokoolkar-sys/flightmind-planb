# ADR-002: trajectory view and question pill (flightmind-view)
Status: built and tested on 2026-12-02. Not yet committed. Source: Opus-Architect design, approved by Kool with the recommended options.

## Decisions (approved by Kool, 2026-12-02)
1. UI stack: a local server, `flightmind-view`, with a TypeScript and React page in the browser. Not a desktop shell, and the team's web code is not copied. (Reversed on 2026-12-02 by ADR-003: the viewer is now a Tauri desktop app. The browser version stays.)
2. New packages: approved. Rust: ureq, tiny_http, getrandom (plus serde, serde_json, thiserror already in use). npm: react, react-dom, maplibre-gl, vite, typescript, vitest and their type packages, all pinned with --save-exact.
3. API key: from the environment only (ANTHROPIC_API_KEY). Never written to a file, a log, a reply or the page. Use a separate key with a spend limit.
4. What the model sees: decoded fields only. The aircraft summary and the selected aircraft's track, thinned to at most 400 points, with a limit of 150,000 characters. No raw hex.
5. raw_ref form: `<source_file>:<frame>.<block>.<record>`, computed when a record is read. The envelope schema and flightmind-core do not change.
6. Event selection: Plan B has no events and no detectors. The list selects aircraft, with the same list, filter, click, map-fit and point-click rules as the team demo. The question is scoped to the selected aircraft.

## Rules
- The server binds 127.0.0.1 only. Each start prints one URL with a random 128-bit session token (`?t=`). Every `/api` request must send that token in `X-Flightmind-Token` and the local `Host` value, or it gets 403. No CORS headers are sent.
- The Claude call runs in the server. The API base is a constant (https://api.anthropic.com). It is not read from the environment.
- Question route (`POST /api/ask`): body over 4096 bytes gets 413. A question that is empty after trimming, or over 500 characters, gets 422. An unknown icao24 gets 422. The sixth model call in any 60 seconds gets 429 and makes no call. With no key, the reply is status `error` and no call is made. With no OK records, the reply is `not_enough_evidence` and no call is made.
- The model must answer as JSON that matches the schema in `evidence::answer_schema`. Each citation must be a raw_ref that was in the context sent. Other citations are dropped, and a claim with no citation left is dropped. If no claim survives, the answer is "Not enough evidence in the loaded recording to answer that."
- `/assets/<name>` serves only plain names (letters, digits, `.`, `_`, `-`, not starting with a dot). Other names get 404.
- Request: `anthropic-version: 2026-10-21` (Anthropic docs, 2026-12-02). `output_config.effort` is `medium`. `output_config.format` is `json_schema`. Output limit 2048 tokens. Timeout 30 seconds.
- Each model call writes one usage line to stderr: `ask: model=... input_tokens=... output_tokens=... cache_read_input_tokens=... ms=...`. No text of the question or the answer is logged.

## Decisions taken during the build (not in the design)
- TLS: `ureq` with the `native-tls-no-default` feature. Its default `rustls` feature pulls `webpki-roots` (CDLA-Permissive-2.0), which `deny.toml` does not allow. `deny.toml` was not changed. The `native-tls` feature brings in `webpki-root-certs`, which has the same licence, so the `-no-default` variant is the one used.
- Argument parsing is hand-written in the binary. The design named clap, but no new dependency was needed for three options.
- `AskStatus` and `AskAnswer` derive `Serialize` (serde with derive), so the server can send them as JSON.
- `prompt::thin` is public so that the track route uses the same thinning rule as the model context.
- The UI's vitest include pattern covers `.tsx` tests.

## Measured (2026-12-02)
- Hour 00, 20,000 frames: `extract` 20,001 frames, envelopes 60,195,742 bytes. The index loads 20,001 records and 217 aircraft in a debug test run of about 2.4 s.
- Hour 00, whole recording, `clean` with an 8 GiB envelope budget: 1,017,761 envelopes, 3,054,805,038 bytes (2.85 GiB). A default `clean` run (1 GiB envelope budget) stops at frame 357563 and exits 4, so the viewer would see only the first part of the hour. Use `--max-envelope-bytes` for the viewer. Measured 2026-12-02.
- `flightmind-view` on that full run (release build): ready after 28.2 s, peak working set 146.5 MB.
- Byte identity of `clean` on the 10 MiB seed-7 file: the four output hashes match `extract-gate\byte-identity-before.txt`.
- Ask latency and input token counts: not measured yet (needs a live call, which needs Kool's go-ahead for API spend).

## Not done
- Commit and push (needs Kool's yes).
- The live run with the real key, and the screenshot of the pill (needs Kool's go-ahead for API spend).
- A check of the Ctrl+Space behaviour with a Japanese IME on Kool's machine.
- Tests that open the page in a browser.
- Detectors, vector search, voice, live feeds.

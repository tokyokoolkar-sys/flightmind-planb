# ADR-003: viewer as a desktop app (flightmind-desktop)
Status: built and checked on 2026-12-02. Not yet committed. Kool approved the plan and each decision on 2026-12-02. The human checks in the last section are still open.

## Decisions (approved by Kool, 2026-12-02)
1. Tauri version: stable `tauri =2.13.0` with `tauri-build =2.8.0`. Not the 3.0 alpha.
2. Architecture: the window calls Rust through Tauri commands. No HTTP server and no port in the desktop app. The browser version keeps its server, token and Host check.
3. Run folder: a native folder dialog (`rfd =0.18.0`). A folder given on the command line also opens.
4. Names: the desktop app is `flightmind-view.exe`. The browser binary is now `flightmind-view-serve.exe`.
5. Usage log: `ask: model=... input_tokens=...` lines are appended to `ask-usage.log` in the app's log folder, because the desktop exe has no console. The lines hold no key and no question text.
6. Licences: six crates are excepted by name in `deny.toml`: `option-ext`, `cssparser`, `cssparser-macros`, `dtoa-short` and `selectors` (MPL-2.0), and `target-lexicon` (Apache-2.0 WITH LLVM-exception). The allow-list is unchanged.
7. Key for the live check: set `ANTHROPIC_API_KEY` in the PowerShell session the app is started from. A plain double-click shows the key is not set, and makes no call.
8. Installs: Tauri and its build tool, `rfd`, and `@tauri-apps/api` 2.13.0 (exact).

## What changed, and why it differs from the plan
- Licence step: the first check rejected the six crates above. Option 1 (exceptions by name) was approved.
- `webpki-root-certs` (CDLA-Permissive-2.0) appeared in the workspace once Tauri was added. It came through a dev-dependency of `flightmind-core`, `jsonschema` 0.63.2, whose HTTP feature pulled in `reqwest` with rustls. Tauri's `reqwest` feature merged with it. Kool approved turning off that HTTP feature in core's dev-dependency: `jsonschema = { version = "0.63.2", default-features = false, features = ["idna", "resolve-file"] }`. This changes the test build only. The shipped `flightmind` binary is unchanged, and the core tests pass.
- `flightmind-view`'s `src/session.rs` now holds the HTTP-free request logic. `server.rs` calls it. The browser tests (`tests/server.rs`) are unchanged.
- The UI has a desktop path (`DesktopApp.tsx`, `tauriApi.ts`). `main.tsx` uses Tauri's `isTauri` to choose the path. The browser path is unchanged.

## Checks run (2026-12-02)
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace`: 25 result lines, no failures.
- `cargo deny check licenses`: `licenses ok`.
- UI: 46 tests pass, typecheck and build exit 0.
- Byte identity: `clean` on the 10 MiB seed-7 file gives the four baseline hashes (`extract-gate\byte-identity-before.txt`).
- Release exe: `flightmind-view.exe` is 10,242,560 bytes. It was copied alone to `fm-run\desktop-check-1`, with the UI folder renamed away during the run. It opened a window titled "FlightMind View" and kept running, both with a run folder argument and with none.
- WebView2 runtime on this machine: 158.0.4370.45 (registry key `EdgeUpdate\Clients\{F3017226-...}`).

## Not verified (human checks, Kool's machine)
- H1: the start screen shows the "Choose run folder" button.
- H2: choosing a run folder shows its aircraft list, and the count matches the browser version.
- H3: selecting an aircraft draws its track on the map. OpenStreetMap tiles load inside the window (not checked).
- H4: clicking a track point opens the record dialog.
- H5: with no key set, Ctrl+Space opens the pill and returns "ANTHROPIC_API_KEY is not set", with no call and no usage line.
- H6: with the key set in the PowerShell session and one approved paid call, the answer and its citations appear. The usage line is written to `ask-usage.log`, and the key text is not in that file.
- H7: cancelling the dialog keeps the start screen. A folder without `envelopes.ndjson` shows the error.
- H8: Ctrl+Space with a Japanese IME on (still open from ADR-002).
- H9: a second Windows machine with no repo and no Rust (optional).

## Not checked
- Whether the Tauri window sends the CSP that the map tiles need (the CSP in `tauri.conf.json` is a guess; `csp: null` is the fallback if tiles fail).
- The log folder path (`%LOCALAPPDATA%\com.flightmind.view\logs\`, from memory).
- The Ctrl+Space shortcut inside WebView2.

## Relation to earlier ADRs
ADR-002 decision 1 (browser page instead of a desktop shell) is reversed by this ADR. The rest of ADR-002 still applies: the key rule, the citation rule, the rate limit, and the context limits.

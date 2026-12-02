# Third-party notices

The spec files in crates/flightmind-core/specs/asterix-specs come from zoranbosnjak/asterix-specs under the BSD-3-Clause license. The full license text follows.

Copyright (c) 2019, KZPS

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.

    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.

    * Neither the name of the copyright holder nor the names of other
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


# Services and libraries used by flightmind-view
flightmind-view (crates/flightmind-view) uses these third-party services and libraries. Licences are the ones reported by `cargo info`, `npm view` and `cargo deny check licenses` on 2026-12-02.

Services
- Anthropic Claude API (https://api.anthropic.com/v1/messages). Model: claude-haiku-5-5 by default, or FLIGHTMIND_LLM_MODEL. Used only for the question pill. The key comes from ANTHROPIC_API_KEY. The request sends the decoded fields of the selected recording, not raw bytes.
- OpenStreetMap raster tiles, shown on the map. Attribution: (c) OpenStreetMap contributors, licensed under the ODbL.

Rust crates (crates/flightmind-view)
- ureq 3.5.2, MIT OR Apache-2.0. HTTPS client, native-tls feature without bundled root certificates (uses the operating system store).
- tiny_http 0.12.0, MIT OR Apache-2.0. Local HTTP server.
- getrandom 0.4.3, MIT OR Apache-2.0. Session token.
- serde 1, MIT OR Apache-2.0; serde_json 1, MIT OR Apache-2.0; thiserror 2, MIT OR Apache-2.0.

npm packages (crates/flightmind-view/ui)
- react 19.3.1 and react-dom 19.3.1, MIT.
- maplibre-gl 6.20.0, BSD-3-Clause. Map rendering.
- vite 8.4.0, MIT; @vitejs/plugin-react 6.3.0, MIT (build only).
- typescript 7.0.2, Apache-2.0; vitest 5.1.2, MIT (build and tests only).
- @types/react and @types/react-dom 19.x, MIT (types only).

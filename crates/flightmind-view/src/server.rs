//! The local HTTP server for the view (ADR-002 step 4). It listens on 127.0.0.1 only. Every `/api`
//! request must carry the session token in `X-Flightmind-Token` and the local `Host` value. The
//! Claude call runs here, so the API key never reaches the page. The logic behind each route
//! lives in [`Session`], which does no HTTP.
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use serde::Deserialize;
use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response, Server};

use crate::claude::{ApiKey, ClaudeClient};
use crate::session::{AskLimiter, Failure, Session};
use crate::store::Backend;

/// Largest request body accepted for a question, in bytes.
const MAX_BODY_BYTES: usize = 4096;

/// Name of the header that carries the session token.
const TOKEN_HEADER: &str = "X-Flightmind-Token";

/// A reply to one request.
type Reply = Response<io::Cursor<Vec<u8>>>;

/// The shared state of one view session.
pub struct ViewState {
    session: Session,
    limiter: AskLimiter,
    token: String,
    host: String,
    ui_dir: PathBuf,
}

impl ViewState {
    /// State for a server bound to 127.0.0.1 on `port`, serving the UI from `ui_dir`.
    pub fn new(
        backend: impl Into<Backend>,
        token: String,
        port: u16,
        ui_dir: PathBuf,
        key: Option<ApiKey>,
        client: ClaudeClient,
    ) -> ViewState {
        ViewState {
            session: Session::new(backend, key, client),
            limiter: AskLimiter::new(),
            token,
            host: format!("127.0.0.1:{port}"),
            ui_dir,
        }
    }
}

/// Serves requests until the listener closes. Each request runs on its own thread.
pub fn serve(server: Server, state: Arc<ViewState>) {
    for request in server.incoming_requests() {
        let state = Arc::clone(&state);
        thread::spawn(move || {
            let mut request = request;
            let reply = route(&state, &mut request);
            let _ = request.respond(reply);
        });
    }
}

/// The body of a question request.
#[derive(Deserialize)]
struct AskBody {
    question: String,
    #[serde(default)]
    icao24: Option<String>,
}

/// Picks the handler for one request.
fn route(state: &ViewState, request: &mut Request) -> Reply {
    let method = request.method().clone();
    let url = request.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
    if path.starts_with("/api/") && !authorised(state, request.headers()) {
        return json_reply(403, &json!({"error": "forbidden"}));
    }
    match (&method, path) {
        (Method::Get, "/") => index_page(state),
        (Method::Get, p) if p.starts_with("/assets/") => {
            asset(state, p.trim_start_matches("/assets/"))
        }
        (Method::Get, "/api/run") => json_reply(200, &state.session.run_summary()),
        (Method::Get, "/api/aircraft") => json_reply(200, &state.session.aircraft_list()),
        (Method::Get, "/api/track") => track(state, query),
        (Method::Get, "/api/record") => record(state, query),
        (Method::Post, "/api/ask") => ask(state, request),
        _ => json_reply(404, &json!({"error": "not found"})),
    }
}

/// True when the request carries the session token and the local host name.
fn authorised(state: &ViewState, headers: &[Header]) -> bool {
    let token_ok = header_value(headers, TOKEN_HEADER).is_some_and(|value| value == state.token);
    let host_ok = header_value(headers, "Host").is_some_and(|value| value == state.host);
    token_ok && host_ok
}

/// The value of the first header named `name`.
fn header_value(headers: &[Header], name: &'static str) -> Option<String> {
    headers
        .iter()
        .find(|header| header.field.equiv(name))
        .map(|header| header.value.as_str().to_string())
}

/// A JSON reply with status `status`.
fn json_reply(status: u16, value: &Value) -> Reply {
    let mut response = Response::from_data(value.to_string().into_bytes()).with_status_code(status);
    if let Ok(header) = Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    ) {
        response = response.with_header(header);
    }
    response
}

/// A reply with a file's bytes and the content type for its name.
fn bytes_reply(bytes: Vec<u8>, content_type: &str) -> Reply {
    let mut response = Response::from_data(bytes);
    if let Ok(header) = Header::from_bytes(&b"Content-Type"[..], content_type.as_bytes()) {
        response = response.with_header(header);
    }
    response
}

/// Maps a session result to a reply: the value with status 200, or the failure's status and
/// message.
fn reply_from(result: Result<Value, Failure>) -> Reply {
    match result {
        Ok(value) => json_reply(200, &value),
        Err(failure) => json_reply(failure.status, &json!({"error": failure.message})),
    }
}

/// The content type of a file, by its extension.
fn content_type_of(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        Some("png") => "image/png",
        _ => "application/octet-stream",
    }
}

/// The UI's start page.
fn index_page(state: &ViewState) -> Reply {
    match std::fs::read(state.ui_dir.join("index.html")) {
        Ok(bytes) => bytes_reply(bytes, "text/html; charset=utf-8"),
        Err(_) => json_reply(
            404,
            &json!({"error": "the UI is not built; run npm run build in crates/flightmind-view/ui"}),
        ),
    }
}

/// A file under the UI's `assets` folder. Only plain names are read: no folder parts, and no
/// name that starts with a dot.
fn asset(state: &ViewState, name: &str) -> Reply {
    let plain = !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-');
    if !plain {
        return json_reply(404, &json!({"error": "not found"}));
    }
    match std::fs::read(state.ui_dir.join("assets").join(name)) {
        Ok(bytes) => bytes_reply(bytes, content_type_of(name)),
        Err(_) => json_reply(404, &json!({"error": "not found"})),
    }
}

/// The track of one aircraft, from the `icao24` query parameter.
fn track(state: &ViewState, query: &str) -> Reply {
    let Some(icao24) = query_param(query, "icao24") else {
        return json_reply(400, &json!({"error": "icao24 is required"}));
    };
    reply_from(state.session.track(&icao24))
}

/// One envelope line, from the `raw_ref` query parameter.
fn record(state: &ViewState, query: &str) -> Reply {
    let Some(text) = query_param(query, "raw_ref") else {
        return json_reply(400, &json!({"error": "raw_ref is required"}));
    };
    reply_from(state.session.record(&text))
}

/// Answers one question from the page.
fn ask(state: &ViewState, request: &mut Request) -> Reply {
    let body = match read_limited(request.as_reader(), MAX_BODY_BYTES) {
        Ok(Some(body)) => body,
        Ok(None) => return json_reply(413, &json!({"error": "the question is too large"})),
        Err(_) => return json_reply(400, &json!({"error": "the request body could not be read"})),
    };
    let Ok(parsed) = serde_json::from_slice::<AskBody>(&body) else {
        return json_reply(
            400,
            &json!({"error": "the body must be JSON with question and icao24"}),
        );
    };
    reply_from(state.session.ask(
        &state.limiter,
        &parsed.question,
        parsed.icao24.as_deref(),
        &mut io::stderr(),
    ))
}

/// Reads the whole body, or None when it is longer than `limit` bytes.
fn read_limited(reader: &mut dyn Read, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Ok(Some(body));
        }
        let Some(bytes) = chunk.get(..read) else {
            return Ok(None);
        };
        if body.len().saturating_add(bytes.len()) > limit {
            return Ok(None);
        }
        body.extend_from_slice(bytes);
    }
}

/// The value of query parameter `name`, percent-decoded, or None when absent or malformed.
fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            percent_decode(value)
        } else {
            None
        }
    })
}

/// Decodes `%XX` escapes. None when an escape is not two hex digits or the result is not UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let high = bytes
                .get(index.saturating_add(1))
                .and_then(|&c| hex_value(c))?;
            let low = bytes
                .get(index.saturating_add(2))
                .and_then(|&c| hex_value(c))?;
            out.push(high.saturating_mul(16).saturating_add(low));
            index = index.saturating_add(3);
        } else {
            out.push(byte);
            index = index.saturating_add(1);
        }
    }
    String::from_utf8(out).ok()
}

/// The value of one hex digit.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

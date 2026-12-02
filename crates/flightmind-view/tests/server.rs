//! Tests for the local server: the token and Host checks, plain asset names, record reads, the
//! question route with a fake Claude server, the rate limit and the body limit. Every request is a
//! raw HTTP/1.1 exchange with 127.0.0.1, so no HTTP client library is involved.
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flightmind_view::claude::{ApiKey, ClaudeClient};
use flightmind_view::index::RunIndex;
use flightmind_view::server::{serve, ViewState};
use serde_json::{json, Value};

/// The key used in these tests. It must not appear in any reply.
const SENTINEL_KEY: &str = "sk-test-SENTINEL-7f3a";

/// The session token given to the server in these tests.
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// ICAO 24-bit address 8A09F6 as the decimal raw value of I080.
const ICAO_8A09F6: u64 = 9_046_518;

/// Creates a new, uniquely named folder for one test.
fn fresh_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir()
        .join("flightmind-view-tests")
        .join(format!("server-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// A UI folder with one asset, `assets/app.js`.
fn fresh_ui() -> Result<PathBuf, Box<dyn Error>> {
    let dir = fresh_dir("ui")?;
    fs::create_dir_all(dir.join("assets"))?;
    fs::write(dir.join("assets").join("app.js"), "console.log(1)")?;
    Ok(dir)
}

/// Writes `run.json` and `envelopes.ndjson` with two keyed OK records of one aircraft.
fn write_fixture(dir: &Path) -> Result<(), Box<dyn Error>> {
    let lines = [
        keyed(
            "run.pcap",
            1,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 50.0, 8.0),
        ),
        keyed(
            "run.pcap",
            2,
            0,
            0,
            "OK",
            position_items(ICAO_8A09F6, 50.1, 8.1),
        ),
    ];
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(dir.join("run.json"), "{}")?;
    fs::write(dir.join("envelopes.ndjson"), body)?;
    Ok(())
}

/// Builds a keyed envelope with the given health status and ASTERIX items.
fn keyed(source: &str, frame: u64, block: u32, record: u32, status: &str, items: Value) -> String {
    json!({
        "envelope_version": "1.0.0",
        "provenance": {
            "source_file": source,
            "frame_index": frame,
            "block_index_in_frame": block,
            "record_index_in_block": record
        },
        "asterix": {"category": 21, "tod_seconds": 86155.8515625, "items": items},
        "health": {"status": status, "faults": []},
        "raw_hex": ""
    })
    .to_string()
}

/// ASTERIX items with an ICAO address (I080) and a position from I130.
fn position_items(icao: u64, lat: f64, lon: f64) -> Value {
    json!({
        "I080": {"raw": icao, "value": null},
        "I130": {
            "LAT": {"raw": 0, "unit": "°", "value": lat},
            "LON": {"raw": 0, "unit": "°", "value": lon}
        }
    })
}

/// A running server: its port.
struct Running {
    port: u16,
}

/// Starts a server on 127.0.0.1 for the run in `run_dir`, with `key` as the API key and
/// `claude_base` as the Claude API base (the fake server in these tests).
fn start(
    run_dir: &Path,
    ui_dir: PathBuf,
    key: Option<&str>,
    claude_base: &str,
) -> Result<Running, Box<dyn Error>> {
    let server = tiny_http::Server::http("127.0.0.1:0").map_err(|err| err.to_string())?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|addr| addr.port())
        .ok_or("the server has no IP port")?;
    let index = RunIndex::open(run_dir)?;
    let state = Arc::new(ViewState::new(
        index,
        TOKEN.to_string(),
        port,
        ui_dir,
        key.map(ApiKey::for_tests),
        ClaudeClient::for_tests(claude_base, Duration::from_secs(5)),
    ));
    thread::spawn(move || serve(server, state));
    Ok(Running { port })
}

/// Sends one HTTP/1.1 request. Returns the status code and the body. `token` adds the session
/// header when given.
fn request(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    token: Option<&str>,
    body: &str,
) -> Result<(u16, String), Box<dyn Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        text.push_str(&format!("X-Flightmind-Token: {token}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    stream.write_all(text.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, payload) = raw
        .split_once("\r\n\r\n")
        .ok_or("the reply has no header end")?;
    let status = head
        .split_whitespace()
        .nth(1)
        .ok_or("the reply has no status code")?
        .parse::<u16>()?;
    Ok((status, payload.to_string()))
}

/// What the fake Claude server saw in one request: the key header and the request body.
type Seen = (Option<String>, String);

/// Starts a fake Claude server that answers every request with `answer` as the model's text.
/// It sends what it saw on the returned channel before it answers.
fn fake_claude(answer: &str) -> Result<(String, mpsc::Receiver<Seen>), Box<dyn Error>> {
    let server = tiny_http::Server::http("127.0.0.1:0").map_err(|err| err.to_string())?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|addr| addr.port())
        .ok_or("the fake server has no IP port")?;
    let reply = json!({
        "stop_reason": "end_turn",
        "content": [{"type": "text", "text": answer}],
        "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 0}
    })
    .to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let key = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("x-api-key"))
                .map(|header| header.value.as_str().to_string());
            let mut body = String::new();
            let _ = request.as_reader().read_to_string(&mut body);
            let _ = tx.send((key, body));
            let _ = request.respond(tiny_http::Response::from_string(reply.clone()));
        }
    });
    Ok((format!("http://127.0.0.1:{port}"), rx))
}

/// The Host value the tests send for `port`.
fn host_of(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

/// A question body for the aircraft 8a09f6, or for the whole recording when `icao24` is None.
fn question(text: &str, icao24: Option<&str>) -> String {
    json!({"question": text, "icao24": icao24}).to_string()
}

#[test]
fn api_needs_the_token_and_the_local_host() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("token")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, None, "http://127.0.0.1:9")?;
    let port = running.port;
    let host = host_of(port);

    let (no_token, _) = request(port, "GET", "/api/run", &host, None, "")?;
    assert_eq!(no_token, 403, "no token");
    let (wrong_token, _) = request(port, "GET", "/api/run", &host, Some("deadbeef"), "")?;
    assert_eq!(wrong_token, 403, "wrong token");
    let (wrong_host, _) = request(port, "GET", "/api/run", "evil.example", Some(TOKEN), "")?;
    assert_eq!(wrong_host, 403, "wrong host");

    let (ok, body) = request(port, "GET", "/api/run", &host, Some(TOKEN), "")?;
    assert_eq!(ok, 200);
    let summary: Value = serde_json::from_str(&body)?;
    assert_eq!(summary["recording"], "run.pcap");
    assert_eq!(summary["ok_records"], 2);
    assert_eq!(summary["key_present"], false);
    Ok(())
}

#[test]
fn assets_are_plain_names_only() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("assets")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, None, "http://127.0.0.1:9")?;
    let port = running.port;
    let host = host_of(port);

    let (ok, body) = request(port, "GET", "/assets/app.js", &host, None, "")?;
    assert_eq!(ok, 200);
    assert_eq!(body, "console.log(1)");
    for path in [
        "/assets/..%2fsecret",
        "/assets/.env",
        "/assets/%2e%2e%2fsecret",
    ] {
        let (status, _) = request(port, "GET", path, &host, None, "")?;
        assert_eq!(status, 404, "{path}");
    }
    Ok(())
}

#[test]
fn record_returns_the_envelope_line_by_raw_ref() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("record")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, None, "http://127.0.0.1:9")?;
    let port = running.port;
    let host = host_of(port);

    let (ok, body) = request(
        port,
        "GET",
        "/api/record?raw_ref=run.pcap%3A2.0.0",
        &host,
        Some(TOKEN),
        "",
    )?;
    assert_eq!(ok, 200);
    let record: Value = serde_json::from_str(&body)?;
    assert_eq!(record["envelope"]["provenance"]["frame_index"], 2);

    let (missing, _) = request(
        port,
        "GET",
        "/api/record?raw_ref=run.pcap%3A99.0.0",
        &host,
        Some(TOKEN),
        "",
    )?;
    assert_eq!(missing, 404, "unknown key");
    let (other, _) = request(
        port,
        "GET",
        "/api/record?raw_ref=other.pcap%3A2.0.0",
        &host,
        Some(TOKEN),
        "",
    )?;
    assert_eq!(other, 404, "other recording");
    let (bad, _) = request(
        port,
        "GET",
        "/api/record?raw_ref=run.pcap%3Anonsense",
        &host,
        Some(TOKEN),
        "",
    )?;
    assert_eq!(bad, 400, "malformed raw_ref");
    Ok(())
}

#[test]
fn a_cited_answer_keeps_only_refs_from_the_context() -> Result<(), Box<dyn Error>> {
    let answer = json!({
        "status": "ok",
        "claims": [{
            "text": "The track starts at 50.0 N.",
            "citations": ["run.pcap:1.0.0", "run.pcap:9.9.9"]
        }]
    })
    .to_string();
    let (claude, seen) = fake_claude(&answer)?;
    let dir = fresh_dir("cited")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, Some(SENTINEL_KEY), &claude)?;
    let port = running.port;
    let host = host_of(port);

    let (status, reply) = request(
        port,
        "POST",
        "/api/ask",
        &host,
        Some(TOKEN),
        &question("where does it start?", Some("8a09f6")),
    )?;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&reply)?;
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["citations"], json!(["run.pcap:1.0.0"]));
    assert!(!reply.contains("SENTINEL"), "the key reached a reply");

    let (key_header, _) = seen.recv_timeout(Duration::from_secs(5))?;
    assert_eq!(key_header.as_deref(), Some(SENTINEL_KEY));
    let (opened, _) = request(
        port,
        "GET",
        "/api/record?raw_ref=run.pcap%3A1.0.0",
        &host,
        Some(TOKEN),
        "",
    )?;
    assert_eq!(opened, 200, "the cited record opens");
    Ok(())
}

#[test]
fn without_a_key_the_answer_is_an_error_and_no_call_is_made() -> Result<(), Box<dyn Error>> {
    let (claude, seen) = fake_claude("{}")?;
    let dir = fresh_dir("nokey")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, None, &claude)?;
    let port = running.port;

    let (status, reply) = request(
        port,
        "POST",
        "/api/ask",
        &host_of(port),
        Some(TOKEN),
        &question("any go-arounds?", None),
    )?;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&reply)?;
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["error"], "ANTHROPIC_API_KEY is not set");
    assert!(matches!(seen.try_recv(), Err(mpsc::TryRecvError::Empty)));
    Ok(())
}

#[test]
fn the_sixth_question_in_a_minute_is_refused_without_a_call() -> Result<(), Box<dyn Error>> {
    let answer = json!({"status": "not_enough_evidence", "claims": []}).to_string();
    let (claude, seen) = fake_claude(&answer)?;
    let dir = fresh_dir("ratelimit")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, Some(SENTINEL_KEY), &claude)?;
    let port = running.port;
    let host = host_of(port);

    for n in 1..=5 {
        let (status, _) = request(
            port,
            "POST",
            "/api/ask",
            &host,
            Some(TOKEN),
            &question("q", None),
        )?;
        assert_eq!(status, 200, "question {n}");
    }
    let (status, reply) = request(
        port,
        "POST",
        "/api/ask",
        &host,
        Some(TOKEN),
        &question("q", None),
    )?;
    assert_eq!(status, 429);
    assert!(!reply.contains("SENTINEL"));
    let calls: Vec<Seen> = seen.try_iter().collect();
    assert_eq!(calls.len(), 5, "model calls");
    Ok(())
}

#[test]
fn a_question_body_over_4_kib_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("bodylimit")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, Some(SENTINEL_KEY), "http://127.0.0.1:9")?;
    let big = "x".repeat(5000);
    let (status, _) = request(
        running.port,
        "POST",
        "/api/ask",
        &host_of(running.port),
        Some(TOKEN),
        &big,
    )?;
    assert_eq!(status, 413);
    Ok(())
}

#[test]
fn bad_questions_are_refused_before_any_call() -> Result<(), Box<dyn Error>> {
    let dir = fresh_dir("validation")?;
    write_fixture(&dir)?;
    let running = start(&dir, fresh_ui()?, Some(SENTINEL_KEY), "http://127.0.0.1:9")?;
    let port = running.port;
    let host = host_of(port);
    let long = "q".repeat(501);
    let cases = [
        question("   ", None),
        question(&long, None),
        question("q", Some("ffffff")),
    ];
    for body in cases {
        let (status, _) = request(port, "POST", "/api/ask", &host, Some(TOKEN), &body)?;
        assert_eq!(status, 422, "body {body}");
    }
    Ok(())
}

//! Tests for the Claude client, against a fake server on 127.0.0.1. No test touches the network.
use std::error::Error;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use flightmind_view::claude::{ApiKey, ClaudeClient, ClaudeError};
use serde_json::Value;

/// The key used in the tests. It must never appear in an error, a log line or a `Debug` form.
const SENTINEL_KEY: &str = "sk-test-SENTINEL-7f3a";

/// What the fake server saw in one request.
struct Seen {
    key_header: Option<String>,
    version_header: Option<String>,
    body: String,
}

/// Starts a fake server that answers one request with `status` and `reply` after `delay`.
/// Returns the base URL and a channel that receives what the server saw.
fn serve(
    status: u16,
    reply: &'static str,
    delay: Duration,
) -> Result<(String, mpsc::Receiver<Seen>), Box<dyn Error>> {
    let server = tiny_http::Server::http("127.0.0.1:0").map_err(|err| err.to_string())?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|addr| addr.port())
        .ok_or("the fake server has no IP port")?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let Ok(mut request) = server.recv() else {
            return;
        };
        let header = |name: &'static str| {
            request
                .headers()
                .iter()
                .find(|h| h.field.equiv(name))
                .map(|h| h.value.as_str().to_string())
        };
        let key_header = header("x-api-key");
        let version_header = header("anthropic-version");
        let mut body = String::new();
        let _ = request.as_reader().read_to_string(&mut body);
        let _ = tx.send(Seen {
            key_header,
            version_header,
            body,
        });
        thread::sleep(delay);
        let _ = request.respond(tiny_http::Response::from_string(reply).with_status_code(status));
    });
    Ok((format!("http://127.0.0.1:{port}"), rx))
}

/// A complete reply whose text block holds `text`.
fn reply_with_text(text: &str) -> String {
    serde_json::json!({
        "stop_reason": "end_turn",
        "content": [{"type": "text", "text": text}],
        "usage": {"input_tokens": 123, "output_tokens": 45, "cache_read_input_tokens": 0}
    })
    .to_string()
}

#[test]
fn ask_returns_the_answer_and_sends_the_key_version_and_schema() -> Result<(), Box<dyn Error>> {
    let answer = r#"{"status":"not_enough_evidence","claims":[]}"#;
    let reply: &'static str = Box::leak(reply_with_text(answer).into_boxed_str());
    let (base, seen) = serve(200, reply, Duration::ZERO)?;
    let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
    let key = ApiKey::for_tests(SENTINEL_KEY);
    let mut log: Vec<u8> = Vec::new();

    let text = client.ask(&key, "CTX", "any go-arounds?", &mut log)?;

    assert_eq!(text, answer);
    let seen = seen.recv_timeout(Duration::from_secs(5))?;
    assert_eq!(seen.key_header.as_deref(), Some(SENTINEL_KEY));
    assert_eq!(seen.version_header.as_deref(), Some("2026-10-21"));
    let body: Value = serde_json::from_str(&seen.body)?;
    assert_eq!(body["model"], "claude-haiku-5-5");
    assert_eq!(body["output_config"]["effort"], "medium");
    assert_eq!(body["output_config"]["format"]["type"], "json_schema");
    let line = String::from_utf8(log)?;
    assert!(
        line.contains("input_tokens=123 output_tokens=45"),
        "usage line was: {line}"
    );
    Ok(())
}

#[test]
fn status_401_and_403_map_to_unauthorized() -> Result<(), Box<dyn Error>> {
    for status in [401, 403] {
        let (base, _seen) = serve(status, "{}", Duration::ZERO)?;
        let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
        let result = client.ask(&ApiKey::for_tests(SENTINEL_KEY), "C", "q", &mut Vec::new());
        assert_eq!(result, Err(ClaudeError::Unauthorized), "status {status}");
    }
    Ok(())
}

#[test]
fn status_429_maps_to_rate_limited() -> Result<(), Box<dyn Error>> {
    let (base, _seen) = serve(429, "{}", Duration::ZERO)?;
    let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
    let result = client.ask(&ApiKey::for_tests(SENTINEL_KEY), "C", "q", &mut Vec::new());
    assert_eq!(result, Err(ClaudeError::RateLimited));
    Ok(())
}

#[test]
fn other_error_status_keeps_only_its_number() -> Result<(), Box<dyn Error>> {
    let (base, _seen) = serve(500, "internal details that must not leak", Duration::ZERO)?;
    let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
    let result = client.ask(&ApiKey::for_tests(SENTINEL_KEY), "C", "q", &mut Vec::new());
    assert_eq!(result, Err(ClaudeError::Server(500)));
    Ok(())
}

#[test]
fn a_reply_that_is_too_slow_is_a_timeout() -> Result<(), Box<dyn Error>> {
    let reply: &'static str = Box::leak(reply_with_text("{}").into_boxed_str());
    let (base, _seen) = serve(200, reply, Duration::from_secs(3))?;
    let client = ClaudeClient::for_tests(&base, Duration::from_millis(300));
    let result = client.ask(&ApiKey::for_tests(SENTINEL_KEY), "C", "q", &mut Vec::new());
    assert_eq!(result, Err(ClaudeError::Timeout));
    Ok(())
}

#[test]
fn a_reply_that_stopped_early_is_bad_response() -> Result<(), Box<dyn Error>> {
    let reply = serde_json::json!({
        "stop_reason": "max_tokens",
        "content": [{"type": "text", "text": "cut off"}]
    })
    .to_string();
    let reply: &'static str = Box::leak(reply.into_boxed_str());
    let (base, _seen) = serve(200, reply, Duration::ZERO)?;
    let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
    let result = client.ask(&ApiKey::for_tests(SENTINEL_KEY), "C", "q", &mut Vec::new());
    assert_eq!(result, Err(ClaudeError::BadResponse));
    Ok(())
}

#[test]
fn the_key_never_appears_in_errors_logs_or_debug_output() -> Result<(), Box<dyn Error>> {
    // The server echoes the key in its error body. The client must not pass that body on.
    let echoed = format!("bad key {SENTINEL_KEY}");
    let reply: &'static str = Box::leak(echoed.into_boxed_str());
    let (base, seen) = serve(401, reply, Duration::ZERO)?;
    let client = ClaudeClient::for_tests(&base, Duration::from_secs(5));
    let key = ApiKey::for_tests(SENTINEL_KEY);
    let mut log: Vec<u8> = Vec::new();

    let result = client.ask(&key, "C", "q", &mut log);

    let err = result.err().ok_or("the request should have failed")?;
    assert!(!err.to_string().contains("SENTINEL"));
    assert!(!format!("{err:?}").contains("SENTINEL"));
    assert!(!String::from_utf8(log)?.contains("SENTINEL"));
    assert!(!format!("{key:?}").contains("SENTINEL"));
    assert_eq!(format!("{key:?}"), "ApiKey(len=21)");
    // The key did reach the server, and only in the header.
    let seen = seen.recv_timeout(Duration::from_secs(5))?;
    assert_eq!(seen.key_header.as_deref(), Some(SENTINEL_KEY));
    assert!(!seen.body.contains(SENTINEL_KEY));
    Ok(())
}

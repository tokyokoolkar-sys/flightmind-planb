//! Sends one question to the Claude Messages API and returns the model's JSON answer (ADR-002
//! step 3). The key is read from the environment, sent only in the `x-api-key` header, and never
//! printed, stored, or put in an error message or log line.
use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::Agent;

use crate::evidence::answer_schema;

/// Base URL of the Anthropic API. The binary uses this constant and never reads a URL from the
/// environment, so the key cannot be sent to another host.
pub const API_BASE: &str = "https://api.anthropic.com";

/// Value of the `anthropic-version` header (Anthropic docs, checked 2026-12-02).
pub const API_VERSION: &str = "2026-10-21";

/// Model used when `FLIGHTMIND_LLM_MODEL` is not set.
pub const DEFAULT_MODEL: &str = "claude-haiku-5-5";

/// Output limit for one answer, in tokens.
pub const MAX_TOKENS: u64 = 2048;

/// Time limit for one request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Effort level sent with every request (`output_config.effort`).
pub const EFFORT: &str = "medium";

/// Longest model name accepted from the environment.
const MAX_MODEL_CHARS: usize = 64;

/// The system prompt. It follows the team's intel service (services/intel/agent/agent.py), with
/// the wording changed for a recording that has no event detector.
pub const SYSTEM_PROMPT: &str = r#"You answer questions about one recording of ADS-B surveillance data (ASTERIX CAT021).
Answer only from CONTEXT. Every claim must cite the raw_ref strings shown in CONTEXT, copied exactly. Never build a raw_ref.
If CONTEXT does not hold the answer, return status not_enough_evidence with no claims.
Altitudes are barometric feet from I145. Times are CAT021 time of day, UTC.
This recording has no event detector. Describe what the altitude and squawk data show, and say "climb after a low approach" or "flagged window". Never say "went around"."#;

/// The Anthropic API key. It is built only from the environment. Its `Debug` form shows the
/// length, never the value, and it has no `Display` or `Serialize` form.
pub struct ApiKey(String);

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ApiKey(len={})", self.0.len())
    }
}

impl ApiKey {
    /// The key text, for the request header only.
    fn as_header(&self) -> &str {
        &self.0
    }

    /// Builds a key from text. Only tests call this. The binary reads the key from the environment.
    #[doc(hidden)]
    pub fn for_tests(text: &str) -> ApiKey {
        ApiKey(text.to_string())
    }
}

/// Reads `ANTHROPIC_API_KEY`. An empty or blank value counts as no key.
pub fn api_key_from_env() -> Option<ApiKey> {
    let value = std::env::var("ANTHROPIC_API_KEY").ok()?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(ApiKey(trimmed.to_string()))
    }
}

/// Why an answer could not be fetched. Each message is fixed text. None carries the response body,
/// a header, or the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClaudeError {
    /// No key is set in the environment.
    #[error("ANTHROPIC_API_KEY is not set")]
    NoKey,
    /// The API refused the key (status 401 or 403).
    #[error("the Claude API refused the key")]
    Unauthorized,
    /// The API asked the caller to slow down (status 429).
    #[error("too many requests to the Claude API; wait a minute")]
    RateLimited,
    /// Any other error status. Only the number is kept.
    #[error("the Claude API returned status {0}")]
    Server(u16),
    /// The request or the reply took longer than the time limit.
    #[error("the Claude API did not answer in time")]
    Timeout,
    /// The connection failed before a reply.
    #[error("could not reach the Claude API")]
    Network,
    /// The reply was not a complete answer in the expected shape.
    #[error("the Claude API answer could not be read")]
    BadResponse,
}

/// A client for one API base and one model. The binary builds it with [`ClaudeClient::from_env`].
pub struct ClaudeClient {
    base_url: String,
    model: String,
    timeout: Duration,
}

impl ClaudeClient {
    /// The client the binary uses: the fixed API base, and the model named by
    /// `FLIGHTMIND_LLM_MODEL` if that is a short name of letters, digits, `-` and `.`, otherwise
    /// [`DEFAULT_MODEL`].
    pub fn from_env() -> ClaudeClient {
        let model = std::env::var("FLIGHTMIND_LLM_MODEL")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| {
                !value.is_empty()
                    && value.chars().count() <= MAX_MODEL_CHARS
                    && value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            })
            .unwrap_or_else(|| DEFAULT_MODEL.to_string());
        ClaudeClient {
            base_url: API_BASE.to_string(),
            model,
            timeout: REQUEST_TIMEOUT,
        }
    }

    /// A client that sends to `base_url`. Only tests call this. The binary never does.
    pub fn for_tests(base_url: &str, timeout: Duration) -> ClaudeClient {
        ClaudeClient {
            base_url: base_url.to_string(),
            model: DEFAULT_MODEL.to_string(),
            timeout,
        }
    }

    /// The model name sent with each request.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Asks one question about `context`. Returns the text of the model's answer, which is JSON
    /// that matches [`answer_schema`]. Writes one usage line to `log`.
    pub fn ask(
        &self,
        key: &ApiKey,
        context: &str,
        question: &str,
        log: &mut dyn Write,
    ) -> Result<String, ClaudeError> {
        let started = Instant::now();
        let user = format!("CONTEXT:\n{context}\n\nQUESTION: {question}");
        let body = json!({
            "model": self.model,
            "max_tokens": MAX_TOKENS,
            "system": SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": user}],
            "output_config": {
                "effort": EFFORT,
                "format": {"type": "json_schema", "schema": answer_schema()}
            }
        });
        // ureq must be told to use native-tls and the platform roots. Without this, an https
        // request panics (the default provider, rustls, is not compiled in).
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            .tls_config(tls)
            .build();
        let agent = Agent::new_with_config(config);
        let url = format!("{}/v1/messages", self.base_url);
        let mut response = agent
            .post(&url)
            .header("x-api-key", key.as_header())
            .header("anthropic-version", API_VERSION)
            .header("content-type", "application/json")
            .send_json(&body)
            .map_err(|err| match err {
                ureq::Error::Timeout(_) => ClaudeError::Timeout,
                _ => ClaudeError::Network,
            })?;

        match response.status().as_u16() {
            200..=299 => {}
            401 | 403 => return Err(ClaudeError::Unauthorized),
            429 => return Err(ClaudeError::RateLimited),
            code => return Err(ClaudeError::Server(code)),
        }
        let reply: Value = response.body_mut().read_json().map_err(|err| match err {
            ureq::Error::Timeout(_) => ClaudeError::Timeout,
            _ => ClaudeError::BadResponse,
        })?;

        let text = answer_text(&reply)?;
        let usage = |name: &str| {
            reply
                .pointer(&format!("/usage/{name}"))
                .and_then(Value::as_u64)
        };
        let _ = writeln!(
            log,
            "ask: model={} input_tokens={} output_tokens={} cache_read_input_tokens={} ms={}",
            self.model,
            usage("input_tokens").unwrap_or(0),
            usage("output_tokens").unwrap_or(0),
            usage("cache_read_input_tokens").unwrap_or(0),
            started.elapsed().as_millis()
        );
        Ok(text)
    }
}

/// The text of the first text block of a reply whose `stop_reason` is `end_turn`.
fn answer_text(reply: &Value) -> Result<String, ClaudeError> {
    if reply.get("stop_reason").and_then(Value::as_str) != Some("end_turn") {
        return Err(ClaudeError::BadResponse);
    }
    let blocks = reply
        .get("content")
        .and_then(Value::as_array)
        .ok_or(ClaudeError::BadResponse)?;
    blocks
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .find_map(|block| block.get("text").and_then(Value::as_str))
        .map(str::to_string)
        .ok_or(ClaudeError::BadResponse)
}

//! Live check of the TLS path, with a dummy key. It sends one request to the real API. The API
//! rejects the key, so nothing is billed. This test is ignored by default because it needs network
//! access. Run it with: cargo test -p flightmind-view --test claude_live -- --ignored
use std::error::Error;
use std::time::Duration;

use flightmind_view::claude::{ApiKey, ClaudeClient, ClaudeError, API_BASE};

#[test]
#[ignore = "needs network access to api.anthropic.com"]
fn a_dummy_key_is_refused_over_https() -> Result<(), Box<dyn Error>> {
    let client = ClaudeClient::for_tests(API_BASE, Duration::from_secs(30));
    let key = ApiKey::for_tests("sk-dummy-not-a-real-key");
    let result = client.ask(&key, "CONTEXT: none", "ping", &mut Vec::new());
    assert_eq!(result, Err(ClaudeError::Unauthorized));
    Ok(())
}

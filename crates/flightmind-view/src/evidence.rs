//! Checks the model's answer against the raw_refs that the context held. Any citation that the
//! context did not hold is dropped, and a claim with no citation left is dropped with it. When no
//! claim survives, the answer is the fixed "not enough evidence" text.
use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{json, Value};

/// Answer text used when the loaded recording cannot support an answer.
pub const NOT_ENOUGH_TEXT: &str = "Not enough evidence in the loaded recording to answer that.";

/// JSON Schema for the model's answer: a `status`, and a list of `claims`, each with a `text`
/// and the `citations` that back it. Objects allow no other properties.
pub fn answer_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status", "claims"],
        "properties": {
            "status": {"type": "string", "enum": ["ok", "not_enough_evidence"]},
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["text", "citations"],
                    "properties": {
                        "text": {"type": "string"},
                        "citations": {"type": "array", "items": {"type": "string"}}
                    }
                }
            }
        }
    })
}

/// How an answer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AskStatus {
    /// At least one cited claim is shown.
    Ok,
    /// No claim could be cited from the loaded recording.
    NotEnoughEvidence,
    /// The question could not be answered because of an error.
    Error,
}

/// The answer shown to the analyst.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AskAnswer {
    /// How the answer ended.
    pub status: AskStatus,
    /// Markdown text, one cited claim per line. Empty for an error.
    pub answer_md: String,
    /// The raw_refs cited in `answer_md`, unique, in first-seen order.
    pub citations: Vec<String>,
    /// A fixed error message from the caller, when `status` is `Error`.
    pub error: Option<String>,
}

/// One claim from the model: its text and the citations it names.
struct Claim {
    text: String,
    citations: Vec<String>,
}

/// Reads the status and the claims from the model's answer. Returns `None` when a field is
/// missing or has the wrong type.
fn read_answer(value: &Value) -> Option<(&str, Vec<Claim>)> {
    let status = value.get("status")?.as_str()?;
    let claims = value.get("claims")?.as_array()?;
    let mut parsed = Vec::with_capacity(claims.len());
    for claim in claims {
        let text = claim.get("text")?.as_str()?;
        let mut citations = Vec::new();
        for cite in claim.get("citations")?.as_array()? {
            citations.push(cite.as_str()?.to_owned());
        }
        parsed.push(Claim {
            text: text.to_owned(),
            citations,
        });
    }
    Some((status, parsed))
}

/// The fixed answer for a question that no claim can support.
fn not_enough() -> AskAnswer {
    AskAnswer {
        status: AskStatus::NotEnoughEvidence,
        answer_md: NOT_ENOUGH_TEXT.to_owned(),
        citations: Vec::new(),
        error: None,
    }
}

/// Turns the model's JSON answer into the answer shown to the analyst. `cited` is the set of
/// raw_refs the context held (`Context::cited`).
///
/// A claim keeps only the citations that are in `cited`. Its text has whitespace collapsed, and
/// it becomes one line with its citations in square brackets. Malformed JSON, a status other
/// than `ok`, and a set with no surviving claim all give `NOT_ENOUGH_TEXT`. The model's JSON and
/// any parse error are never copied into the answer.
pub fn render(model_json: &str, cited: &BTreeSet<String>) -> AskAnswer {
    let Ok(value) = serde_json::from_str::<Value>(model_json) else {
        return not_enough();
    };
    let Some((status, claims)) = read_answer(&value) else {
        return not_enough();
    };
    if status != "ok" || claims.is_empty() {
        return not_enough();
    }

    let mut lines: Vec<String> = Vec::new();
    let mut citations: Vec<String> = Vec::new();
    for claim in claims {
        let text = claim
            .text
            .split_whitespace()
            .collect::<Vec<&str>>()
            .join(" ");
        if text.is_empty() {
            continue;
        }
        let kept: Vec<String> = claim
            .citations
            .into_iter()
            .filter(|cite| cited.contains(cite))
            .collect();
        if kept.is_empty() {
            continue;
        }
        let mut line = text;
        for cite in &kept {
            line.push_str(" [");
            line.push_str(cite);
            line.push(']');
        }
        lines.push(line);
        for cite in kept {
            if !citations.contains(&cite) {
                citations.push(cite);
            }
        }
    }

    if lines.is_empty() {
        return not_enough();
    }
    AskAnswer {
        status: AskStatus::Ok,
        answer_md: lines.join("\n"),
        citations,
        error: None,
    }
}

/// An error answer with a fixed message from the caller. It has no text and no citations.
pub fn error_answer(message: &str) -> AskAnswer {
    AskAnswer {
        status: AskStatus::Error,
        answer_md: String::new(),
        citations: Vec::new(),
        error: Some(message.to_owned()),
    }
}

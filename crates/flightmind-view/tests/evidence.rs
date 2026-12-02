//! Tests for checking the model's answer against the context's raw_refs. These tests build the
//! answers as strings, so they need no run folder.
use std::collections::BTreeSet;
use std::error::Error;

use flightmind_view::evidence::{answer_schema, error_answer, render, AskStatus, NOT_ENOUGH_TEXT};
use serde_json::{json, Value};

/// The raw_refs that a context is taken to hold in these tests.
fn cited_set() -> BTreeSet<String> {
    ["run.pcap:12.0.3", "run.pcap:14.0.1"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

#[test]
fn valid_claim_with_cited_ref_is_shown() {
    let model = json!({
        "status": "ok",
        "claims": [{"text": "Climb after a low approach", "citations": ["run.pcap:12.0.3"]}]
    })
    .to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(answer.status, AskStatus::Ok);
    assert_eq!(
        answer.answer_md,
        "Climb after a low approach [run.pcap:12.0.3]"
    );
    assert_eq!(answer.citations, vec!["run.pcap:12.0.3".to_owned()]);
    assert_eq!(answer.error, None);
}

#[test]
fn invented_citation_is_dropped_and_claim_without_any_is_dropped() {
    let model = json!({
        "status": "ok",
        "claims": [
            {"text": "Kept claim", "citations": ["run.pcap:14.0.1", "run.pcap:99.0.0"]},
            {"text": "Invented only", "citations": ["run.pcap:99.0.0"]}
        ]
    })
    .to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(answer.status, AskStatus::Ok);
    assert_eq!(answer.answer_md, "Kept claim [run.pcap:14.0.1]");
    assert_eq!(answer.citations, vec!["run.pcap:14.0.1".to_owned()]);
    assert!(!answer.answer_md.contains("Invented"));
    assert!(!answer.answer_md.contains("99.0.0"));
}

#[test]
fn not_enough_evidence_with_claims_present_gives_fixed_text() {
    let model = json!({
        "status": "not_enough_evidence",
        "claims": [{"text": "A claim anyway", "citations": ["run.pcap:12.0.3"]}]
    })
    .to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(answer.status, AskStatus::NotEnoughEvidence);
    assert_eq!(answer.answer_md, NOT_ENOUGH_TEXT);
    assert!(answer.citations.is_empty());
    assert_eq!(answer.error, None);
}

#[test]
fn bad_json_gives_fixed_text_without_error_text() {
    let answer = render("{ this is not json", &cited_set());
    assert_eq!(answer.status, AskStatus::NotEnoughEvidence);
    assert_eq!(answer.answer_md, NOT_ENOUGH_TEXT);
    assert!(answer.citations.is_empty());
    assert_eq!(answer.error, None);
}

#[test]
fn wrong_shape_gives_fixed_text() {
    let model = json!({"status": "ok", "claims": "not a list"}).to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(answer.status, AskStatus::NotEnoughEvidence);
    assert_eq!(answer.answer_md, NOT_ENOUGH_TEXT);
}

#[test]
fn whitespace_only_claim_is_dropped() {
    let model = json!({
        "status": "ok",
        "claims": [
            {"text": "  \n\t ", "citations": ["run.pcap:12.0.3"]},
            {"text": "  Real   claim \n here ", "citations": ["run.pcap:12.0.3"]}
        ]
    })
    .to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(answer.status, AskStatus::Ok);
    assert_eq!(answer.answer_md, "Real claim here [run.pcap:12.0.3]");
}

#[test]
fn duplicate_citations_across_claims_appear_once() {
    let model = json!({
        "status": "ok",
        "claims": [
            {"text": "First", "citations": ["run.pcap:12.0.3"]},
            {"text": "Second", "citations": ["run.pcap:12.0.3", "run.pcap:14.0.1"]}
        ]
    })
    .to_string();
    let answer = render(&model, &cited_set());
    assert_eq!(
        answer.citations,
        vec!["run.pcap:12.0.3".to_owned(), "run.pcap:14.0.1".to_owned()]
    );
    assert_eq!(
        answer.answer_md,
        "First [run.pcap:12.0.3]\nSecond [run.pcap:12.0.3] [run.pcap:14.0.1]"
    );
}

#[test]
fn error_answer_has_message_and_no_text() {
    let answer = error_answer("The model service is unavailable.");
    assert_eq!(answer.status, AskStatus::Error);
    assert_eq!(answer.answer_md, "");
    assert!(answer.citations.is_empty());
    assert_eq!(
        answer.error.as_deref(),
        Some("The model service is unavailable.")
    );
}

#[test]
fn schema_forbids_extra_properties_and_lists_required_fields() -> Result<(), Box<dyn Error>> {
    let schema: Value = answer_schema();
    assert_eq!(schema.pointer("/additionalProperties"), Some(&json!(false)));
    assert_eq!(
        schema.pointer("/required"),
        Some(&json!(["status", "claims"]))
    );
    assert_eq!(
        schema.pointer("/properties/status/enum"),
        Some(&json!(["ok", "not_enough_evidence"]))
    );
    let claim = schema
        .pointer("/properties/claims/items")
        .ok_or("claims has no items schema")?;
    assert_eq!(claim.pointer("/additionalProperties"), Some(&json!(false)));
    assert_eq!(
        claim.pointer("/required"),
        Some(&json!(["text", "citations"]))
    );
    assert_eq!(
        claim.pointer("/properties/citations/items/type"),
        Some(&json!("string"))
    );
    Ok(())
}

/// The JSON form of an answer uses the snake_case status names, and `error` is null when there is
/// no error. The server sends this form to the page.
#[test]
fn answer_serialises_status_names() -> Result<(), Box<dyn Error>> {
    let answer = render(
        r#"{"status":"not_enough_evidence","claims":[]}"#,
        &cited_set(),
    );
    let value = serde_json::to_value(&answer)?;
    assert_eq!(value["status"], "not_enough_evidence");
    assert_eq!(value["answer_md"], NOT_ENOUGH_TEXT);
    assert_eq!(value["error"], Value::Null);
    let failed = serde_json::to_value(error_answer("fixed message"))?;
    assert_eq!(failed["status"], "error");
    assert_eq!(failed["error"], "fixed message");
    Ok(())
}

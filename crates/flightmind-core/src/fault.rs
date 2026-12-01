//! Fault codes and fault records, as named in ADR-001 (core codec).
//!
//! The serialised form of a code is its name in SCREAMING_SNAKE_CASE, for
//! example `FaultCode::ErrLenOverrun` becomes `"ERR_LEN_OVERRUN"`.

use serde::{Deserialize, Serialize};

/// How serious a fault is. Derived from the prefix of its [`FaultCode`]; serialised lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// Every fault code defined in ADR-001.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FaultCode {
    ErrBlockEmpty,
    ErrBlockHeaderTruncated,
    ErrExplicitContentInvalid,
    ErrExplicitLenZero,
    ErrExplicitOverrun,
    ErrExplicitUnderflow,
    ErrExtendedTooLong,
    ErrExtendedUnterminated,
    ErrFrameMalformed,
    ErrFspecEmpty,
    ErrFspecTooLong,
    ErrFspecUndefinedFrn,
    ErrFspecUnterminated,
    ErrIpFragmented,
    ErrItemTruncated,
    ErrLenOverrun,
    ErrLenTooSmall,
    ErrLinktypeMixed,
    ErrOverlayConflict,
    ErrPcapFileCorrupt,
    ErrPcapRecordTooLarge,
    ErrRepFxUnterminated,
    ErrRepOverrun,
    ErrRoundtripMismatch,
    ErrUdpTruncated,
    ErrUnframedTail,
    InfoSkippedCategory,
    InfoSkippedLinktype,
    WarnBlockTailFailed,
    WarnExplicitEmpty,
    WarnFaultLinesSuppressed,
    WarnNoncanonicalFx,
    WarnRepZero,
    WarnSpareNonzero,
    WarnTrailingPadding,
    WarnValueOutOfRange,
}

impl FaultCode {
    /// The severity of this code, taken from its `ERR_`, `WARN_` or `INFO_` prefix.
    pub fn severity(&self) -> Severity {
        match self {
            FaultCode::ErrBlockEmpty
            | FaultCode::ErrBlockHeaderTruncated
            | FaultCode::ErrExplicitContentInvalid
            | FaultCode::ErrExplicitLenZero
            | FaultCode::ErrExplicitOverrun
            | FaultCode::ErrExplicitUnderflow
            | FaultCode::ErrExtendedTooLong
            | FaultCode::ErrExtendedUnterminated
            | FaultCode::ErrFrameMalformed
            | FaultCode::ErrFspecEmpty
            | FaultCode::ErrFspecTooLong
            | FaultCode::ErrFspecUndefinedFrn
            | FaultCode::ErrFspecUnterminated
            | FaultCode::ErrIpFragmented
            | FaultCode::ErrItemTruncated
            | FaultCode::ErrLenOverrun
            | FaultCode::ErrLenTooSmall
            | FaultCode::ErrLinktypeMixed
            | FaultCode::ErrOverlayConflict
            | FaultCode::ErrPcapFileCorrupt
            | FaultCode::ErrPcapRecordTooLarge
            | FaultCode::ErrRepFxUnterminated
            | FaultCode::ErrRepOverrun
            | FaultCode::ErrRoundtripMismatch
            | FaultCode::ErrUdpTruncated
            | FaultCode::ErrUnframedTail => Severity::Error,
            FaultCode::WarnBlockTailFailed
            | FaultCode::WarnExplicitEmpty
            | FaultCode::WarnFaultLinesSuppressed
            | FaultCode::WarnNoncanonicalFx
            | FaultCode::WarnRepZero
            | FaultCode::WarnSpareNonzero
            | FaultCode::WarnTrailingPadding
            | FaultCode::WarnValueOutOfRange => Severity::Warning,
            FaultCode::InfoSkippedCategory | FaultCode::InfoSkippedLinktype => Severity::Info,
        }
    }
}

/// What the codec did with the data that caused a fault. Serialised as in the ADR schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    QuarantinedFrame,
    QuarantinedBlock,
    QuarantinedRecordTail,
    KeptRaw,
    Skipped,
    None,
}

/// One fault raised while decoding. Optional fields are left out of the JSON when unset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(into = "FaultJson", try_from = "FaultJson")]
pub struct Fault {
    pub code: FaultCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset_in_block: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_bytes: Option<u32>,
    pub action_taken: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// JSON form of [`Fault`], matching `$defs/fault` in envelope-1.0.0. `severity` is written from `code`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultJson {
    code: FaultCode,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    item_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_offset_in_block: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frame_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    declared_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_bytes: Option<u32>,
    action_taken: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// A fault read from JSON whose `severity` contradicts its `code`.
#[derive(Debug, thiserror::Error)]
#[error("severity {found:?} does not match code {code:?} (expected {expected:?})")]
pub struct SeverityMismatch {
    pub code: FaultCode,
    pub expected: Severity,
    pub found: Severity,
}

impl From<Fault> for FaultJson {
    fn from(f: Fault) -> Self {
        FaultJson {
            severity: f.code.severity(),
            code: f.code,
            item_path: f.item_path,
            byte_offset_in_block: f.byte_offset_in_block,
            frame_offset: f.frame_offset,
            file_offset: f.file_offset,
            declared_len: f.declared_len,
            remaining_bytes: f.remaining_bytes,
            action_taken: f.action_taken,
            detail: f.detail,
        }
    }
}

impl TryFrom<FaultJson> for Fault {
    type Error = SeverityMismatch;

    fn try_from(j: FaultJson) -> Result<Self, Self::Error> {
        let expected = j.code.severity();
        if j.severity != expected {
            return Err(SeverityMismatch {
                code: j.code,
                expected,
                found: j.severity,
            });
        }
        Ok(Fault {
            code: j.code,
            item_path: j.item_path,
            byte_offset_in_block: j.byte_offset_in_block,
            frame_offset: j.frame_offset,
            file_offset: j.file_offset,
            declared_len: j.declared_len,
            remaining_bytes: j.remaining_bytes,
            action_taken: j.action_taken,
            detail: j.detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_len_overrun_serialises_to_its_adr_name() -> Result<(), serde_json::Error> {
        assert_eq!(
            serde_json::to_string(&FaultCode::ErrLenOverrun)?,
            "\"ERR_LEN_OVERRUN\""
        );
        Ok(())
    }

    #[test]
    fn err_unframed_tail_serialises_to_its_adr_name() -> Result<(), serde_json::Error> {
        assert_eq!(
            serde_json::to_string(&FaultCode::ErrUnframedTail)?,
            "\"ERR_UNFRAMED_TAIL\""
        );
        assert_eq!(FaultCode::ErrUnframedTail.severity(), Severity::Error);
        Ok(())
    }

    #[test]
    fn every_code_severity_matches_its_prefix() -> Result<(), serde_json::Error> {
        let codes = [
            FaultCode::ErrBlockEmpty,
            FaultCode::ErrBlockHeaderTruncated,
            FaultCode::ErrExplicitContentInvalid,
            FaultCode::ErrExplicitLenZero,
            FaultCode::ErrExplicitOverrun,
            FaultCode::ErrExplicitUnderflow,
            FaultCode::ErrExtendedTooLong,
            FaultCode::ErrExtendedUnterminated,
            FaultCode::ErrFrameMalformed,
            FaultCode::ErrFspecEmpty,
            FaultCode::ErrFspecTooLong,
            FaultCode::ErrFspecUndefinedFrn,
            FaultCode::ErrFspecUnterminated,
            FaultCode::ErrIpFragmented,
            FaultCode::ErrItemTruncated,
            FaultCode::ErrLenOverrun,
            FaultCode::ErrLenTooSmall,
            FaultCode::ErrLinktypeMixed,
            FaultCode::ErrOverlayConflict,
            FaultCode::ErrPcapFileCorrupt,
            FaultCode::ErrPcapRecordTooLarge,
            FaultCode::ErrRepFxUnterminated,
            FaultCode::ErrRepOverrun,
            FaultCode::ErrRoundtripMismatch,
            FaultCode::ErrUdpTruncated,
            FaultCode::ErrUnframedTail,
            FaultCode::InfoSkippedCategory,
            FaultCode::InfoSkippedLinktype,
            FaultCode::WarnBlockTailFailed,
            FaultCode::WarnExplicitEmpty,
            FaultCode::WarnFaultLinesSuppressed,
            FaultCode::WarnNoncanonicalFx,
            FaultCode::WarnRepZero,
            FaultCode::WarnSpareNonzero,
            FaultCode::WarnTrailingPadding,
            FaultCode::WarnValueOutOfRange,
        ];
        for code in codes {
            let value = serde_json::to_value(code)?;
            let name = value.as_str().unwrap_or_default();
            let expected = if name.starts_with("ERR_") {
                Severity::Error
            } else if name.starts_with("WARN_") {
                Severity::Warning
            } else {
                assert!(
                    name.starts_with("INFO_"),
                    "code {name} has no ERR_, WARN_ or INFO_ prefix"
                );
                Severity::Info
            };
            assert_eq!(code.severity(), expected, "severity mismatch for {name}");
        }
        Ok(())
    }

    #[test]
    fn fault_round_trips_through_json() -> Result<(), serde_json::Error> {
        let fault = Fault {
            code: FaultCode::ErrLenOverrun,
            item_path: Some("I021/040".to_string()),
            byte_offset_in_block: Some(12),
            frame_offset: Some(40),
            file_offset: Some(1_000_000),
            declared_len: Some(64),
            remaining_bytes: Some(9),
            action_taken: Action::QuarantinedBlock,
            detail: Some("length exceeds block".to_string()),
        };
        let json = serde_json::to_string(&fault)?;
        let back: Fault = serde_json::from_str(&json)?;
        assert_eq!(back, fault);
        Ok(())
    }

    fn bare_fault(code: FaultCode) -> Fault {
        Fault {
            code,
            item_path: None,
            byte_offset_in_block: None,
            frame_offset: None,
            file_offset: None,
            declared_len: None,
            remaining_bytes: None,
            action_taken: Action::None,
            detail: None,
        }
    }

    #[test]
    fn severity_is_written_from_the_code() -> Result<(), serde_json::Error> {
        let cases = [
            (FaultCode::ErrLenOverrun, "error"),
            (FaultCode::WarnRepZero, "warning"),
            (FaultCode::InfoSkippedCategory, "info"),
        ];
        for (code, want) in cases {
            let value = serde_json::to_value(bare_fault(code))?;
            assert_eq!(
                value.get("severity").and_then(|s| s.as_str()),
                Some(want),
                "severity for {code:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn severity_that_contradicts_code_fails_to_deserialise() {
        let json = r#"{"code":"ERR_LEN_OVERRUN","severity":"info","action_taken":"NONE"}"#;
        let result = serde_json::from_str::<Fault>(json);
        assert!(result.is_err());
        let msg = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("does not match"), "unexpected message: {msg}");
    }

    #[test]
    fn missing_severity_fails_to_deserialise() {
        let json = r#"{"code":"ERR_LEN_OVERRUN","action_taken":"NONE"}"#;
        let result = serde_json::from_str::<Fault>(json);
        assert!(result.is_err());
        let msg = result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("severity"), "unexpected message: {msg}");
    }

    #[test]
    fn fully_populated_fault_has_exactly_the_schema_keys() -> Result<(), serde_json::Error> {
        let fault = Fault {
            code: FaultCode::ErrLenOverrun,
            item_path: Some("I021/040".to_string()),
            byte_offset_in_block: Some(12),
            frame_offset: Some(40),
            file_offset: Some(1_000_000),
            declared_len: Some(64),
            remaining_bytes: Some(9),
            action_taken: Action::QuarantinedBlock,
            detail: Some("length exceeds block".to_string()),
        };
        let value = serde_json::to_value(&fault)?;
        let mut keys: Vec<&str> = value
            .as_object()
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        keys.sort_unstable();
        let mut want = vec![
            "code",
            "severity",
            "item_path",
            "byte_offset_in_block",
            "frame_offset",
            "file_offset",
            "declared_len",
            "remaining_bytes",
            "action_taken",
            "detail",
        ];
        want.sort_unstable();
        assert_eq!(keys, want);
        Ok(())
    }
}

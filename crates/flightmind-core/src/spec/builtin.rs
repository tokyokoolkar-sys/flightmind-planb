//! The two asterix-specs files compiled into the binary. Each is pinned by SHA-256; the pins and
//! the revision come from `specs/asterix-specs/SOURCE.md`.
use sha2::{Digest, Sha256};

use super::asterix_specs::SpecError;

pub(crate) const CAT021_JSON: &str = include_str!("../../specs/asterix-specs/cat021-2.4.json");
pub(crate) const REF021_JSON: &str = include_str!("../../specs/asterix-specs/ref021-1.4.json");

pub(crate) const CAT021_SHA256: &str =
    "05BAF755A0B188F52D0FE255295AA57E5F63949320E29426F095686F376AAD41";
pub(crate) const REF021_SHA256: &str =
    "16042ABF49846B273DB292BF1923AE1A46FD26C1CF98DF5E882AA12589D686F1";
pub(crate) const SPEC_REV: &str = "5cf64b635424891b9f7e5d8fc51f6531e5790f89";

/// Compares the SHA-256 of `bytes` with `expected`, ignoring letter case.
pub(crate) fn check_sha256(name: &str, bytes: &[u8], expected: &str) -> Result<(), SpecError> {
    let actual = format!("{:x}", Sha256::digest(bytes));
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(SpecError::HashMismatch {
            name: name.to_string(),
            expected: expected.to_string(),
            actual,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SOURCE_MD: &str = include_str!("../../specs/asterix-specs/SOURCE.md");

    #[test]
    fn pinned_hashes_match_the_vendored_files() {
        assert!(check_sha256("cat021-2.4.json", CAT021_JSON.as_bytes(), CAT021_SHA256).is_ok());
        assert!(check_sha256("ref021-1.4.json", REF021_JSON.as_bytes(), REF021_SHA256).is_ok());
    }

    #[test]
    fn source_md_records_both_pins_and_the_revision() {
        assert!(SOURCE_MD.contains(CAT021_SHA256));
        assert!(SOURCE_MD.contains(REF021_SHA256));
        assert!(SOURCE_MD.contains(SPEC_REV));
    }

    #[test]
    fn a_changed_byte_fails_the_hash_check() {
        let mut bytes = CAT021_JSON.as_bytes().to_vec();
        bytes.push(b' ');
        let err = check_sha256("cat021-2.4.json", &bytes, CAT021_SHA256).unwrap_err();
        assert!(matches!(err, SpecError::HashMismatch { .. }));
    }
}

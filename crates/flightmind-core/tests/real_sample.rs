//! Runs the clean pipeline on a real recording (ADR-001 plan step 17a). The test is ignored by
//! default because the recording is not in the repo. Run it with:
//! `FLIGHTMIND_SAMPLE_PCAP=<path> cargo test --release -p flightmind-core --test real_sample -- --ignored`
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use flightmind_core::clean::{run_clean, CleanOptions};
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn Error>>;

/// Records in `ADSB_COMSOFT_20261001-00.pcap` (hour 00). Source: `flightmind/data/reports/
/// ADSB_COMSOFT_20261001-00.compression.json`, field `raw_records` (also `decoded_points`).
const EXPECTED_RECORDS: u64 = 1_017_761;

fn sha256_hex(path: &Path) -> Result<String, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[test]
#[ignore = "needs FLIGHTMIND_SAMPLE_PCAP to point at a real recording"]
fn real_sample_is_clean_and_passes_through_unchanged() -> TestResult {
    let input = PathBuf::from(
        std::env::var_os("FLIGHTMIND_SAMPLE_PCAP").ok_or("FLIGHTMIND_SAMPLE_PCAP is not set")?,
    );
    let out = std::env::temp_dir().join(format!("flightmind-real-sample-{}", std::process::id()));

    let summary = run_clean(&input, &out, &CleanOptions::default())?;
    println!("{}", serde_json::to_string_pretty(&summary)?);

    assert!(
        summary.complete,
        "run stopped early: {:?}",
        summary.stop_fault
    );
    assert_eq!(summary.records_by_status.ok, EXPECTED_RECORDS, "OK records");
    assert_eq!(summary.records_by_status.recovered, 0, "RECOVERED records");
    assert_eq!(
        summary.records_by_status.quarantined, 0,
        "QUARANTINED records"
    );
    assert_eq!(summary.frames_in, EXPECTED_RECORDS, "frames_in");
    assert_eq!(
        summary.frames_clean_cat021, EXPECTED_RECORDS,
        "frames_clean_cat021"
    );
    let error_codes: Vec<&String> = summary
        .faults_by_code
        .keys()
        .filter(|code| code.starts_with("ERR_"))
        .collect();
    assert!(
        error_codes.is_empty(),
        "error faults raised: {error_codes:?}"
    );
    assert_eq!(
        sha256_hex(&out.join("clean.pcap"))?,
        sha256_hex(&input)?,
        "clean.pcap differs from the input"
    );
    Ok(())
}

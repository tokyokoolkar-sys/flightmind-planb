//! The team sample recording (synthetic, CC0) has one aircraft, DEMO104, that squawks 7700
//! (ADR-004). The fixture holds nine unedited lines from that recording: three DEMO104 lines before
//! the squawk, three DEMO104 lines with 7700, and three DEMO101 lines.
use std::error::Error;
use std::path::Path;
use std::time::Duration;

use flightmind_view::claude::ClaudeClient;
use flightmind_view::index::RunIndex;
use flightmind_view::session::Session;
use serde_json::Value;

#[test]
fn team_sample_demo104_is_tagged_squawk_7700() -> Result<(), Box<dyn Error>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-7700");
    let index = RunIndex::open(&dir)?;
    let client = ClaudeClient::for_tests("http://127.0.0.1:9", Duration::from_secs(5));
    let session = Session::new(index, None, client);

    let list = session.aircraft_list();
    let entries = list.as_array().ok_or("the aircraft list is not an array")?;
    let first = entries.first().ok_or("the list is empty")?;
    assert_eq!(
        first["callsign"], "DEMO104",
        "the tagged aircraft comes first"
    );
    let tags = first["tags"]
        .as_array()
        .ok_or("DEMO104 has no tags array")?;
    assert_eq!(tags.len(), 1, "DEMO104 has one tag");
    assert_eq!(tags[0]["tag"], "squawk_7700");
    assert_eq!(tags[0]["records"], 3);

    let second = entries.get(1).ok_or("DEMO101 is missing from the list")?;
    assert_eq!(second["callsign"], "DEMO101");
    assert_eq!(
        second["tags"],
        Value::Array(Vec::new()),
        "DEMO101 has no tag"
    );

    assert_eq!(session.run_summary()["tagged_aircraft"], 1);
    Ok(())
}

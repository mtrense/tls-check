//! The checked-in JSON Schemas (`schema/*.schema.json`) must match the model.
//!
//! Regenerate with `just schema` (runs this test with `UPDATE_SCHEMA=1`).

use std::path::PathBuf;

use serde_json::Value;
use tls_check_model::{FindingId, schema};

fn schema_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema").join(name)
}

fn check_file(name: &str, schema: &Value) {
    let path = schema_path(name);
    let generated = serde_json::to_string_pretty(schema).expect("serializable") + "\n";
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::create_dir_all(path.parent().expect("has a parent")).expect("schema dir writable");
        std::fs::write(&path, generated).expect("schema file writable");
        return;
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(on_disk == generated, "{} is out of date, run `just schema`", path.display());
}

#[test]
fn schema_files_are_up_to_date() {
    check_file("report.schema.json", &schema::report());
    check_file("error.schema.json", &schema::error());
    check_file("catalog.schema.json", &schema::catalog());
}

#[test]
fn catalog_schema_describes_the_entries() {
    let catalog = schema::catalog();
    assert_eq!(catalog["properties"]["schema_version"]["const"], 1);
    let entry = &catalog["$defs"]["CatalogEntry"]["properties"];
    for field in
        ["id", "area", "title", "description", "severities", "modes", "online", "conditions", "grade_caps"]
    {
        assert!(entry.get(field).is_some(), "{field} missing in {entry}");
    }
    let conditions = catalog["$defs"]["Condition"].to_string();
    assert!(conditions.contains("\"default_trust_stores\""), "{conditions}");
}

#[test]
fn report_schema_lists_every_finding_id_with_description() {
    let report = schema::report();
    let ids = &report["$defs"]["FindingId"]["oneOf"];
    let listed: Vec<_> = ids.as_array().unwrap().iter().map(|v| v["const"].as_str().unwrap()).collect();
    let all: Vec<_> = FindingId::ALL.iter().map(|id| id.as_str()).collect();
    assert_eq!(listed, all);
    assert_eq!(
        ids[0]["description"],
        "`INFO`: one address family's DNS query failed while the other returned addresses."
    );
    assert!(ids.as_array().unwrap().iter().all(|v| v["description"].as_str().is_some_and(|d| !d.is_empty())));
}

#[test]
fn report_schema_matches_custom_serializations() {
    let report = schema::report();
    let defs = &report["$defs"];
    assert_eq!(report["properties"]["schema_version"]["const"], 1);
    assert_eq!(defs["CheckedEndpoint"]["properties"]["connect_time_ms"]["type"], "number");
    assert_eq!(defs["CheckedEndpoint"]["properties"]["connect_time_ms"]["minimum"], 0.0);
    assert!(defs["CheckedEndpoint"]["properties"].get("connect_time").is_none());
    assert_eq!(defs["Handshake"]["properties"]["handshake_time_ms"]["type"], "number");
    assert_eq!(defs["Validity"]["properties"]["not_after"]["type"], "string");
    assert_eq!(defs["Validity"]["properties"]["not_after"]["format"], "date-time");
}

#[test]
fn error_schema_has_kinds() {
    let error = schema::error();
    assert_eq!(error["properties"]["schema_version"]["const"], 1);
    let kinds = &error["$defs"]["ErrorKind"];
    let text = kinds.to_string();
    for kind in ["runtime", "trust_store", "dns", "connect", "starttls", "handshake"] {
        assert!(text.contains(&format!("\"{kind}\"")), "{kind} missing in {text}");
    }
}

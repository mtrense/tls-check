//! The check catalog against the sources that emit findings: every id is emitted somewhere (no unused
//! catalog entries) and severities written next to an id are among the catalog's for it.
//!
//! Scans the non-test code (everything before `#[cfg(test)] mod …`) of the crates that create findings.

use std::path::{Path, PathBuf};

use tls_check_model::{Check, FindingId, Severity};

/// Crates that create findings; `engine/src/grade.rs` only reads them (grade caps).
const EMITTING_CRATES: [&str; 3] = ["cert", "net", "engine"];
const NOT_EMITTING: [&str; 1] = ["engine/src/grade.rs"];

fn crates_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable source dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
}

/// The non-test code of every emitting source file.
fn emitting_sources() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for krate in EMITTING_CRATES {
        rust_files(&crates_dir().join(krate).join("src"), &mut files);
    }
    let mut sources = Vec::new();
    for file in files {
        let name =
            file.strip_prefix(crates_dir()).expect("below crates/").to_string_lossy().replace('\\', "/");
        if NOT_EMITTING.contains(&name.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("readable source");
        let code = text.find("#[cfg(test)]\nmod ").map_or(text.as_str(), |end| &text[..end]);
        sources.push((name, code.to_owned()));
    }
    assert!(sources.len() > 20, "found only {} source files", sources.len());
    sources
}

/// `FindingId::Variant` paths in `code`, with the rest of the text after each.
fn id_uses(code: &str) -> impl Iterator<Item = (&str, &str)> {
    code.match_indices("FindingId::").map(move |(at, prefix)| {
        let rest = &code[at + prefix.len()..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
        (&rest[..end], &rest[end..])
    })
}

fn variant(id: FindingId) -> String {
    format!("{id:?}")
}

#[test]
fn every_catalog_entry_is_emitted_somewhere() {
    let sources = emitting_sources();
    let unused: Vec<_> = Check::all()
        .filter(|check| {
            let name = variant(check.id);
            !sources.iter().any(|(_, code)| id_uses(code).any(|(used, _)| used == name))
        })
        .map(|check| check.id.as_str())
        .collect();
    assert!(unused.is_empty(), "finding ids never emitted: {unused:?}");
}

#[test]
fn severities_next_to_an_id_are_in_its_catalog_entry() {
    let mut pairs = 0;
    for (file, code) in emitting_sources() {
        for (name, rest) in id_uses(&code) {
            let rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
            let Some(severity) = rest.strip_prefix("Severity::") else { continue };
            let severity = match severity.split(|c: char| !c.is_ascii_alphanumeric()).next() {
                Some("Ok") => Severity::Ok,
                Some("Info") => Severity::Info,
                Some("Warn") => Severity::Warn,
                Some("Crit") => Severity::Crit,
                other => panic!("{file}: unexpected severity {other:?}"),
            };
            let id = *FindingId::ALL.iter().find(|&&id| variant(id) == name).expect("known variant");
            assert!(Check::of(id).severities.contains(&severity), "{file}: {id} with {severity}");
            pairs += 1;
        }
    }
    // Most findings are created as `Finding::new(FindingId::…, Severity::…, …)`.
    assert!(pairs > 40, "found only {pairs} id/severity pairs");
}

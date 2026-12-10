//! Keeps README.md consistent with the code: options, STARTTLS ports, finding ids (and the findings table
//! with the check catalog), error kinds and `just` recipes the README lists must exist, and the ones that exist must be listed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::CommandFactory;
use tls_check::Args;
use tls_check_model::{Check, FindingId, Severity, StartTls};

fn workspace_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn readme() -> String {
    workspace_file("README.md")
}

/// The body of the section starting with `heading` (a full heading line), up to the next heading of
/// the same or a higher level.
fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let level = heading.chars().take_while(|&c| c == '#').count();
    let start = text.find(&format!("\n{heading}\n")).unwrap_or_else(|| panic!("README has no `{heading}`"));
    let body = &text[start + heading.len() + 2..];
    let end = body
        .match_indices('\n')
        .map(|(i, _)| i + 1)
        .find(|&i| {
            let hashes = body[i..].chars().take_while(|&c| c == '#').count();
            (1..=level).contains(&hashes) && body[i + hashes..].starts_with(' ')
        })
        .unwrap_or(body.len());
    &body[..end]
}

/// First cell of every table row (header and separator rows skipped).
fn first_cells(table: &str) -> Vec<&str> {
    table
        .lines()
        .filter(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| l.split('|').nth(1).unwrap_or_default().trim())
        .collect()
}

/// Backticked spans of `text`.
fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

#[test]
fn options_table_lists_exactly_the_cli_options() {
    let readme = readme();
    let documented: BTreeSet<String> = first_cells(section(&readme, "### Options"))
        .into_iter()
        .flat_map(code_spans)
        .map(|span| span.split(' ').next().unwrap_or_default().to_owned())
        .collect();
    let command = Args::command();
    let actual: BTreeSet<String> = command
        .get_arguments()
        .filter(|a| !a.is_positional())
        .flat_map(|a| {
            let long = a.get_long().map(|l| format!("--{l}"));
            let short = a.get_short().map(|s| format!("-{s}"));
            long.into_iter().chain(short)
        })
        .collect();
    assert_eq!(documented, actual, "README `### Options` vs. clap");
}

#[test]
fn starttls_port_table_matches_auto_selection() {
    let readme = readme();
    let table = section(&readme, "### STARTTLS");
    let mut documented = BTreeSet::new();
    for line in table.lines().filter(|l| l.starts_with('|')).skip(2) {
        let cells: Vec<_> = line.split('|').map(str::trim).collect();
        let protocol = cells[2].trim_matches('`');
        for port in cells[1].split(", ") {
            documented.insert((port.parse::<u16>().expect("port"), protocol.to_owned()));
        }
    }
    let actual: BTreeSet<_> =
        (0..=u16::MAX).filter_map(|p| StartTls::for_port(p).map(|s| (p, s.name().to_owned()))).collect();
    assert_eq!(documented, actual, "README STARTTLS port table vs. StartTls::for_port");
}

#[test]
fn starttls_option_lists_every_protocol() {
    let readme = readme();
    let row = section(&readme, "### Options")
        .lines()
        .find(|l| l.starts_with("| `--starttls <proto>`"))
        .expect("--starttls row");
    let documented: BTreeSet<_> = code_spans(row).into_iter().skip(1).collect();
    let actual: BTreeSet<_> = StartTls::ALL.iter().map(|p| p.name()).collect();
    assert_eq!(documented, actual);
}

#[test]
fn mentioned_finding_ids_exist() {
    let readme = readme();
    let areas: BTreeSet<_> =
        FindingId::ALL.iter().map(|id| id.as_str().split('.').next().unwrap_or_default()).collect();
    let unknown: Vec<_> = code_spans(&readme)
        .into_iter()
        .filter(|span| {
            span.split_once('.').is_some_and(|(area, rest)| areas.contains(area) && !rest.is_empty())
        })
        .filter(|span| span.parse::<FindingId>().is_err())
        .collect();
    assert!(unknown.is_empty(), "README mentions unknown finding ids: {unknown:?}");
}

#[test]
fn error_kinds_match_the_schema() {
    let readme = readme();
    let json = section(&readme, "### JSON output");
    let kinds_span = json
        .split("\"kind\": ")
        .nth(1)
        .expect("error kind list")
        .split(", \"message\"")
        .next()
        .unwrap_or_default();
    let documented: BTreeSet<_> = kinds_span.split('|').map(|k| k.trim_matches('"').to_owned()).collect();
    let schema: serde_json::Value =
        serde_json::from_str(&workspace_file("schema/error.schema.json")).expect("schema");
    let actual: BTreeSet<_> = schema["$defs"]["ErrorKind"]["oneOf"]
        .as_array()
        .expect("ErrorKind variants")
        .iter()
        .map(|v| v["const"].as_str().expect("const").to_owned())
        .collect();
    assert_eq!(documented, actual, "README error kinds vs. schema/error.schema.json");
}

#[test]
fn development_table_lists_exactly_the_just_recipes() {
    let readme = readme();
    let documented: BTreeSet<String> = first_cells(section(&readme, "## Development"))
        .into_iter()
        .flat_map(code_spans)
        .filter_map(|span| span.strip_prefix("just "))
        .map(|cmd| cmd.split(' ').next().unwrap_or_default().to_owned())
        .collect();
    let actual: BTreeSet<String> = workspace_file("Justfile")
        .lines()
        .filter(|l| l.starts_with(|c: char| c.is_ascii_lowercase()) && !l.contains(":="))
        .filter_map(|l| {
            l.split_once(':').map(|(head, _)| head.split(' ').next().unwrap_or_default().to_owned())
        })
        .filter(|name| name != "default")
        .collect();
    assert_eq!(documented, actual, "README `## Development` vs. Justfile");
}

fn severity(span: &str) -> Option<Severity> {
    match span {
        "OK" => Some(Severity::Ok),
        "INFO" => Some(Severity::Info),
        "WARN" => Some(Severity::Warn),
        "CRIT" => Some(Severity::Crit),
        _ => None,
    }
}

/// The "Examples of findings" table (`| Finding | Severity | IDs |`) covers every catalog entry: each id is
/// listed in at least one row, the row's severity is one the entry can have, and every severity the entry
/// can have is named (in backticks) in one of its rows.
#[test]
fn findings_table_matches_the_check_catalog() {
    let readme = readme();
    let section = section(&readme, "## Findings and severities");
    let table = section.split("Examples of findings:").nth(1).expect("findings table");
    let rows: Vec<_> = table
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .collect();
    assert_ne!(rows.len(), 0, "no rows");
    let mut named: BTreeMap<FindingId, BTreeSet<Severity>> = BTreeMap::new();
    for row in rows {
        let cells: Vec<_> = row.split('|').map(str::trim).collect();
        let [_, finding, row_severity, ids, _] = cells[..] else { panic!("row needs 3 cells: {row}") };
        let row_severity =
            severity(row_severity.trim_matches('`')).unwrap_or_else(|| panic!("severity: {row}"));
        let mentioned: BTreeSet<_> = code_spans(finding).into_iter().filter_map(severity).collect();
        let ids: Vec<FindingId> = code_spans(ids)
            .into_iter()
            .map(|id| id.parse().unwrap_or_else(|_| panic!("unknown id {id} in {row}")))
            .collect();
        assert!(!ids.is_empty(), "no ids: {row}");
        for id in ids {
            let check = Check::of(id);
            assert!(check.severities.contains(&row_severity), "{id} cannot be {row_severity}: {row}");
            let entry = named.entry(id).or_default();
            entry.insert(row_severity);
            entry.extend(mentioned.iter().filter(|s| check.severities.contains(s)));
        }
    }
    for check in Check::all() {
        let listed = named.get(&check.id).cloned().unwrap_or_default();
        let expected: BTreeSet<_> = check.severities.iter().copied().collect();
        assert_eq!(listed, expected, "README findings table: severities of {}", check.id);
    }
}

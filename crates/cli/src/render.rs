//! Rendering of a [`Report`]: human-readable (sections, aligned `label value` lines, optional colors)
//! or JSON.

use std::fmt::Display;
use std::io::{self, Write};
use std::time::Duration;

use owo_colors::{OwoColorize, Style};
use time::{OffsetDateTime, UtcOffset};
use tls_check_engine::CheckError;
use tls_check_model::{
    Caa, CcsInjection, ChainEntry, Check, CheckedEndpoint, Ct, Dane, DaneMatch, Endpoint, Enumeration,
    ErrorReport, FallbackScsv, Finding, FindingId, Grade, Heartbleed, Mode, Preference, Renegotiation,
    Report, Revocation, RevocationStatus, Robot, Scan, SctSource, Severity, Support, Target, Ticketbleed,
    TlsaRecord,
};

/// Writes `report` as pretty-printed JSON plus a trailing newline (never colored).
pub(crate) fn json(report: &Report, out: &mut impl Write) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, report)?;
    writeln!(out)
}

/// Writes a failed check as a pretty-printed [`ErrorReport`] (`{"schema_version", "target", "error": {"kind",
/// "message"}}`) plus a newline, so `--json` consumers get a parseable document on stdout even when the check
/// could not be performed.
pub(crate) fn json_error(target: &Target, error: &CheckError, out: &mut impl Write) -> io::Result<()> {
    let report = ErrorReport::new(target.clone(), error.kind(), error.to_string());
    serde_json::to_writer_pretty(&mut *out, &report)?;
    writeln!(out)
}

/// Width of the label column (after the two-space indent).
const LABEL_WIDTH: usize = 12;

/// Writes `report` as sections (Connection / Handshake / Certificate / Findings).
///
/// With `color`, headings, severities and finding ids are styled with ANSI escapes; without, the output
/// is plain text. Sections without data are omitted (Connection and Findings are always shown). The
/// Connection section has one `Connected` / `Failed` line per endpoint. The Certificate section lists the
/// chain as sent (`#i`, unparseable certificates as a placeholder with their fingerprint) and ends with one
/// `Trust` line per trust store and the leaf's `Revocation` status. In full mode, a Protocols section (one
/// line per probed version) and one section per supported version (cipher suites, groups, DH size,
/// signature schemes, renegotiation and compression, as far as probed) follow.
///
/// With one endpoint, its sections are unnamed and the Findings section lists the report's findings followed
/// by the endpoint's. With several (`--all-ips`), each checked endpoint gets its own `Handshake <peer>`,
/// `Certificate <peer>` (`Protocols <peer>`, `TLSv1.2 <peer>`, …) and `Findings <peer>` sections, and the final Findings section holds only the
/// report's own findings (DNS, failed addresses, differences between addresses, …). A graded (full mode)
/// report ends with the Grade section.
pub(crate) fn human(report: &Report, color: bool, out: &mut impl Write) -> io::Result<()> {
    let p = Painter { color };

    p.heading(out, "Connection")?;
    row(out, "Target", &report.target)?;
    if !report.addresses.is_empty() {
        let addresses: Vec<_> = report.addresses.iter().map(ToString::to_string).collect();
        row(out, "Addresses", addresses.join(", "))?;
    }
    for endpoint in &report.endpoints {
        match endpoint {
            Endpoint::Checked(e) => {
                row(out, "Connected", format_args!("{} ({})", e.peer, millis(e.connect_time)))
            }
            Endpoint::Failed(e) => row(out, "Failed", format_args!("{} ({})", e.peer, e.error.message)),
        }?;
    }

    let single = report.endpoints.len() == 1;
    for endpoint in &report.endpoints {
        let suffix = if single { String::new() } else { format!(" {}", endpoint.peer()) };
        match endpoint {
            Endpoint::Checked(endpoint) => {
                endpoint_sections(&p, endpoint, &suffix, out)?;
                if let Some(scan) = &endpoint.scan {
                    scan_sections(&p, scan, &suffix, out)?;
                }
                if let Some(hsts) = &endpoint.hsts {
                    writeln!(out)?;
                    p.heading(out, &format!("HTTP{suffix}"))?;
                    row(out, "HSTS", hsts)?;
                }
                if !single {
                    writeln!(out)?;
                    p.heading(out, &format!("Findings{suffix}"))?;
                    findings(&p, &endpoint.findings, out)?;
                }
            }
            // Full mode with a failed handshake: what the server accepts instead.
            Endpoint::Failed(endpoint) => {
                if let Some(scan) = &endpoint.scan {
                    scan_sections(&p, scan, &suffix, out)?;
                }
            }
        }
    }

    if let Some(caa) = &report.caa {
        writeln!(out)?;
        p.heading(out, "CAA")?;
        for (label, value) in caa_rows(caa) {
            row(out, label, value)?;
        }
    }

    if let Some(dane) = &report.dane {
        writeln!(out)?;
        p.heading(out, "DANE")?;
        for (label, value) in dane_rows(dane) {
            row(out, label, value)?;
        }
    }

    writeln!(out)?;
    p.heading(out, "Findings")?;
    if single {
        let all: Vec<_> = report.all_findings().cloned().collect();
        findings(&p, &all, out)?;
    } else {
        findings(&p, &report.findings, out)?;
    }

    if let Some(grade) = report.grade {
        grade_section(&p, report, grade, out)?;
    }
    Ok(())
}

/// Full mode: the Grade section, last so it sums up the report — the overall grade, one `Capped by` line per
/// capping finding id (worst first) and notes on what else limits it.
fn grade_section(p: &Painter, report: &Report, grade: Grade, out: &mut impl Write) -> io::Result<()> {
    writeln!(out)?;
    p.heading(out, "Grade")?;
    row(out, "Overall", p.paint(&grade.to_string(), grade_style(grade).bold()))?;
    for (i, (grade, title, id)) in caps(report).into_iter().enumerate() {
        let value = format!(
            "{}  {title}{}",
            p.paint(&format!("{grade:<2}"), grade_style(grade)),
            p.paint(&format!("({id})"), Style::new().dimmed())
        );
        row(out, if i == 0 { "Capped by" } else { "" }, value)?;
    }
    for (i, note) in grade_notes(report).iter().enumerate() {
        row(out, if i == 0 { "Note" } else { "" }, note)?;
    }
    Ok(())
}

/// Per grade cap (worst first): its grade, the title of the first finding with its id followed by a space
/// (`+n more` counts further findings with other titles, e.g. one per address; empty if no finding has the id)
/// and the id.
fn caps(report: &Report) -> Vec<(Grade, String, FindingId)> {
    report
        .grade_caps
        .iter()
        .map(|cap| {
            let mut titles: Vec<&str> = Vec::new();
            for finding in report.all_findings().filter(|f| f.id == cap.id) {
                if !titles.contains(&finding.title.as_str()) {
                    titles.push(&finding.title);
                }
            }
            let title = match titles.as_slice() {
                [] => String::new(),
                [title] => format!("{title} "),
                [title, rest @ ..] => format!("{title} (+{} more) ", rest.len()),
            };
            (cap.grade, title, cap.id)
        })
        .collect()
}

/// [`caps`] as plain lines: `C   <title> (<id>)`.
#[cfg(test)]
fn cap_lines(report: &Report) -> Vec<String> {
    caps(report).into_iter().map(|(grade, title, id)| format!("{grade:<2}  {title}({id})")).collect()
}

/// What else the grade rests on: an incomplete scan (it may be too good), and why an HTTP target graded `A`
/// without caps did not get `A+` (an address without a confirmed HSTS policy).
fn grade_notes(report: &Report) -> Vec<String> {
    let mut notes = Vec::new();
    let http = report.endpoints.iter().any(|e| matches!(e, Endpoint::Checked(e) if e.hsts.is_some()));
    if report.grade == Some(Grade::A) && report.grade_caps.is_empty() && http {
        notes.push("no A+: not every address serves HSTS".to_owned());
    }
    if report.all_findings().any(|f| f.id == FindingId::ScanIncomplete) {
        notes.push(format!("rests on an incomplete scan ({})", FindingId::ScanIncomplete));
    }
    notes
}

fn grade_style(grade: Grade) -> Style {
    match grade {
        Grade::APlus | Grade::A => Style::new().green(),
        Grade::AMinus | Grade::B | Grade::C => Style::new().yellow(),
        Grade::F => Style::new().red(),
    }
}

/// Handshake and Certificate sections of one endpoint, headings followed by `suffix`.
fn endpoint_sections(
    p: &Painter,
    endpoint: &CheckedEndpoint,
    suffix: &str,
    out: &mut impl Write,
) -> io::Result<()> {
    let hs = &endpoint.handshake;
    writeln!(out)?;
    p.heading(out, &format!("Handshake{suffix}"))?;
    row(out, "SNI", hs.sni.as_deref().unwrap_or("-"))?;
    row(out, "Version", &hs.version)?;
    row(out, "Cipher", &hs.cipher_suite)?;
    row(out, "Group", hs.key_exchange_group.as_ref().map_or("-", |g| g.name.as_str()))?;
    row(out, "ALPN", hs.alpn.as_deref().unwrap_or("-"))?;
    row(out, "OCSP", if hs.ocsp_stapled { "stapled" } else { "not stapled" })?;
    if let Some(count) = hs.sct_count {
        row(out, "SCTs", sct_count(count, &endpoint.ct))?;
    }
    row(
        out,
        "Client auth",
        match &hs.client_auth {
            None => "not requested",
            Some(request) if request.sent => "requested, certificate sent",
            Some(_) => "requested, no certificate sent",
        },
    )?;
    for (i, ca) in hs.client_auth.iter().flat_map(|r| &r.acceptable_cas).enumerate() {
        row(out, if i == 0 { "Client CAs" } else { "" }, ca)?;
    }
    row(out, "Time", millis(hs.handshake_time))?;

    if endpoint.chain.is_empty() {
        return Ok(());
    }
    writeln!(out)?;
    p.heading(out, &format!("Certificate{suffix}"))?;
    for (i, entry) in endpoint.chain.iter().enumerate() {
        let index = format!("#{i}");
        let indent = " ".repeat(index.len());
        let cert = match entry {
            ChainEntry::Parsed(cert) => cert,
            ChainEntry::Unparseable(entry) => {
                row(out, &index, format_args!("(unparseable: {})", entry.error))?;
                row(out, format_args!("{indent} SHA-256"), &entry.fingerprints.sha256)?;
                continue;
            }
        };
        row(out, format_args!("{index} Subject"), &cert.subject)?;
        if !cert.subject_alt_names.is_empty() {
            let names: Vec<_> = cert.subject_alt_names.iter().map(ToString::to_string).collect();
            row(out, format_args!("{indent} SANs"), names.join(", "))?;
        }
        row(out, format_args!("{indent} Issuer"), &cert.issuer)?;
        row(out, format_args!("{indent} Serial"), &cert.serial)?;
        let validity = &cert.validity;
        row(
            out,
            format_args!("{indent} Valid"),
            format_args!("{} to {}", utc(validity.not_before), utc(validity.not_after)),
        )?;
        row(out, format_args!("{indent} Key"), &cert.public_key)?;
        row(out, format_args!("{indent} Signature"), &cert.signature_algorithm)?;
        row(out, format_args!("{indent} SHA-256"), &cert.fingerprints.sha256)?;
    }
    for (i, result) in endpoint.trust.iter().enumerate() {
        let status = if result.trusted {
            format!("trusted ({})", result.anchor.as_deref().unwrap_or("-"))
        } else {
            format!("not trusted ({})", result.error.as_deref().unwrap_or("-"))
        };
        row(out, if i == 0 { "Trust" } else { "" }, format_args!("{}: {status}", result.store))?;
    }
    for (i, fetched) in endpoint.aia_fetched.iter().enumerate() {
        let label = if i == 0 { "AIA fetched" } else { "" };
        row(out, label, format_args!("{} ({})", fetched.subject, fetched.url))?;
    }
    row(out, "Revocation", revocation(&endpoint.revocation))?;
    for (i, line) in ct_lines(&endpoint.ct).iter().enumerate() {
        row(out, if i == 0 { "CT" } else { "" }, line)?;
    }
    if let Some(dane) = &endpoint.dane {
        row(out, "DANE", dane_match(dane))?;
    }
    Ok(())
}

/// Full mode: the Protocols section (one row per probed version, then `TLS_FALLBACK_SCSV`, Heartbleed,
/// ROBOT, CCS injection and Ticketbleed if probed) and a section per supported version with
/// its cipher suites (one per line; `SSLv2`: cipher specs), groups, DH size, signature schemes and
/// renegotiation/compression, headings followed by `suffix`.
fn scan_sections(p: &Painter, scan: &Scan, suffix: &str, out: &mut impl Write) -> io::Result<()> {
    writeln!(out)?;
    p.heading(out, &format!("Protocols{suffix}"))?;
    for version in &scan.versions {
        match &version.detail {
            Some(detail) => row(out, &version.version, format_args!("{} ({detail})", version.support)),
            None => row(out, &version.version, version.support),
        }?;
    }
    if let Some(fallback) = &scan.fallback_scsv {
        row(out, "Fallback", fallback_status(fallback))?;
    }
    if let Some(heartbleed) = &scan.heartbleed {
        row(out, "Heartbleed", heartbleed_status(heartbleed))?;
    }
    if let Some(robot) = &scan.robot {
        row(out, "ROBOT", robot_status(robot))?;
    }
    if let Some(ccs) = &scan.ccs_injection {
        row(out, "CCS inject", ccs_status(ccs))?;
    }
    if let Some(ticketbleed) = &scan.ticketbleed {
        row(out, "Ticketbleed", ticketbleed_status(ticketbleed))?;
    }
    for version in scan.versions.iter().filter(|v| v.support == Support::Supported) {
        writeln!(out)?;
        p.heading(out, &format!("{}{suffix}", version.version))?;
        let mut rows = Vec::new();
        if let Some(specs) = &version.cipher_specs {
            let lines = if specs.is_empty() {
                vec!["none".to_owned()]
            } else {
                specs.iter().map(ToString::to_string).collect()
            };
            rows.extend(labeled("Ciphers", lines));
        }
        if let Some(suites) = &version.cipher_suites {
            rows.extend(labeled("Ciphers", enumeration_lines(suites, true)));
        }
        if let Some(groups) = &version.groups {
            rows.extend(labeled("Groups", enumeration_lines(groups, false)));
        }
        if let Some(bits) = version.dh_bits {
            rows.push(("DH", format!("{bits} bits")));
        }
        if let Some(schemes) = &version.signature_schemes {
            rows.extend(labeled("Signatures", enumeration_lines(schemes, false)));
        }
        if let Some(renegotiation) = &version.renegotiation {
            rows.extend(renegotiation_rows(renegotiation));
        }
        for (label, value) in rows {
            row(out, label, value)?;
        }
    }
    Ok(())
}

/// `lines` with `label` on the first one only.
fn labeled(label: &'static str, lines: Vec<String>) -> impl Iterator<Item = (&'static str, String)> {
    lines.into_iter().enumerate().map(move |(i, line)| (if i == 0 { label } else { "" }, line))
}

/// The values (one per line, or comma-separated on one), `none` without any, then whose preference
/// decides and why the list may be incomplete.
fn enumeration_lines(enumeration: &Enumeration, one_per_line: bool) -> Vec<String> {
    let names = enumeration.values.iter().map(ToString::to_string);
    let mut lines: Vec<String> = if enumeration.values.is_empty() {
        vec!["none".to_owned()]
    } else if one_per_line {
        names.collect()
    } else {
        vec![names.collect::<Vec<_>>().join(", ")]
    };
    if let Some(preference) = enumeration.preference {
        lines.push(match preference {
            Preference::Server => "(server preference)".to_owned(),
            Preference::Client => "(client preference)".to_owned(),
            Preference::Mixed => "(mixed preference)".to_owned(),
        });
    }
    if let Some(reason) = &enumeration.incomplete {
        lines.push(format!("(incomplete: {reason})"));
    }
    lines
}

/// `SCSV supported (<version> fallback refused)`, `SCSV not supported (<version> fallback accepted[, TLS 1.3
/// downgrade sentinel])` or `unknown (<detail>)`.
fn fallback_status(fallback: &FallbackScsv) -> String {
    let version = &fallback.version;
    match (fallback.supported, fallback.downgrade_sentinel) {
        (Some(true), _) => format!("SCSV supported ({version} fallback refused)"),
        (Some(false), Some(true)) => {
            format!("SCSV not supported ({version} fallback accepted, TLS 1.3 downgrade sentinel)")
        }
        (Some(false), _) => format!("SCSV not supported ({version} fallback accepted)"),
        (None, _) => format!("unknown ({})", fallback.detail.as_deref().unwrap_or("-")),
    }
}

/// `not vulnerable (<version>, no heartbeat extension|over-long heartbeat not answered)`, `vulnerable
/// (<version>, over-long heartbeat answered)` or `unknown (<detail>)`.
fn heartbleed_status(heartbleed: &Heartbleed) -> String {
    let version = &heartbleed.version;
    match (heartbleed.vulnerable, heartbleed.heartbeat) {
        (Some(true), _) => format!("vulnerable ({version}, over-long heartbeat answered)"),
        (Some(false), Some(false)) => format!("not vulnerable ({version}, no heartbeat extension)"),
        (Some(false), _) => format!("not vulnerable ({version}, over-long heartbeat not answered)"),
        (None, _) => format!("unknown ({})", heartbleed.detail.as_deref().unwrap_or("-")),
    }
}

/// `not vulnerable (<version>, no RSA key exchange|same reaction to valid and invalid padding)`,
/// `vulnerable (<version>, strong|weak oracle[, shortened message flow])` or `unknown (<detail>)`.
fn robot_status(robot: &Robot) -> String {
    let version = &robot.version;
    match (robot.vulnerable, robot.rsa_key_exchange) {
        (Some(true), _) => {
            let strength = if robot.strong_oracle == Some(false) { "weak" } else { "strong" };
            let flow = if robot.shortened_flow == Some(true) { ", shortened message flow" } else { "" };
            format!("vulnerable ({version}, {strength} oracle{flow})")
        }
        (Some(false), Some(false)) => format!("not vulnerable ({version}, no RSA key exchange)"),
        (Some(false), _) => format!("not vulnerable ({version}, same reaction to valid and invalid padding)"),
        (None, _) => format!("unknown ({})", robot.detail.as_deref().unwrap_or("-")),
    }
}

/// `not vulnerable (<version>, early ChangeCipherSpec refused: <reaction>)`, `vulnerable (<version>, early
/// ChangeCipherSpec accepted: <reaction>)` or `unknown (<detail>)`.
fn ccs_status(ccs: &CcsInjection) -> String {
    let version = &ccs.version;
    let reaction = ccs.reaction.as_deref().unwrap_or("-");
    match ccs.vulnerable {
        Some(true) => format!("vulnerable ({version}, early ChangeCipherSpec accepted: {reaction})"),
        Some(false) => format!("not vulnerable ({version}, early ChangeCipherSpec refused: {reaction})"),
        None => format!("unknown ({})", ccs.detail.as_deref().unwrap_or("-")),
    }
}

/// `not vulnerable (<version>, no session tickets|session ID echoed as sent)`, `vulnerable (<version>,
/// session ID padded to 32 bytes)` or `unknown (<detail>)`.
fn ticketbleed_status(ticketbleed: &Ticketbleed) -> String {
    let version = &ticketbleed.version;
    match (ticketbleed.vulnerable, ticketbleed.session_ticket) {
        (Some(true), _) => format!("vulnerable ({version}, session ID padded to 32 bytes)"),
        (Some(false), Some(false)) => format!("not vulnerable ({version}, no session tickets)"),
        (Some(false), _) => format!("not vulnerable ({version}, session ID echoed as sent)"),
        (None, _) => format!("unknown ({})", ticketbleed.detail.as_deref().unwrap_or("-")),
    }
}

/// `Secure reneg` (`yes`, `no (RFC 5746 not supported)`, `unknown (<detail>)`) and, if known,
/// `Compression` (`none`, `DEFLATE`, `method <n>`).
fn renegotiation_rows(renegotiation: &Renegotiation) -> Vec<(&'static str, String)> {
    let status = match (renegotiation.secure, &renegotiation.detail) {
        (Some(true), _) => "yes".to_owned(),
        (Some(false), _) => "no (RFC 5746 not supported)".to_owned(),
        (None, detail) => format!("unknown ({})", detail.as_deref().unwrap_or("-")),
    };
    let mut rows = vec![("Secure reneg", status)];
    if let Some(method) = renegotiation.compression_method {
        let compression = match method {
            0 => "none".to_owned(),
            1 => "DEFLATE".to_owned(),
            other => format!("method {other}"),
        };
        rows.push(("Compression", compression));
    }
    rows
}

/// Rows of the DANE section: the name looked up, the DNSSEC status, one row per TLSA record (long data
/// shortened), `none (DANE does not apply)` or why not looked up without records, then the detail.
fn dane_rows(dane: &Dane) -> Vec<(&'static str, String)> {
    let mut rows = vec![("Name", dane.name.clone())];
    if let Some(dnssec) = dane.dnssec {
        rows.push(("DNSSEC", dnssec.to_string()));
    }
    if dane.records.is_empty() {
        let value = dane.detail.clone().unwrap_or_else(|| "none (DANE does not apply)".to_owned());
        rows.push(("Records", value));
        return rows;
    }
    for (i, record) in dane.records.iter().enumerate() {
        rows.push((if i == 0 { "Records" } else { "" }, tlsa_record(record)));
    }
    if let Some(detail) = &dane.detail {
        rows.push(("", detail.clone()));
    }
    rows
}

/// A TLSA record in presentation format, data longer than a SHA-256 digest shortened to its first 16 bytes.
fn tlsa_record(record: &TlsaRecord) -> String {
    if record.data.len() <= 64 {
        return record.to_string();
    }
    let short = record.data.get(..32).unwrap_or(&record.data);
    format!(
        "{} {} {} {short}… ({} bytes)",
        record.usage,
        record.selector,
        record.matching_type,
        record.data.len() / 2
    )
}

/// `matched (3 1 1 …)`, `no matching record`.
fn dane_match(dane: &DaneMatch) -> String {
    match &dane.record {
        Some(record) if dane.matched => format!("matched ({})", tlsa_record(record)),
        _ => "no matching record".to_owned(),
    }
}

/// `0`, `3 (2 embedded, 1 stapled OCSP response)`.
fn sct_count(count: usize, ct: &Ct) -> String {
    let by_source: Vec<_> = [SctSource::Embedded, SctSource::OcspStapled, SctSource::TlsExtension]
        .into_iter()
        .filter_map(|source| {
            let n = ct.scts.iter().filter(|sct| sct.source == source).count();
            (n > 0).then(|| format!("{n} {source}"))
        })
        .collect();
    if by_source.is_empty() { count.to_string() } else { format!("{count} ({})", by_source.join(", ")) }
}

/// One line per SCT (`Google 'Argon2026h2' (usable), embedded 2026-… UTC`, the log id if the log is not
/// known), then the policy verdict (`policy met`, `policy not met`) or why the logs are unknown, then why
/// the TLS extension's SCTs are unknown.
fn ct_lines(ct: &Ct) -> Vec<String> {
    let mut lines: Vec<_> = ct
        .scts
        .iter()
        .map(|sct| {
            let log = match &sct.log {
                Some(log) => format!("{} ({})", log.description, log.state),
                None if ct.detail.is_none() => format!("unknown log {}", sct.log_id),
                None => format!("log {}", sct.log_id),
            };
            format!("{log}, {} {}", sct.source, utc(sct.timestamp))
        })
        .collect();
    match (ct.policy_met, &ct.detail) {
        (Some(true), _) => lines.push("policy met".to_owned()),
        (Some(false), _) => lines.push("policy not met".to_owned()),
        (None, Some(detail)) => lines.push(detail.clone()),
        (None, None) => {}
    }
    lines.extend(ct.extension_detail.clone());
    lines
}

/// Rows of the CAA section: one per record (`0 issue "letsencrypt.org" (at example.com)`; `none (any CA may
/// issue)` or why not looked up without records), one per judged issuer (`CN=R13, … (letsencrypt.org):
/// permitted`), then the detail if the issuers could not be judged.
fn caa_rows(caa: &Caa) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    let owner = caa.owner.as_deref().unwrap_or(&caa.name);
    for (i, record) in caa.records.iter().enumerate() {
        rows.push((if i == 0 { "Records" } else { "" }, format!("{record} (at {owner})")));
    }
    if caa.records.is_empty() {
        let value = caa.detail.clone().unwrap_or_else(|| "none (any CA may issue)".to_owned());
        return vec![("Records", value)];
    }
    for (i, issuer) in caa.issuers.iter().enumerate() {
        let wildcard = if issuer.wildcard { " (wildcard)" } else { "" };
        let verdict = match (issuer.permitted, &issuer.permitted_by) {
            (Some(true), Some(domain)) => format!("permitted ({domain})"),
            (Some(true), None) => "permitted".to_owned(),
            (Some(false), _) if issuer.domains.is_empty() => {
                "not permitted (no CAA domains disclosed)".to_owned()
            }
            (Some(false), _) => format!("not permitted (CAA domains: {})", issuer.domains.join(", ")),
            (None, _) => "unknown".to_owned(),
        };
        rows.push((if i == 0 { "Issuer" } else { "" }, format!("{}{wildcard}: {verdict}", issuer.issuer)));
    }
    if let Some(detail) = &caa.detail {
        rows.push(("", detail.clone()));
    }
    rows
}

/// `good (stapled OCSP response, next update …)`, `revoked 2026-… UTC, keyCompromise (OCSP responder)`,
/// `unknown (not queried (--offline))`.
fn revocation(r: &Revocation) -> String {
    let source = r.source.map(|s| s.to_string());
    match r.status {
        RevocationStatus::Good => {
            let next = r.next_update.map_or_default(|t| format!(", next update {}", utc(t)));
            format!("good ({}{next})", source.unwrap_or_default())
        }
        RevocationStatus::Revoked => {
            let at = r.revoked_at.map_or_default(|t| format!(" {}", utc(t)));
            let reason = r.revocation_reason.as_ref().map_or_default(|reason| format!(", {reason}"));
            format!("revoked{at}{reason} ({})", source.unwrap_or_default())
        }
        RevocationStatus::Unknown => {
            let parts: Vec<_> = source.into_iter().chain(r.detail.clone()).collect();
            if parts.is_empty() { "unknown".to_owned() } else { format!("unknown ({})", parts.join(": ")) }
        }
    }
}

/// Finding lines (`SEVERITY  title (id)` plus an indented detail line), or `No findings`.
fn findings(p: &Painter, findings: &[Finding], out: &mut impl Write) -> io::Result<()> {
    if findings.is_empty() {
        writeln!(out, "  No findings")?;
    }
    for finding in findings {
        let severity = format!("{:<4}", finding.severity);
        let id = format!("({})", finding.id);
        writeln!(
            out,
            "  {}  {} {}",
            p.paint(&severity, severity_style(finding.severity)),
            finding.title,
            p.paint(&id, Style::new().dimmed()),
        )?;
        if let Some(detail) = &finding.detail {
            writeln!(out, "        {detail}")?;
        }
    }
    Ok(())
}

/// Writes the check catalog (`--list-checks`): a header, the checks grouped by area (in order of first
/// appearance) with id, severities, marks for the modes and whether third-party lookups are needed, and the
/// title with the conditions as a note in brackets; then a footer with the count and the `filters` that selected them.
pub(crate) fn checks(
    checks: &[Check],
    filters: &[&str],
    color: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    const SEVERITY_WIDTH: usize = 11;
    let p = Painter { color };
    let id_width = checks.iter().map(|c| c.id.as_str().len()).max().unwrap_or(0).max("ID".len() - 2);
    writeln!(
        out,
        "{:<width$}{:<SEVERITY_WIDTH$}{:<6}{:<5}{:<8}TITLE",
        "ID",
        "SEVERITY",
        "QUICK",
        "FULL",
        "ONLINE",
        width = id_width + 3,
    )?;
    let mut areas: Vec<&str> = Vec::new();
    for check in checks {
        if !areas.contains(&check.area()) {
            areas.push(check.area());
        }
    }
    let mark = |set: bool| if set { "✓" } else { "" };
    for area in areas {
        writeln!(out)?;
        p.heading(out, area)?;
        for check in checks.iter().filter(|c| c.area() == area) {
            let plain_width = check.severities.iter().map(|s| s.to_string().len() + 1).sum::<usize>() - 1;
            let severities: Vec<_> =
                check.severities.iter().map(|&s| p.paint(&s.to_string(), severity_style(s))).collect();
            let conditions: Vec<_> = check.conditions.iter().map(|c| c.description()).collect();
            let note = if conditions.is_empty() {
                String::new()
            } else {
                format!(" {}", p.paint(&format!("[{}]", conditions.join("; ")), Style::new().dimmed()))
            };
            writeln!(
                out,
                "  {:<id_width$} {}{:pad$}{:<6}{:<5}{:<8}{}{note}",
                check.id.as_str(),
                severities.join("/"),
                "",
                mark(check.modes.contains(&Mode::Quick)),
                mark(check.modes.contains(&Mode::Full)),
                mark(check.online),
                check.title,
                pad = SEVERITY_WIDTH.saturating_sub(plain_width),
            )?;
        }
    }
    writeln!(out)?;
    let total = FindingId::ALL.len();
    let count = if checks.len() == total && filters.is_empty() {
        format!("{total} checks")
    } else {
        format!("{} of {total} checks", checks.len())
    };
    let filters = if filters.is_empty() { String::new() } else { format!(" ({})", filters.join(" ")) };
    writeln!(
        out,
        "{count}{filters}. ONLINE: needs third-party lookups (never with --offline); [...]: conditions."
    )
}

/// Applies styles only when colors are enabled.
struct Painter {
    color: bool,
}

impl Painter {
    fn paint(&self, text: &str, style: Style) -> String {
        if self.color { text.style(style).to_string() } else { text.to_owned() }
    }

    fn heading(&self, out: &mut impl Write, title: &str) -> io::Result<()> {
        writeln!(out, "{}", self.paint(title, Style::new().bold()))
    }
}

fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Ok => Style::new().green(),
        Severity::Info => Style::new().cyan(),
        Severity::Warn => Style::new().yellow(),
        Severity::Crit => Style::new().bold().red(),
    }
}

/// Writes an indented `label value` line; labels are padded to [`LABEL_WIDTH`].
fn row(out: &mut impl Write, label: impl Display, value: impl Display) -> io::Result<()> {
    writeln!(out, "  {:<LABEL_WIDTH$} {value}", label.to_string())
}

/// `2026-01-01 00:00:00 UTC`
fn utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn millis(d: Duration) -> String {
    format!("{} ms", d.as_millis())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use time::OffsetDateTime;
    use tls_check_model::{
        AltName, CaaIssuer, CaaRecord, CcsInjection, Certificate, Check, CipherSpec, ClientAuthRequest,
        CodePoint, CtLog, CtLogState, DnssecStatus, Enumeration, ErrorInfo, ErrorKind, FailedEndpoint,
        FallbackScsv, FetchedCertificate, FindingId, Fingerprints, Grade, GradeCap, Handshake, Heartbleed,
        Hsts, Preference, PublicKey, Renegotiation, RevocationSource, Robot, Scan, Sct, Support, TlsaRecord,
        TrustResult, TrustStoreKind, UnparseableCertificate, Validity, VersionScan,
    };
    use tls_check_net::DnsError;

    use super::*;

    fn render(report: &Report, color: bool) -> String {
        let mut out = Vec::new();
        human(report, color, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn handshake() -> Handshake {
        Handshake {
            sni: Some("example.com".into()),
            version: CodePoint::new(0x0303, "TLSv1.2"),
            cipher_suite: CodePoint::new(0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x001d, "x25519")),
            alpn: None,
            ocsp_stapled: true,
            client_auth: None,
            sct_count: None,
            handshake_time: Duration::from_millis(31),
        }
    }

    fn certificate(subject: &str, issuer: &str, dns_names: &[&str]) -> Certificate {
        Certificate {
            subject: subject.into(),
            subject_alt_names: dns_names.iter().map(|n| AltName::Dns((*n).into())).collect(),
            issuer: issuer.into(),
            self_signed: subject == issuer,
            serial: "04:a3".into(),
            fingerprints: Fingerprints { sha256: "AB:CD:EF".into(), sha1: "01:23".into() },
            public_key: PublicKey {
                algorithm: "EC".into(),
                bits: Some(256),
                curve: Some("secp256r1".into()),
            },
            signature_algorithm: "ecdsa-with-SHA256".into(),
            validity: Validity {
                // 2026-01-01T00:00:00Z, 2026-04-01T12:30:05Z
                not_before: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
                not_after: OffsetDateTime::from_unix_timestamp(1_775_046_605).unwrap(),
            },
            subject_key_id: None,
            authority_key_id: None,
        }
    }

    fn trust() -> Vec<TrustResult> {
        vec![
            TrustResult {
                store: TrustStoreKind::System,
                trusted: false,
                anchor: None,
                error: Some("no path to a trusted root".into()),
            },
            TrustResult {
                store: TrustStoreKind::Mozilla,
                trusted: true,
                anchor: Some("CN=Example Root".into()),
                error: None,
            },
        ]
    }

    fn checked(peer: &str, handshake: Handshake, chain: Vec<ChainEntry>, findings: Vec<Finding>) -> Endpoint {
        Endpoint::Checked(CheckedEndpoint {
            peer: peer.parse().unwrap(),
            connect_time: Duration::from_micros(12_400),
            handshake,
            trust: if chain.is_empty() { Vec::new() } else { trust() },
            aia_fetched: Vec::new(),
            revocation: Revocation {
                detail: Some("not queried (--offline)".into()),
                ocsp_responder: Some("http://ocsp.example.test".into()),
                ..Revocation::default()
            },
            ct: Ct::default(),
            dane: None,
            scan: None,
            hsts: None,
            chain,
            findings,
        })
    }

    fn no_pq() -> Finding {
        Finding::new(FindingId::KxNoPq, Severity::Warn, "No post-quantum key exchange")
            .with_detail("Negotiated x25519 with TLSv1.2")
    }

    fn full_report() -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.addresses = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        let chain = vec![
            ChainEntry::Parsed(certificate(
                "CN=example.com",
                "CN=Example CA",
                &["example.com", "www.example.com"],
            )),
            ChainEntry::Parsed(certificate("CN=Example CA", "CN=Example Root", &[])),
        ];
        let client_auth = ClientAuthRequest {
            acceptable_cas: vec!["CN=Example Client CA".into(), "O=Example, CN=Other Client CA".into()],
            sent: false,
        };
        let handshake = Handshake { client_auth: Some(client_auth), ..handshake() };
        report.endpoints = vec![checked("192.0.2.1:443", handshake, chain, vec![no_pq()])];
        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { unreachable!() };
        endpoint.revocation = Revocation {
            status: RevocationStatus::Good,
            source: Some(RevocationSource::OcspStapled),
            ocsp_responder: Some("http://ocsp.example.test".into()),
            // 2026-01-02T00:00:00Z, 2026-01-09T00:00:00Z
            this_update: OffsetDateTime::from_unix_timestamp(1_767_312_000).ok(),
            next_update: OffsetDateTime::from_unix_timestamp(1_767_916_800).ok(),
            ..Revocation::default()
        };
        endpoint.handshake.sct_count = Some(2);
        endpoint.ct = Ct {
            scts: vec![
                sct(SctSource::Embedded, "AQ==", Some(("Google 'Argon2026h1'", CtLogState::Usable))),
                sct(SctSource::Embedded, "Ag==", Some(("Sectigo 'Elephant2026h1'", CtLogState::Qualified))),
            ],
            policy_met: Some(true),
            detail: None,
            extension_detail: None,
        };
        report.findings = vec![Finding::new(
            FindingId::TcpUnreachableAddress,
            Severity::Info,
            "1 of 2 addresses unreachable",
        )];
        report.caa = Some(Caa {
            name: "example.com".into(),
            owner: Some("example.com".into()),
            records: vec![CaaRecord {
                critical: false,
                tag: "issue".into(),
                value: "ca.example.test".into(),
            }],
            issuers: vec![caa_issuer(Some(true), false, &["ca.example.test"])],
            detail: None,
        });
        let record = tlsa(3, 1, &"0a".repeat(32));
        report.dane = Some(Dane {
            name: "_443._tcp.example.com".into(),
            dnssec: Some(DnssecStatus::Secure),
            records: vec![record.clone()],
            detail: None,
        });
        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { unreachable!() };
        endpoint.dane = Some(DaneMatch { matched: true, record: Some(record) });
        report
    }

    fn enumeration(values: Vec<CodePoint>, preference: Option<Preference>) -> Enumeration {
        Enumeration { values, preference, incomplete: None }
    }

    /// Full mode: one endpoint with `SSLv2`, TLS 1.0, 1.2 and 1.3; `SSLv3` unknown, TLS 1.1 rejected.
    fn no_heartbeat() -> Heartbleed {
        Heartbleed {
            version: CodePoint::version(0x0303),
            vulnerable: Some(false),
            heartbeat: Some(false),
            detail: None,
        }
    }

    fn ccs_refused() -> CcsInjection {
        CcsInjection {
            version: CodePoint::version(0x0303),
            vulnerable: Some(false),
            reaction: Some("fatal alert unexpected_message (10)".into()),
            detail: None,
        }
    }

    fn ticket_echoed() -> Ticketbleed {
        Ticketbleed {
            version: CodePoint::version(0x0303),
            vulnerable: Some(false),
            session_ticket: Some(true),
            detail: None,
        }
    }

    fn robot_not_vulnerable() -> Robot {
        Robot {
            version: CodePoint::version(0x0303),
            vulnerable: Some(false),
            rsa_key_exchange: Some(true),
            strong_oracle: None,
            shortened_flow: None,
            detail: None,
        }
    }

    fn scanned_report() -> Report {
        let mut report = minimal_report();
        let unprobed = |id: u16, support: Support, detail: &str| VersionScan {
            version: CodePoint::version(id),
            support,
            detail: Some(detail.into()),
            cipher_specs: None,
            cipher_suites: None,
            groups: None,
            dh_bits: None,
            signature_schemes: None,
            renegotiation: None,
        };
        let tls10 = VersionScan {
            version: CodePoint::version(0x0301),
            support: Support::Supported,
            detail: None,
            cipher_specs: None,
            cipher_suites: Some(enumeration(vec![CodePoint::cipher_suite(0x002f)], None)),
            groups: None,
            dh_bits: None,
            signature_schemes: None,
            renegotiation: None,
        };
        let tls12 = VersionScan {
            version: CodePoint::version(0x0303),
            support: Support::Supported,
            detail: None,
            cipher_specs: None,
            cipher_suites: Some(Enumeration {
                values: [0xc02f, 0xc030, 0x0060].map(CodePoint::cipher_suite).to_vec(),
                preference: Some(Preference::Server),
                incomplete: Some("no answer (timeout)".into()),
            }),
            groups: Some(enumeration(
                [0x001d, 0x0017].map(CodePoint::group).to_vec(),
                Some(Preference::Client),
            )),
            dh_bits: Some(2048),
            signature_schemes: Some(enumeration(
                [0x0804, 0x0401].map(CodePoint::signature_scheme).to_vec(),
                Some(Preference::Mixed),
            )),
            renegotiation: Some(Renegotiation {
                secure: Some(true),
                compression_method: Some(0),
                detail: None,
            }),
        };
        let tls13 = VersionScan {
            version: CodePoint::version(0x0304),
            support: Support::Supported,
            detail: None,
            cipher_specs: None,
            cipher_suites: Some(enumeration(vec![CodePoint::cipher_suite(0x1301)], None)),
            groups: Some(enumeration(vec![CodePoint::group(0x11ec)], None)),
            dh_bits: None,
            signature_schemes: Some(enumeration(Vec::new(), None)),
            renegotiation: None,
        };
        let ssl2 = VersionScan {
            support: Support::Supported,
            detail: None,
            cipher_specs: Some([0x01_0080, 0x02_0080].map(CipherSpec::ssl2).to_vec()),
            ..unprobed(0x0002, Support::Supported, "")
        };
        let scan = Scan {
            versions: vec![
                ssl2,
                unprobed(0x0300, Support::Unknown, "connect: refused"),
                tls10,
                unprobed(0x0302, Support::NotSupported, "connection closed without an answer"),
                tls12,
                tls13,
            ],
            fallback_scsv: Some(FallbackScsv {
                version: CodePoint::version(0x0303),
                supported: Some(true),
                downgrade_sentinel: None,
                detail: None,
            }),
            heartbleed: Some(no_heartbeat()),
            robot: Some(robot_not_vulnerable()),
            ccs_injection: Some(ccs_refused()),
            ticketbleed: Some(ticket_echoed()),
        };
        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { unreachable!() };
        endpoint.scan = Some(scan);
        endpoint.hsts = Some(Hsts {
            status: Some(200),
            header: Some("max-age=31536000; includeSubDomains".into()),
            max_age: Some(31_536_000),
            include_subdomains: true,
            preload: false,
            detail: None,
        });
        report
    }

    #[test]
    fn human_scanned_report_lists_versions_and_enumerations() {
        insta::assert_snapshot!(render(&scanned_report(), false));
    }

    #[test]
    fn json_scanned_report() {
        insta::assert_snapshot!(render_json(&scanned_report()));
    }

    #[test]
    fn human_failed_handshake_shows_the_scan() {
        let mut report = scanned_report();
        let Endpoint::Checked(checked) = &report.endpoints[0] else { unreachable!() };
        report.endpoints[0] = Endpoint::Failed(FailedEndpoint {
            peer: checked.peer,
            error: ErrorInfo { kind: ErrorKind::Handshake, message: "TLS handshake: alert".into() },
            scan: checked.scan.clone(),
        });
        report.findings = vec![Finding::new(
            FindingId::TlsHandshakeFailed,
            Severity::Crit,
            "192.0.2.1:8443: TLS handshake failed",
        )];

        let out = render(&report, false);

        assert!(out.contains("  Failed       192.0.2.1:8443 (TLS handshake: alert)\n\nProtocols\n"), "{out}");
        assert!(out.contains("\nTLSv1.2\n  Ciphers      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"), "{out}");
        assert!(!out.contains("Handshake\n"), "{out}");
    }

    /// Full mode, graded `C`: legacy TLS and no forward secrecy cap, the scan is incomplete.
    fn graded_report() -> Report {
        let mut report = scanned_report();
        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { unreachable!() };
        endpoint.findings = vec![
            Finding::new(FindingId::ScanIncomplete, Severity::Info, "full scan incomplete")
                .with_detail("TLSv1.2 cipher suites: no answer (timeout)"),
            Finding::new(FindingId::ProtoLegacyTls, Severity::Warn, "Legacy protocol versions supported")
                .with_detail("TLSv1.0"),
            Finding::new(
                FindingId::CipherNoForwardSecrecy,
                Severity::Warn,
                "Cipher suites without forward secrecy accepted",
            )
            .with_detail("TLSv1.0: TLS_RSA_WITH_AES_128_CBC_SHA"),
        ];
        report.grade = Some(Grade::C);
        report.grade_caps = vec![
            GradeCap { id: FindingId::ProtoLegacyTls, grade: Grade::C },
            GradeCap { id: FindingId::CipherNoForwardSecrecy, grade: Grade::B },
        ];
        report
    }

    #[test]
    fn human_graded_report_ends_with_the_grade_and_its_caps() {
        insta::assert_snapshot!(render(&graded_report(), false));
    }

    #[test]
    fn json_graded_report() {
        insta::assert_snapshot!(render_json(&graded_report()));
    }

    #[test]
    fn ungraded_report_has_no_grade_section() {
        assert!(!render(&scanned_report(), false).contains("\nGrade\n"));
    }

    #[test]
    fn cap_lines_name_the_findings_once_per_id() {
        let mut report = all_ips_report();
        report.findings.push(Finding::new(
            FindingId::IpFailed,
            Severity::Warn,
            "[2001:db8::2]:443 could not be checked",
        ));
        let Endpoint::Checked(endpoint) = &mut report.endpoints[2] else { unreachable!() };
        endpoint.findings.push(no_pq());
        report.grade_caps = vec![
            GradeCap { id: FindingId::IpFailed, grade: Grade::B },
            GradeCap { id: FindingId::KxNoPq, grade: Grade::AMinus },
            // not among the findings (cannot happen, but must not panic)
            GradeCap { id: FindingId::HstsMissing, grade: Grade::AMinus },
        ];
        assert_eq!(
            cap_lines(&report),
            [
                "B   [2001:db8::1]:443 could not be checked (+1 more) (ip.failed)",
                "A-  No post-quantum key exchange (kx.no_pq)",
                "A-  (hsts.missing)",
            ]
        );
    }

    #[test]
    fn grade_notes_for_incomplete_scans_and_missing_hsts() {
        let mut report = scanned_report();
        report.grade = Some(Grade::APlus);
        assert_eq!(grade_notes(&report), Vec::<String>::new());
        report.grade = Some(Grade::A);

        // an HTTP target graded A without caps: some address did not confirm HSTS
        report.endpoints.push(Endpoint::Failed(FailedEndpoint {
            peer: "192.0.2.2:8443".parse().unwrap(),
            error: ErrorInfo { kind: ErrorKind::Handshake, message: "TLS handshake: alert".into() },
            scan: None,
        }));
        assert_eq!(grade_notes(&report), ["no A+: not every address serves HSTS"]);

        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { unreachable!() };
        endpoint.findings.push(Finding::new(
            FindingId::ScanIncomplete,
            Severity::Info,
            "full scan incomplete",
        ));
        report.grade_caps = vec![GradeCap { id: FindingId::KxNoPq, grade: Grade::AMinus }];
        report.grade = Some(Grade::AMinus);
        assert_eq!(grade_notes(&report), ["rests on an incomplete scan (scan.incomplete)"]);
    }

    #[test]
    fn colored_grade() {
        let mut report = graded_report();
        let out = render(&report, true);
        assert!(out.contains("\n\x1b[1mGrade\x1b[0m\n  Overall      \x1b[33;1mC\x1b[0m\n"), "{out:?}");
        assert!(out.contains("  Capped by    \x1b[33mC \x1b[0m  Legacy"), "{out:?}");
        assert!(out.contains("supported \x1b[2m(proto.legacy_tls)\x1b[0m\n"), "{out:?}");
        report.grade = Some(Grade::APlus);
        assert!(render(&report, true).contains("  Overall      \x1b[32;1mA+\x1b[0m\n"));
        report.grade = Some(Grade::F);
        assert!(render(&report, true).contains("  Overall      \x1b[31;1mF\x1b[0m\n"));
    }

    #[test]
    fn renegotiation_rows_per_result() {
        let rows = |secure, compression_method, detail: Option<&str>| {
            renegotiation_rows(&Renegotiation {
                secure,
                compression_method,
                detail: detail.map(str::to_owned),
            })
        };
        let owned = |rows: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
            rows.iter().map(|&(label, value)| (label, value.to_owned())).collect()
        };
        assert_eq!(
            rows(Some(true), Some(0), None),
            owned(&[("Secure reneg", "yes"), ("Compression", "none")])
        );
        assert_eq!(
            rows(Some(false), Some(1), None),
            owned(&[("Secure reneg", "no (RFC 5746 not supported)"), ("Compression", "DEFLATE")])
        );
        assert_eq!(rows(Some(true), Some(64), None)[1], ("Compression", "method 64".to_owned()));
        assert_eq!(rows(None, None, Some("reset")), owned(&[("Secure reneg", "unknown (reset)")]));
    }

    #[test]
    fn fallback_status_per_result() {
        let status = |supported, downgrade_sentinel, detail: Option<&str>| {
            fallback_status(&FallbackScsv {
                version: CodePoint::version(0x0303),
                supported,
                downgrade_sentinel,
                detail: detail.map(str::to_owned),
            })
        };
        assert_eq!(status(Some(true), None, None), "SCSV supported (TLSv1.2 fallback refused)");
        assert_eq!(status(Some(false), Some(false), None), "SCSV not supported (TLSv1.2 fallback accepted)");
        assert_eq!(
            status(Some(false), Some(true), None),
            "SCSV not supported (TLSv1.2 fallback accepted, TLS 1.3 downgrade sentinel)"
        );
        assert_eq!(status(None, None, Some("reset")), "unknown (reset)");
    }

    #[test]
    fn heartbleed_status_per_result() {
        let status = |vulnerable, heartbeat, detail: Option<&str>| {
            heartbleed_status(&Heartbleed {
                version: CodePoint::version(0x0303),
                vulnerable,
                heartbeat,
                detail: detail.map(str::to_owned),
            })
        };
        assert_eq!(
            status(Some(false), Some(false), None),
            "not vulnerable (TLSv1.2, no heartbeat extension)"
        );
        assert_eq!(
            status(Some(false), Some(true), None),
            "not vulnerable (TLSv1.2, over-long heartbeat not answered)"
        );
        assert_eq!(
            status(Some(true), Some(true), None),
            "vulnerable (TLSv1.2, over-long heartbeat answered)"
        );
        assert_eq!(status(None, None, Some("reset")), "unknown (reset)");
    }

    #[test]
    fn robot_status_per_result() {
        let status = |vulnerable, rsa_key_exchange, strong_oracle, shortened_flow, detail: Option<&str>| {
            robot_status(&Robot {
                version: CodePoint::version(0x0303),
                vulnerable,
                rsa_key_exchange,
                strong_oracle,
                shortened_flow,
                detail: detail.map(str::to_owned),
            })
        };
        assert_eq!(
            status(Some(false), Some(false), None, None, None),
            "not vulnerable (TLSv1.2, no RSA key exchange)"
        );
        assert_eq!(
            status(Some(false), Some(true), None, None, None),
            "not vulnerable (TLSv1.2, same reaction to valid and invalid padding)"
        );
        assert_eq!(
            status(Some(true), Some(true), Some(true), Some(false), None),
            "vulnerable (TLSv1.2, strong oracle)"
        );
        assert_eq!(
            status(Some(true), Some(true), Some(false), Some(true), None),
            "vulnerable (TLSv1.2, weak oracle, shortened message flow)"
        );
        assert_eq!(status(None, None, None, None, Some("reset")), "unknown (reset)");
    }

    #[test]
    fn ccs_status_per_result() {
        let status = |vulnerable, reaction: Option<&str>, detail: Option<&str>| {
            ccs_status(&CcsInjection {
                version: CodePoint::version(0x0303),
                vulnerable,
                reaction: reaction.map(str::to_owned),
                detail: detail.map(str::to_owned),
            })
        };
        assert_eq!(
            status(Some(false), Some("connection closed"), None),
            "not vulnerable (TLSv1.2, early ChangeCipherSpec refused: connection closed)"
        );
        assert_eq!(
            status(Some(true), Some("fatal alert bad_record_mac (20)"), None),
            "vulnerable (TLSv1.2, early ChangeCipherSpec accepted: fatal alert bad_record_mac (20))"
        );
        assert_eq!(status(None, None, Some("reset")), "unknown (reset)");
    }

    #[test]
    fn ticketbleed_status_per_result() {
        let status = |vulnerable, session_ticket, detail: Option<&str>| {
            ticketbleed_status(&Ticketbleed {
                version: CodePoint::version(0x0303),
                vulnerable,
                session_ticket,
                detail: detail.map(str::to_owned),
            })
        };
        assert_eq!(status(Some(false), Some(false), None), "not vulnerable (TLSv1.2, no session tickets)");
        assert_eq!(
            status(Some(false), Some(true), None),
            "not vulnerable (TLSv1.2, session ID echoed as sent)"
        );
        assert_eq!(
            status(Some(true), Some(true), None),
            "vulnerable (TLSv1.2, session ID padded to 32 bytes)"
        );
        assert_eq!(status(None, None, Some("reset")), "unknown (reset)");
    }

    /// `--all-ips` with a failed address and two differing checked ones.
    fn all_ips_report() -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.addresses =
            ["2001:db8::1", "192.0.2.1", "192.0.2.2"].iter().map(|a| a.parse().unwrap()).collect();
        let tls13 = Handshake {
            version: CodePoint::new(0x0304, "TLSv1.3"),
            cipher_suite: CodePoint::new(0x1301, "TLS_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x11ec, "X25519MLKEM768")),
            ..handshake()
        };
        let leaf =
            || vec![ChainEntry::Parsed(certificate("CN=example.com", "CN=Example CA", &["example.com"]))];
        report.endpoints = vec![
            Endpoint::Failed(FailedEndpoint {
                peer: "[2001:db8::1]:443".parse().unwrap(),
                error: ErrorInfo {
                    kind: ErrorKind::Connect,
                    message: "connect: [2001:db8::1]:443: timed out after 10s".into(),
                },
                scan: None,
            }),
            checked("192.0.2.1:443", handshake(), leaf(), vec![no_pq()]),
            checked("192.0.2.2:443", tls13, leaf(), Vec::new()),
        ];
        let Endpoint::Checked(endpoint) = &mut report.endpoints[2] else { unreachable!() };
        endpoint.aia_fetched = vec![FetchedCertificate {
            url: "http://ca.example.test/ca.crt".into(),
            subject: "CN=Example CA".into(),
        }];
        endpoint.findings.push(
            Finding::new(
                FindingId::CertChainIncomplete,
                Severity::Warn,
                "Issuer certificate missing from the chain (completed via AIA)",
            )
            .with_detail("CN=example.com is issued by CN=Example CA, which the server does not send; …"),
        );
        report.findings = vec![
            Finding::new(FindingId::IpFailed, Severity::Warn, "[2001:db8::1]:443 could not be checked")
                .with_detail("connect: [2001:db8::1]:443: timed out after 10s; clients using this address cannot connect"),
            Finding::new(FindingId::IpVersionMismatch, Severity::Warn, "Addresses negotiate different protocol versions")
                .with_detail("TLSv1.2: 192.0.2.1:443; TLSv1.3: 192.0.2.2:443"),
        ];
        report.caa = Some(Caa { name: "example.com".into(), ..Caa::default() });
        report.dane = Some(Dane {
            name: "_443._tcp.example.com".into(),
            dnssec: Some(DnssecStatus::Insecure),
            ..Dane::default()
        });
        report
    }

    fn render_json(report: &Report) -> String {
        let mut out = Vec::new();
        json(report, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn minimal_report() -> Report {
        let mut report = Report::new("192.0.2.1:8443".parse().unwrap());
        report.addresses = vec!["192.0.2.1".parse().unwrap()];
        let handshake = Handshake {
            sni: None,
            version: CodePoint::new(0x0304, "TLSv1.3"),
            cipher_suite: CodePoint::new(0x1302, "TLS_AES_256_GCM_SHA384"),
            key_exchange_group: None,
            alpn: Some("h2".into()),
            ocsp_stapled: false,
            client_auth: Some(ClientAuthRequest { acceptable_cas: Vec::new(), sent: true }),
            sct_count: None,
            handshake_time: Duration::ZERO,
        };
        report.endpoints = vec![checked("192.0.2.1:8443", handshake, Vec::new(), Vec::new())];
        report
    }

    fn report_with_unparseable() -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        let chain = vec![
            ChainEntry::Parsed(certificate("CN=example.com", "CN=Example CA", &[])),
            ChainEntry::Unparseable(UnparseableCertificate {
                error: "Parsing Error: junk".into(),
                fingerprints: Fingerprints { sha256: "12:34".into(), sha1: "56".into() },
            }),
            ChainEntry::Parsed(certificate("CN=Example Root", "CN=Example Root", &[])),
        ];
        report.endpoints = vec![checked("192.0.2.1:443", handshake(), chain, Vec::new())];
        report
    }

    #[test]
    fn human_full_report() {
        insta::assert_snapshot!(render(&full_report(), false));
    }

    #[test]
    fn human_minimal_report_omits_empty_sections() {
        insta::assert_snapshot!(render(&minimal_report(), false));
    }

    #[test]
    fn human_unparseable_certificate_keeps_its_index() {
        insta::assert_snapshot!(render(&report_with_unparseable(), false));
    }

    #[test]
    fn human_all_ips_report_has_sections_per_endpoint() {
        insta::assert_snapshot!(render(&all_ips_report(), false));
    }

    #[test]
    fn json_all_ips_report() {
        insta::assert_snapshot!(render_json(&all_ips_report()));
    }

    #[test]
    fn json_full_report() {
        insta::assert_snapshot!(render_json(&full_report()));
    }

    fn render_checks(checks: &[Check], filters: &[&str], color: bool) -> String {
        let mut out = Vec::new();
        self::checks(checks, filters, color, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn human_check_catalog() {
        insta::assert_snapshot!(render_checks(&Check::all().collect::<Vec<_>>(), &[], false));
    }

    #[test]
    fn human_check_catalog_filtered() {
        let checks = [Check::of(FindingId::KxNoPq), Check::of(FindingId::CertTrustMismatch)];
        let out = render_checks(&checks, &["--quick", "--offline"], false);
        assert_eq!(
            out,
            "\
ID                    SEVERITY   QUICK FULL ONLINE  TITLE

kx
  kx.no_pq            WARN       ✓     ✓            No post-quantum key exchange

cert
  cert.trust_mismatch WARN       ✓     ✓            Trust stores disagree [without --ca-file]

2 of 72 checks (--quick --offline). ONLINE: needs third-party lookups (never with --offline); [...]: conditions.
"
        );
    }

    #[test]
    fn colored_check_catalog() {
        let out = render_checks(&[Check::of(FindingId::KxWeakDh)], &[], true);
        assert!(out.contains(&format!("\n{}\n", "kx".style(Style::new().bold()))), "{out:?}");
        let crit = "CRIT".style(Style::new().bold().red()).to_string();
        assert!(out.contains(&format!("{}/{crit}  ", "WARN".style(Style::new().yellow()))), "{out:?}");
    }

    #[test]
    fn json_minimal_report() {
        insta::assert_snapshot!(render_json(&minimal_report()));
    }

    #[test]
    fn json_unparseable_certificate() {
        insta::assert_snapshot!(render_json(&report_with_unparseable()));
    }

    #[test]
    fn json_output_ignores_color_and_ends_with_newline() {
        let out = render_json(&full_report());
        assert!(!out.contains('\x1b'), "{out:?}");
        assert!(out.ends_with("}\n"), "{out:?}");
    }

    #[test]
    fn json_check_error() {
        let mut out = Vec::new();
        let error = CheckError::Dns(DnsError::NxDomain { name: "nope.example".into() });
        json_error(&"nope.example:8443".parse().unwrap(), &error, &mut out).unwrap();
        insta::assert_snapshot!(String::from_utf8(out).unwrap());
    }

    #[test]
    fn sct_count_shown_once_counted() {
        let mut report = Report::new("example.com".parse().unwrap());
        let handshake = Handshake { sct_count: Some(2), ..handshake() };
        report.endpoints = vec![checked("192.0.2.1:443", handshake, Vec::new(), Vec::new())];
        let out = render(&report, false);
        assert!(out.contains("  OCSP         stapled\n  SCTs         2\n  Client auth  not requested\n  Time         31 ms\n"), "{out}");
    }

    fn sct(source: SctSource, id: &str, log: Option<(&str, CtLogState)>) -> Sct {
        Sct {
            source,
            log_id: id.into(),
            // 2026-01-01T00:00:00Z
            timestamp: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
            log: log.map(|(description, state)| CtLog {
                description: description.into(),
                operator: "Op".into(),
                state,
            }),
        }
    }

    #[test]
    fn sct_count_by_source() {
        let ct = Ct {
            scts: vec![
                sct(SctSource::Embedded, "AQ==", None),
                sct(SctSource::Embedded, "Ag==", None),
                sct(SctSource::OcspStapled, "Aw==", None),
                sct(SctSource::TlsExtension, "BA==", None),
            ],
            ..Ct::default()
        };
        assert_eq!(sct_count(4, &ct), "4 (2 embedded, 1 stapled OCSP response, 1 TLS extension)");
        assert_eq!(sct_count(0, &Ct::default()), "0");
    }

    #[test]
    fn ct_lines_per_sct_and_policy() {
        let checked = Ct {
            scts: vec![
                sct(SctSource::Embedded, "AQ==", Some(("Google 'A'", CtLogState::Usable))),
                sct(SctSource::OcspStapled, "Ag==", None),
            ],
            policy_met: Some(false),
            detail: None,
            extension_detail: None,
        };
        assert_eq!(
            ct_lines(&checked),
            [
                "Google 'A' (usable), embedded 2026-01-01 00:00:00 UTC",
                "unknown log Ag==, stapled OCSP response 2026-01-01 00:00:00 UTC",
                "policy not met",
            ]
        );
        let met = Ct { policy_met: Some(true), ..checked };
        assert_eq!(ct_lines(&met).last().unwrap(), "policy met");
        let offline = Ct {
            scts: vec![sct(SctSource::Embedded, "AQ==", None)],
            policy_met: None,
            detail: Some("log list not checked (--offline)".into()),
            extension_detail: None,
        };
        assert_eq!(
            ct_lines(&offline),
            ["log AQ==, embedded 2026-01-01 00:00:00 UTC", "log list not checked (--offline)"]
        );
        assert_eq!(ct_lines(&Ct::default()), Vec::<String>::new());
        let unread =
            Ct { extension_detail: Some("TLS extension not read (timed out)".into()), ..Ct::default() };
        assert_eq!(ct_lines(&unread), ["TLS extension not read (timed out)"]);
    }

    fn caa_issuer(permitted: Option<bool>, wildcard: bool, domains: &[&str]) -> CaaIssuer {
        CaaIssuer {
            issuer: "CN=Example CA".into(),
            key_id: Some("01:02".into()),
            wildcard,
            domains: domains.iter().map(ToString::to_string).collect(),
            permitted,
            permitted_by: (permitted == Some(true))
                .then(|| domains.last().map(ToString::to_string))
                .flatten(),
        }
    }

    #[test]
    fn caa_rows_per_record_and_issuer() {
        let name = || "www.example.com".to_owned();
        let none = Caa { name: name(), ..Caa::default() };
        assert_eq!(caa_rows(&none), [("Records", "none (any CA may issue)".to_owned())]);
        let offline =
            Caa { name: name(), detail: Some("not looked up (--offline)".into()), ..Caa::default() };
        assert_eq!(caa_rows(&offline), [("Records", "not looked up (--offline)".to_owned())]);

        let records = vec![
            CaaRecord { critical: false, tag: "issue".into(), value: "letsencrypt.org".into() },
            CaaRecord { critical: false, tag: "iodef".into(), value: "mailto:x@example.com".into() },
        ];
        let found = Caa {
            name: name(),
            owner: Some("example.com".into()),
            records,
            issuers: vec![
                caa_issuer(Some(true), false, &["letsencrypt.org"]),
                caa_issuer(Some(false), true, &["sectigo.com", "comodoca.com"]),
                caa_issuer(Some(false), false, &[]),
                caa_issuer(None, false, &[]),
                caa_issuer(Some(true), false, &[]),
            ],
            detail: Some("issuer not checked (CAA identifiers: HTTP status 503)".into()),
        };
        let rows: Vec<_> = caa_rows(&found).into_iter().map(|(l, v)| format!("{l}|{v}")).collect();
        assert_eq!(
            rows,
            [
                "Records|0 issue \"letsencrypt.org\" (at example.com)",
                "|0 iodef \"mailto:x@example.com\" (at example.com)",
                "Issuer|CN=Example CA: permitted (letsencrypt.org)",
                "|CN=Example CA (wildcard): not permitted (CAA domains: sectigo.com, comodoca.com)",
                "|CN=Example CA: not permitted (no CAA domains disclosed)",
                "|CN=Example CA: unknown",
                "|CN=Example CA: permitted",
                "|issuer not checked (CAA identifiers: HTTP status 503)",
            ]
        );
    }

    fn tlsa(usage: u8, matching_type: u8, data: &str) -> TlsaRecord {
        TlsaRecord { usage, selector: 1, matching_type, data: data.into() }
    }

    #[test]
    fn dane_rows_name_dnssec_and_records() {
        let name = || "_443._tcp.example.com".to_owned();
        let offline =
            Dane { name: name(), detail: Some("not looked up (--offline)".into()), ..Dane::default() };
        assert_eq!(
            dane_rows(&offline),
            [("Name", name()), ("Records", "not looked up (--offline)".to_owned())]
        );
        let none = Dane { name: name(), dnssec: Some(DnssecStatus::Insecure), ..Dane::default() };
        assert_eq!(
            dane_rows(&none),
            [
                ("Name", name()),
                ("DNSSEC", "insecure".to_owned()),
                ("Records", "none (DANE does not apply)".to_owned())
            ]
        );
        let long = "ab".repeat(64);
        let found = Dane {
            name: name(),
            dnssec: Some(DnssecStatus::Secure),
            records: vec![tlsa(3, 1, &"01".repeat(32)), tlsa(2, 2, &long)],
            detail: Some("no usable records".into()),
        };
        let rows: Vec<_> = dane_rows(&found).into_iter().map(|(l, v)| format!("{l}|{v}")).collect();
        assert_eq!(
            rows,
            [
                "Name|_443._tcp.example.com".to_owned(),
                "DNSSEC|secure".to_owned(),
                format!("Records|3 1 1 {}", "01".repeat(32)),
                format!("|2 1 2 {}… (64 bytes)", "ab".repeat(16)),
                "|no usable records".to_owned(),
            ]
        );
    }

    #[test]
    fn dane_match_line() {
        let record = tlsa(3, 1, "ab01");
        assert_eq!(dane_match(&DaneMatch { matched: true, record: Some(record) }), "matched (3 1 1 ab01)");
        assert_eq!(dane_match(&DaneMatch { matched: false, record: None }), "no matching record");
    }

    #[test]
    fn revocation_lines() {
        // 2026-11-01T08:00:00Z
        let at = OffsetDateTime::from_unix_timestamp(1_793_520_000).ok();
        let cases = [
            (Revocation::default(), "unknown"),
            (
                Revocation { detail: Some("not queried (--offline)".into()), ..Revocation::default() },
                "unknown (not queried (--offline))",
            ),
            (
                Revocation {
                    source: Some(RevocationSource::OcspResponder),
                    detail: Some("the responder does not know the certificate".into()),
                    ..Revocation::default()
                },
                "unknown (OCSP responder: the responder does not know the certificate)",
            ),
            (
                Revocation {
                    status: RevocationStatus::Good,
                    source: Some(RevocationSource::OcspResponder),
                    ..Revocation::default()
                },
                "good (OCSP responder)",
            ),
            (
                Revocation {
                    status: RevocationStatus::Good,
                    source: Some(RevocationSource::Crl),
                    next_update: at,
                    ..Revocation::default()
                },
                "good (CRL, next update 2026-11-01 08:00:00 UTC)",
            ),
            (
                Revocation {
                    status: RevocationStatus::Revoked,
                    source: Some(RevocationSource::OcspStapled),
                    revoked_at: at,
                    revocation_reason: Some("keyCompromise".into()),
                    ..Revocation::default()
                },
                "revoked 2026-11-01 08:00:00 UTC, keyCompromise (stapled OCSP response)",
            ),
            (
                Revocation {
                    status: RevocationStatus::Revoked,
                    source: Some(RevocationSource::OcspResponder),
                    ..Revocation::default()
                },
                "revoked (OCSP responder)",
            ),
        ];
        for (r, expected) in cases {
            assert_eq!(revocation(&r), expected);
        }
    }

    #[test]
    fn plain_output_has_no_escapes_and_ends_with_newline() {
        let out = render(&full_report(), false);
        assert!(!out.contains('\x1b'), "{out:?}");
        // snapshots ignore trailing newlines
        assert!(out.ends_with("        Negotiated x25519 with TLSv1.2\n"), "{out:?}");
    }

    #[test]
    fn colored_headings_and_severities() {
        let mut report = full_report();
        let Endpoint::Checked(endpoint) = &mut report.endpoints[0] else { panic!() };
        endpoint.findings.clear();
        report.findings = [Severity::Ok, Severity::Info, Severity::Warn, Severity::Crit]
            .into_iter()
            .map(|s| Finding::new(FindingId::KxNoPq, s, "Title"))
            .collect();
        let out = render(&report, true);
        // bold headings
        assert!(out.starts_with("\x1b[1mConnection\x1b[0m\n"), "{out:?}");
        assert!(out.contains("\n\x1b[1mFindings\x1b[0m\n"), "{out:?}");
        // severities padded before styling so columns stay aligned
        assert!(out.contains("  \x1b[32mOK  \x1b[0m  Title"), "{out:?}");
        assert!(out.contains("  \x1b[36mINFO\x1b[0m  Title"), "{out:?}");
        assert!(out.contains("  \x1b[33mWARN\x1b[0m  Title"), "{out:?}");
        assert!(out.contains("  \x1b[31;1mCRIT\x1b[0m  Title"), "{out:?}");
        // ids are dimmed
        assert!(out.contains("Title \x1b[2m(kx.no_pq)\x1b[0m\n"), "{out:?}");
        // values themselves are not styled
        assert!(out.contains("  Version      TLSv1.2\n"), "{out:?}");
    }
}

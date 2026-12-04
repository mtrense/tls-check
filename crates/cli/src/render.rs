//! Rendering of a [`Report`]: human-readable (sections, aligned `label value` lines, optional colors)
//! or JSON.

use std::fmt::Display;
use std::io::{self, Write};
use std::time::Duration;

use owo_colors::{OwoColorize, Style};
use time::{OffsetDateTime, UtcOffset};
use tls_check_engine::CheckError;
use tls_check_model::{ChainEntry, ErrorReport, Report, Severity, Target};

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
/// Certificate section lists the chain as sent (`#i`, unparseable certificates as a placeholder with their
/// fingerprint) and ends with one `Trust` line per trust store.
pub(crate) fn human(report: &Report, color: bool, out: &mut impl Write) -> io::Result<()> {
    let p = Painter { color };

    p.heading(out, "Connection")?;
    row(out, "Target", &report.target)?;
    if let Some(conn) = &report.connection {
        let addresses: Vec<_> = conn.addresses.iter().map(ToString::to_string).collect();
        row(out, "Addresses", addresses.join(", "))?;
        row(out, "Connected", format_args!("{} ({})", conn.peer, millis(conn.connect_time)))?;
    }

    if let Some(hs) = &report.handshake {
        writeln!(out)?;
        p.heading(out, "Handshake")?;
        row(out, "Version", &hs.version)?;
        row(out, "Cipher", &hs.cipher_suite)?;
        row(out, "Group", hs.key_exchange_group.as_ref().map_or("-", |g| g.name.as_str()))?;
        row(out, "ALPN", hs.alpn.as_deref().unwrap_or("-"))?;
        row(out, "OCSP", if hs.ocsp_stapled { "stapled" } else { "not stapled" })?;
        if let Some(count) = hs.sct_count {
            row(out, "SCTs", count)?;
        }
        row(out, "Time", millis(hs.handshake_time))?;
    }

    if !report.chain.is_empty() {
        writeln!(out)?;
        p.heading(out, "Certificate")?;
        for (i, entry) in report.chain.iter().enumerate() {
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
        for (i, result) in report.trust.iter().enumerate() {
            let status = if result.trusted {
                format!("trusted ({})", result.anchor.as_deref().unwrap_or("-"))
            } else {
                format!("not trusted ({})", result.error.as_deref().unwrap_or("-"))
            };
            row(out, if i == 0 { "Trust" } else { "" }, format_args!("{}: {status}", result.store))?;
        }
    }

    writeln!(out)?;
    p.heading(out, "Findings")?;
    if report.findings.is_empty() {
        writeln!(out, "  No findings")?;
    }
    for finding in &report.findings {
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
        AltName, Certificate, ChainEntry, CodePoint, Connection, Finding, FindingId, Fingerprints, Handshake,
        PublicKey, Severity, TrustResult, TrustStoreKind, UnparseableCertificate, Validity,
    };

    use super::*;

    fn render(report: &Report, color: bool) -> String {
        let mut out = Vec::new();
        human(report, color, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn handshake() -> Handshake {
        Handshake {
            version: CodePoint::new(0x0303, "TLSv1.2"),
            cipher_suite: CodePoint::new(0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x001d, "X25519")),
            alpn: None,
            ocsp_stapled: true,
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
        }
    }

    fn full_report() -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.connection = Some(Connection {
            addresses: vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
            peer: "192.0.2.1:443".parse().unwrap(),
            connect_time: Duration::from_micros(12_400),
        });
        report.handshake = Some(handshake());
        report.chain = vec![
            ChainEntry::Parsed(certificate(
                "CN=example.com",
                "CN=Example CA",
                &["example.com", "www.example.com"],
            )),
            ChainEntry::Parsed(certificate("CN=Example CA", "CN=Example Root", &[])),
        ];
        report.trust = vec![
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
        ];
        report.findings = vec![
            Finding::new(FindingId::KxNoPq, Severity::Warn, "No post-quantum key exchange")
                .with_detail("Negotiated X25519 with TLSv1.2"),
            Finding::new(FindingId::TcpUnreachableAddress, Severity::Info, "1 of 2 addresses unreachable"),
        ];
        report
    }

    #[test]
    fn sections_without_color() {
        assert_eq!(
            render(&full_report(), false),
            "\
Connection
  Target       example.com:443
  Addresses    2001:db8::1, 192.0.2.1
  Connected    192.0.2.1:443 (12 ms)

Handshake
  Version      TLSv1.2
  Cipher       TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  Group        X25519
  ALPN         -
  OCSP         stapled
  Time         31 ms

Certificate
  #0 Subject   CN=example.com
     SANs      example.com, www.example.com
     Issuer    CN=Example CA
     Serial    04:a3
     Valid     2026-01-01 00:00:00 UTC to 2026-04-01 12:30:05 UTC
     Key       EC secp256r1 (256 bit)
     Signature ecdsa-with-SHA256
     SHA-256   AB:CD:EF
  #1 Subject   CN=Example CA
     Issuer    CN=Example Root
     Serial    04:a3
     Valid     2026-01-01 00:00:00 UTC to 2026-04-01 12:30:05 UTC
     Key       EC secp256r1 (256 bit)
     Signature ecdsa-with-SHA256
     SHA-256   AB:CD:EF
  Trust        system store: not trusted (no path to a trusted root)
               Mozilla roots: trusted (CN=Example Root)

Findings
  WARN  No post-quantum key exchange (kx.no_pq)
        Negotiated X25519 with TLSv1.2
  INFO  1 of 2 addresses unreachable (tcp.unreachable_address)
"
        );
    }

    #[test]
    fn minimal_report_omits_empty_sections() {
        let mut report = Report::new("192.0.2.1:8443".parse().unwrap());
        report.handshake = Some(Handshake {
            version: CodePoint::new(0x0304, "TLSv1.3"),
            cipher_suite: CodePoint::new(0x1302, "TLS_AES_256_GCM_SHA384"),
            key_exchange_group: None,
            alpn: Some("h2".into()),
            ocsp_stapled: false,
            sct_count: None,
            handshake_time: Duration::ZERO,
        });
        assert_eq!(
            render(&report, false),
            "\
Connection
  Target       192.0.2.1:8443

Handshake
  Version      TLSv1.3
  Cipher       TLS_AES_256_GCM_SHA384
  Group        -
  ALPN         h2
  OCSP         not stapled
  Time         0 ms

Findings
  No findings
"
        );
    }

    #[test]
    fn sct_count_shown_once_counted() {
        let mut report = Report::new("example.com".parse().unwrap());
        report.handshake = Some(Handshake { sct_count: Some(2), ..handshake() });
        let out = render(&report, false);
        assert!(out.contains("  OCSP         stapled\n  SCTs         2\n  Time         31 ms\n"), "{out}");
    }

    #[test]
    fn unparseable_certificate_keeps_its_index() {
        let mut report = Report::new("example.com".parse().unwrap());
        report.chain = vec![
            ChainEntry::Parsed(certificate("CN=example.com", "CN=Example CA", &[])),
            ChainEntry::Unparseable(UnparseableCertificate {
                error: "Parsing Error: junk".into(),
                fingerprints: Fingerprints { sha256: "12:34".into(), sha1: "56".into() },
            }),
            ChainEntry::Parsed(certificate("CN=Example Root", "CN=Example Root", &[])),
        ];
        let out = render(&report, false);
        assert!(
            out.contains(
                "     SHA-256   AB:CD:EF\n  #1           (unparseable: Parsing Error: junk)\n     SHA-256   12:34\n  \
                 #2 Subject   CN=Example Root\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn plain_output_has_no_escapes() {
        assert!(!render(&full_report(), false).contains('\x1b'));
    }

    #[test]
    fn colored_headings_and_severities() {
        let mut report = full_report();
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

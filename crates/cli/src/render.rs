//! Plain-text rendering of a [`Report`].
//!
//! Interim format until the sectioned, colored human renderer exists (see `PLAN.md` M1).

use std::io::{self, Write};
use std::time::Duration;

use tls_check_model::Report;

/// Writes `report` as aligned `label value` lines followed by the findings.
pub(crate) fn plain(report: &Report, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{:<10} {}", "Target", report.target)?;
    if let Some(conn) = &report.connection {
        let addresses: Vec<_> = conn.addresses.iter().map(ToString::to_string).collect();
        writeln!(out, "{:<10} {}", "Addresses", addresses.join(", "))?;
        writeln!(out, "{:<10} {} ({})", "Connected", conn.peer, millis(conn.connect_time))?;
    }
    if let Some(hs) = &report.handshake {
        writeln!(out, "{:<10} {}", "Version", hs.version)?;
        writeln!(out, "{:<10} {}", "Cipher", hs.cipher_suite)?;
        let group = hs.key_exchange_group.as_ref().map_or("-", |group| group.name.as_str());
        writeln!(out, "{:<10} {}", "Group", group)?;
        writeln!(out, "{:<10} {}", "ALPN", hs.alpn.as_deref().unwrap_or("-"))?;
        writeln!(out, "{:<10} {}", "OCSP", if hs.ocsp_stapled { "stapled" } else { "not stapled" })?;
        writeln!(out, "{:<10} {}", "Handshake", millis(hs.handshake_time))?;
    }
    if report.findings.is_empty() {
        writeln!(out, "No findings")?;
    } else {
        writeln!(out, "Findings")?;
    }
    for finding in &report.findings {
        writeln!(out, "  {:<4} {} ({})", finding.severity, finding.title, finding.id)?;
        if let Some(detail) = &finding.detail {
            writeln!(out, "       {detail}")?;
        }
    }
    Ok(())
}

fn millis(d: Duration) -> String {
    format!("{} ms", d.as_millis())
}

#[cfg(test)]
mod tests {
    use tls_check_model::{CodePoint, Connection, Finding, Handshake, Severity};

    use super::*;

    fn render(report: &Report) -> String {
        let mut out = Vec::new();
        plain(report, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn full_report() {
        let mut report = Report::new("example.com".parse().unwrap());
        report.connection = Some(Connection {
            addresses: vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
            peer: "192.0.2.1:443".parse().unwrap(),
            connect_time: Duration::from_micros(12_400),
        });
        report.handshake = Some(Handshake {
            version: CodePoint::new(0x0303, "TLSv1.2"),
            cipher_suite: CodePoint::new(0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x001d, "X25519")),
            alpn: None,
            ocsp_stapled: true,
            sct_count: None,
            handshake_time: Duration::from_millis(31),
        });
        report.findings = vec![
            Finding::new("kx.no_pq", Severity::Warn, "No post-quantum key exchange")
                .with_detail("Negotiated X25519 with TLSv1.2"),
            Finding::new("tcp.unreachable_address", Severity::Info, "1 of 2 addresses unreachable"),
        ];
        assert_eq!(
            render(&report),
            "\
Target     example.com:443
Addresses  2001:db8::1, 192.0.2.1
Connected  192.0.2.1:443 (12 ms)
Version    TLSv1.2
Cipher     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
Group      X25519
ALPN       -
OCSP       stapled
Handshake  31 ms
Findings
  WARN No post-quantum key exchange (kx.no_pq)
       Negotiated X25519 with TLSv1.2
  INFO 1 of 2 addresses unreachable (tcp.unreachable_address)
"
        );
    }

    #[test]
    fn minimal_report() {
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
        let out = render(&report);
        assert!(out.starts_with("Target     192.0.2.1:8443\nVersion    TLSv1.3\n"), "{out}");
        assert!(
            out.contains("Group      -\nALPN       h2\nOCSP       not stapled\nHandshake  0 ms\n"),
            "{out}"
        );
        assert!(out.ends_with("No findings\n"), "{out}");
    }
}

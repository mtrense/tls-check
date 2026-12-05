//! Differences between the endpoints of a `--all-ips` run.

use std::fmt::Write;

use tls_check_model::{CheckedEndpoint, Endpoint, Finding, FindingId, Severity};

/// A compared property: finding id, severity, what differs (plural) and the value per endpoint.
type Rule = (FindingId, Severity, &'static str, fn(&CheckedEndpoint) -> String);

/// `ip.version_mismatch` (`WARN`), `ip.cipher_mismatch` and `ip.leaf_mismatch` (`INFO`) when the checked
/// endpoints differ; failed endpoints are ignored.
pub(crate) fn check(endpoints: &[Endpoint]) -> Vec<Finding> {
    let checked: Vec<_> = endpoints.iter().filter_map(Endpoint::checked).collect();
    let rules: [Rule; 3] = [
        (FindingId::IpVersionMismatch, Severity::Warn, "protocol versions", |e| {
            e.handshake.version.name.clone()
        }),
        (FindingId::IpCipherMismatch, Severity::Info, "cipher suites", |e| {
            e.handshake.cipher_suite.name.clone()
        }),
        (FindingId::IpLeafMismatch, Severity::Info, "leaf certificates", |e| {
            e.chain.first().map_or_else(
                || "no certificate".into(),
                |leaf| format!("SHA-256 {}", leaf.fingerprints().sha256),
            )
        }),
    ];
    rules
        .into_iter()
        .filter_map(|(id, severity, what, value)| {
            let groups = group(&checked, value);
            (groups.len() > 1).then(|| {
                Finding::new(id, severity, format!("Addresses negotiate different {what}"))
                    .with_detail(describe(&groups))
            })
        })
        .collect()
}

/// Peers per distinct value, in order of first appearance.
fn group(
    endpoints: &[&CheckedEndpoint],
    value: fn(&CheckedEndpoint) -> String,
) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for endpoint in endpoints {
        let value = value(endpoint);
        let peer = endpoint.peer.to_string();
        match groups.iter_mut().find(|(v, _)| *v == value) {
            Some((_, peers)) => peers.push(peer),
            None => groups.push((value, vec![peer])),
        }
    }
    groups
}

/// `value: peer, peer; value: peer`.
fn describe(groups: &[(String, Vec<String>)]) -> String {
    let mut out = String::new();
    for (i, (value, peers)) in groups.iter().enumerate() {
        let sep = if i == 0 { "" } else { "; " };
        let _ = write!(out, "{sep}{value}: {}", peers.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tls_check_model::{
        ChainEntry, CodePoint, ErrorInfo, ErrorKind, FailedEndpoint, Fingerprints, Handshake,
        UnparseableCertificate,
    };

    use super::*;

    fn endpoint(peer: &str, version: &str, cipher: &str, leaf: Option<&str>) -> Endpoint {
        Endpoint::Checked(CheckedEndpoint {
            peer: peer.parse().unwrap(),
            connect_time: Duration::ZERO,
            handshake: Handshake {
                sni: None,
                version: CodePoint::new(0, version),
                cipher_suite: CodePoint::new(0, cipher),
                key_exchange_group: None,
                alpn: None,
                ocsp_stapled: false,
                client_auth: None,
                sct_count: None,
                handshake_time: Duration::ZERO,
            },
            chain: leaf
                .map(|sha256| {
                    ChainEntry::Unparseable(UnparseableCertificate {
                        error: "junk".into(),
                        fingerprints: Fingerprints { sha256: sha256.into(), sha1: String::new() },
                    })
                })
                .into_iter()
                .collect(),
            trust: Vec::new(),
            aia_fetched: Vec::new(),
            revocation: tls_check_model::Revocation::default(),
            ct: tls_check_model::Ct::default(),
            dane: None,
            scan: None,
            findings: Vec::new(),
        })
    }

    fn failed(peer: &str) -> Endpoint {
        Endpoint::Failed(FailedEndpoint {
            peer: peer.parse().unwrap(),
            error: ErrorInfo { kind: ErrorKind::Connect, message: "refused".into() },
            scan: None,
        })
    }

    #[test]
    fn identical_endpoints_have_no_findings() {
        let endpoints = [
            endpoint("192.0.2.1:443", "TLSv1.3", "A", Some("AB")),
            failed("192.0.2.2:443"),
            endpoint("192.0.2.3:443", "TLSv1.3", "A", Some("AB")),
        ];
        assert_eq!(check(&endpoints), []);
        assert_eq!(check(&endpoints[..1]), []);
        assert_eq!(check(&[]), []);
    }

    #[test]
    fn differences_are_reported_grouped_by_value() {
        let endpoints = [
            endpoint("192.0.2.1:443", "TLSv1.3", "A", Some("AB")),
            endpoint("[2001:db8::1]:443", "TLSv1.2", "A", Some("CD")),
            endpoint("192.0.2.3:443", "TLSv1.3", "B", None),
            endpoint("192.0.2.4:443", "TLSv1.3", "A", Some("AB")),
        ];
        let findings = check(&endpoints);
        let ids: Vec<_> = findings.iter().map(|f| (f.id.as_str(), f.severity)).collect();
        assert_eq!(
            ids,
            [
                ("ip.version_mismatch", Severity::Warn),
                ("ip.cipher_mismatch", Severity::Info),
                ("ip.leaf_mismatch", Severity::Info)
            ]
        );
        assert_eq!(findings[0].title, "Addresses negotiate different protocol versions");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("TLSv1.3: 192.0.2.1:443, 192.0.2.3:443, 192.0.2.4:443; TLSv1.2: [2001:db8::1]:443")
        );
        assert_eq!(
            findings[1].detail.as_deref(),
            Some("A: 192.0.2.1:443, [2001:db8::1]:443, 192.0.2.4:443; B: 192.0.2.3:443")
        );
        assert_eq!(findings[2].title, "Addresses negotiate different leaf certificates");
        assert_eq!(
            findings[2].detail.as_deref(),
            Some(
                "SHA-256 AB: 192.0.2.1:443, 192.0.2.4:443; SHA-256 CD: [2001:db8::1]:443; \
                 no certificate: 192.0.2.3:443"
            )
        );
    }
}

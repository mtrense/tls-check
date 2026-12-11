//! Differences between the endpoints of a `--all-ips` run.

use std::fmt::Write;

use tls_check_model::{CheckedEndpoint, Endpoint, Finding, FindingId, Scan, Severity, Support};

/// A compared property: finding id, severity, what differs (plural) and the value per endpoint.
type Rule = (FindingId, Severity, &'static str, fn(&CheckedEndpoint) -> String);

/// `ip.version_mismatch` (`WARN`), `ip.cipher_mismatch` and `ip.leaf_mismatch` (`INFO`) when the
/// endpoints differ.
///
/// In full mode (any endpoint scanned) versions and cipher suites are compared by what the scans found the
/// addresses to support and accept — including the scans of endpoints whose handshake failed — otherwise by
/// what the checked endpoints negotiated; leaf certificates always by the checked endpoints.
pub(crate) fn check(endpoints: &[Endpoint]) -> Vec<Finding> {
    let checked: Vec<_> = endpoints.iter().filter_map(Endpoint::checked).collect();
    let scans: Vec<_> = endpoints.iter().filter_map(|e| Some((e.peer().to_string(), e.scan()?))).collect();
    let mut findings = Vec::new();
    if scans.is_empty() {
        findings.extend(negotiated(&checked));
    } else {
        findings.extend(scanned_versions(&scans));
        findings.extend(scanned_suites(&scans));
    }
    let leaf: Rule = (FindingId::IpLeafMismatch, Severity::Info, "leaf certificates", |e| {
        e.chain
            .first()
            .map_or_else(|| "no certificate".into(), |leaf| format!("SHA-256 {}", leaf.fingerprints().sha256))
    });
    findings.extend(compare(&checked, leaf));
    findings
}

/// The negotiated protocol versions and cipher suites of the checked endpoints.
fn negotiated(checked: &[&CheckedEndpoint]) -> Vec<Finding> {
    let rules: [Rule; 2] = [
        (FindingId::IpVersionMismatch, Severity::Warn, "protocol versions", |e| {
            e.handshake.version.name.clone()
        }),
        (FindingId::IpCipherMismatch, Severity::Info, "cipher suites", |e| {
            e.handshake.cipher_suite.name.clone()
        }),
    ];
    rules.into_iter().filter_map(|rule| compare(checked, rule)).collect()
}

/// The finding of `rule` if the endpoints' values differ.
fn compare(checked: &[&CheckedEndpoint], (id, severity, what, value): Rule) -> Option<Finding> {
    let groups = group(checked, value);
    (groups.len() > 1).then(|| {
        Finding::new(id, severity, format!("Addresses negotiate different {what}"))
            .with_detail(describe(&groups))
    })
}

/// A scanned endpoint: its peer and scan.
type Scanned<'a> = (String, &'a Scan);

/// A value some addresses have and others lack: (value, peers with it, peers without it).
type Split = (String, Vec<String>, Vec<String>);

/// `ip.version_mismatch` (`WARN`): a version supported by some scanned addresses and not by others (unknown
/// support is no difference).
fn scanned_versions(scans: &[Scanned<'_>]) -> Option<Finding> {
    let mut splits: Vec<Split> = Vec::new();
    for (peer, scan) in scans {
        for version in &scan.versions {
            let split = entry(&mut splits, &version.version.name);
            match version.support {
                Support::Supported => split.1.push(peer.clone()),
                Support::NotSupported => split.2.push(peer.clone()),
                Support::Unknown => {}
            }
        }
    }
    let parts = describe_splits(&splits, "supported");
    (!parts.is_empty()).then(|| {
        Finding::new(
            FindingId::IpVersionMismatch,
            Severity::Warn,
            "Addresses support different protocol versions",
        )
        .with_detail(parts.join("; "))
    })
}

/// `ip.cipher_mismatch` (`INFO`): a cipher suite accepted with a version by some scanned addresses and not by
/// others, among the addresses supporting that version with a complete enumeration.
fn scanned_suites(scans: &[Scanned<'_>]) -> Option<Finding> {
    let mut parts = Vec::new();
    let mut versions: Vec<&str> = Vec::new();
    for (_, scan) in scans {
        for version in &scan.versions {
            if !versions.contains(&version.version.name.as_str()) {
                versions.push(&version.version.name);
            }
        }
    }
    for name in versions {
        // the complete enumerations of the addresses supporting the version
        let enumerated: Vec<(&String, Vec<&str>)> = scans
            .iter()
            .filter_map(|(peer, scan)| {
                let version = scan.versions.iter().find(|v| v.version.name == name)?;
                let suites = version.cipher_suites.as_ref().filter(|e| e.incomplete.is_none())?;
                (version.support == Support::Supported)
                    .then(|| (peer, suites.values.iter().map(|s| s.name.as_str()).collect()))
            })
            .collect();
        let mut splits: Vec<Split> = Vec::new();
        for (_, suites) in &enumerated {
            for suite in suites {
                entry(&mut splits, suite);
            }
        }
        for split in &mut splits {
            for (peer, suites) in &enumerated {
                let side = if suites.contains(&split.0.as_str()) { &mut split.1 } else { &mut split.2 };
                side.push((*peer).clone());
            }
        }
        parts.extend(describe_splits(&splits, "accepted").into_iter().map(|part| format!("{name} {part}")));
    }
    (!parts.is_empty()).then(|| {
        Finding::new(FindingId::IpCipherMismatch, Severity::Info, "Addresses accept different cipher suites")
            .with_detail(parts.join("; "))
    })
}

/// The split of `value`, added if new.
fn entry<'s>(splits: &'s mut Vec<Split>, value: &str) -> &'s mut Split {
    let index = splits.iter().position(|(v, ..)| v == value).unwrap_or_else(|| {
        splits.push((value.to_owned(), Vec::new(), Vec::new()));
        splits.len() - 1
    });
    &mut splits[index]
}

/// `value, value: <verb> by peer, peer, not by peer` for the values some addresses have and others lack,
/// values with the same peers on either side joined; empty if there are none.
fn describe_splits(splits: &[Split], verb: &str) -> Vec<String> {
    let mut joined: Vec<(Vec<&str>, &[String], &[String])> = Vec::new();
    for (value, with, without) in
        splits.iter().filter(|(_, with, without)| !with.is_empty() && !without.is_empty())
    {
        match joined.iter_mut().find(|(_, w, wo)| *w == with.as_slice() && *wo == without.as_slice()) {
            Some((values, ..)) => values.push(value),
            None => joined.push((vec![value], with, without)),
        }
    }
    joined
        .iter()
        .map(|(values, with, without)| {
            format!("{}: {verb} by {}, not by {}", values.join(", "), with.join(", "), without.join(", "))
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
        ChainEntry, CodePoint, Enumeration, ErrorInfo, ErrorKind, FailedEndpoint, Fingerprints, Handshake,
        Scan, Support, UnparseableCertificate, VersionScan,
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
            hsts: None,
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

    /// A version scan: `None` suites for a version without enumeration, `incomplete` marks it so.
    fn version(name: &str, support: Support, suites: Option<&[&str]>, incomplete: bool) -> VersionScan {
        VersionScan {
            version: CodePoint::new(0, name),
            support,
            detail: None,
            cipher_specs: None,
            cipher_suites: suites.map(|suites| Enumeration {
                values: suites.iter().map(|s| CodePoint::new(0, *s)).collect(),
                preference: None,
                incomplete: incomplete.then(|| "timed out".into()),
            }),
            groups: None,
            dh_bits: None,
            signature_schemes: None,
            renegotiation: None,
        }
    }

    fn scanned(peer: &str, versions: Vec<VersionScan>) -> Endpoint {
        let mut endpoint = endpoint(peer, "TLSv1.3", "A", Some("AB"));
        let Endpoint::Checked(checked) = &mut endpoint else { unreachable!() };
        checked.scan = Some(Scan {
            versions,
            fallback_scsv: None,
            heartbleed: None,
            robot: None,
            ccs_injection: None,
            ticketbleed: None,
        });
        endpoint
    }

    fn failed_scanned(peer: &str, versions: Vec<VersionScan>) -> Endpoint {
        let mut endpoint = failed(peer);
        let Endpoint::Failed(failed) = &mut endpoint else { unreachable!() };
        failed.scan = Some(Scan {
            versions,
            fallback_scsv: None,
            heartbleed: None,
            robot: None,
            ccs_injection: None,
            ticketbleed: None,
        });
        endpoint
    }

    #[test]
    fn identical_scans_have_no_findings() {
        let scan = || {
            vec![
                version("TLSv1.2", Support::Supported, Some(&["A", "B"]), false),
                version("TLSv1.3", Support::Supported, Some(&["C"]), false),
            ]
        };
        // the order found does not matter
        let reordered = vec![
            version("TLSv1.2", Support::Supported, Some(&["B", "A"]), false),
            version("TLSv1.3", Support::Supported, Some(&["C"]), false),
        ];
        let endpoints = [scanned("192.0.2.1:443", scan()), scanned("192.0.2.2:443", reordered)];
        assert_eq!(check(&endpoints), []);
    }

    #[test]
    fn scans_replace_the_negotiated_values() {
        // negotiated TLSv1.3 with A vs TLSv1.2 with B, but both accept the same
        let scan = || vec![version("TLSv1.2", Support::Supported, Some(&["B"]), false)];
        let mut second = scanned("192.0.2.2:443", scan());
        if let Endpoint::Checked(checked) = &mut second {
            checked.handshake.version = CodePoint::new(0, "TLSv1.2");
            checked.handshake.cipher_suite = CodePoint::new(0, "B");
        }
        assert_eq!(check(&[scanned("192.0.2.1:443", scan()), second]), []);
    }

    #[test]
    fn scans_differing_in_versions_and_suites_are_reported() {
        let endpoints = [
            scanned(
                "192.0.2.1:443",
                vec![
                    version("TLSv1.0", Support::Supported, Some(&["X", "Y"]), false),
                    version("TLSv1.1", Support::Supported, Some(&["X"]), false),
                    version("TLSv1.2", Support::Supported, Some(&["A", "B", "C"]), false),
                ],
            ),
            scanned(
                "192.0.2.2:443",
                vec![
                    version("TLSv1.0", Support::NotSupported, None, false),
                    version("TLSv1.1", Support::NotSupported, None, false),
                    version("TLSv1.2", Support::Supported, Some(&["A", "D"]), false),
                ],
            ),
            // a handshake failure in full mode: its scan counts too
            failed_scanned(
                "192.0.2.3:443",
                vec![
                    version("TLSv1.0", Support::Supported, Some(&["X"]), false),
                    version("TLSv1.1", Support::NotSupported, None, false),
                    version("TLSv1.2", Support::NotSupported, None, false),
                ],
            ),
        ];
        let findings = check(&endpoints);
        let ids: Vec<_> = findings.iter().map(|f| (f.id.as_str(), f.severity)).collect();
        assert_eq!(ids, [("ip.version_mismatch", Severity::Warn), ("ip.cipher_mismatch", Severity::Info)]);
        assert_eq!(findings[0].title, "Addresses support different protocol versions");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "TLSv1.0: supported by 192.0.2.1:443, 192.0.2.3:443, not by 192.0.2.2:443; \
                 TLSv1.1: supported by 192.0.2.1:443, not by 192.0.2.2:443, 192.0.2.3:443; \
                 TLSv1.2: supported by 192.0.2.1:443, 192.0.2.2:443, not by 192.0.2.3:443"
            )
        );
        assert_eq!(findings[1].title, "Addresses accept different cipher suites");
        // only compared among the addresses supporting the version
        assert_eq!(
            findings[1].detail.as_deref(),
            Some(
                "TLSv1.0 Y: accepted by 192.0.2.1:443, not by 192.0.2.3:443; \
                 TLSv1.2 B, C: accepted by 192.0.2.1:443, not by 192.0.2.2:443; \
                 TLSv1.2 D: accepted by 192.0.2.2:443, not by 192.0.2.1:443"
            )
        );
    }

    #[test]
    fn unknown_results_are_not_differences() {
        let endpoints = [
            scanned(
                "192.0.2.1:443",
                vec![
                    version("TLSv1.1", Support::Supported, Some(&["X"]), false),
                    version("TLSv1.2", Support::Supported, Some(&["A", "B"]), false),
                ],
            ),
            scanned(
                "192.0.2.2:443",
                vec![
                    version("TLSv1.1", Support::Unknown, None, false),
                    // an incomplete enumeration proves nothing missing
                    version("TLSv1.2", Support::Supported, Some(&["A"]), true),
                ],
            ),
        ];
        assert_eq!(check(&endpoints), []);
    }
}

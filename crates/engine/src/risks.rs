//! Full mode: risks derived from the configuration the raw prober found — protocol versions, weak cipher
//! suites, DH parameters, compression, renegotiation, signature schemes — and from its active probes
//! (`TLS_FALLBACK_SCSV`, Heartbleed, ROBOT, CCS injection, Ticketbleed).

use tls_check_model::registry::{
    CipherMode, CipherStrength, CipherSuite, ProtocolVersion, SignatureScheme, Ssl2CipherSpec, Weakness,
};
use tls_check_model::{Finding, FindingId, Preference, Scan, Severity, Support, VersionScan};

/// DH primes shorter than this are weak (`WARN`); at most [`DH_BROKEN_BITS`] they are `CRIT`.
const DH_MIN_BITS: u32 = 2048;
const DH_BROKEN_BITS: u32 = 1024;

/// The risk findings of one endpoint's `scan`, in a fixed order. Only what was found counts: an incomplete
/// enumeration or an unknown version (see `scan.incomplete`) yields no finding for what it may have missed.
pub(crate) fn findings(scan: &Scan) -> Vec<Finding> {
    [
        sslv2(scan),
        sslv3(scan),
        legacy_tls(scan),
        no_tls13(scan),
        no_fallback_scsv(scan),
        insecure_suites(scan),
        suites_with(scan, Weakness::Block64).map(|detail| {
            Finding::new(
                FindingId::CipherBlock64,
                Severity::Warn,
                "64-bit block cipher suites accepted (SWEET32)",
            )
            .with_detail(detail)
        }),
        suites_with(scan, Weakness::NoForwardSecrecy).map(|detail| {
            Finding::new(
                FindingId::CipherNoForwardSecrecy,
                Severity::Warn,
                "Cipher suites without forward secrecy accepted",
            )
            .with_detail(detail)
        }),
        beast(scan),
        weak_dh(scan),
        compression(scan),
        insecure_renegotiation(scan),
        heartbleed(scan),
        robot(scan),
        ccs_injection(scan),
        ticketbleed(scan),
        weak_signature_schemes(scan),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn protocol(v: &VersionScan) -> Option<ProtocolVersion> {
    ProtocolVersion::from_id(v.version.id)
}

fn supported(scan: &Scan) -> impl Iterator<Item = &VersionScan> {
    scan.versions.iter().filter(|v| v.support == Support::Supported)
}

/// DROWN: any `SSLv2` support exposes the RSA key, whatever specs are offered (none offered: CVE-2015-3197).
fn sslv2(scan: &Scan) -> Option<Finding> {
    let v = supported(scan).find(|v| protocol(v) == Some(ProtocolVersion::Ssl2))?;
    let specs: Vec<_> = v
        .cipher_specs
        .iter()
        .flatten()
        .map(|spec| match Ssl2CipherSpec::from_id(spec.id) {
            Some(known) if known.export => format!("{spec} (export)"),
            _ => spec.to_string(),
        })
        .collect();
    let offered = if specs.is_empty() {
        "The server offered no cipher specs but may accept them anyway (CVE-2015-3197)".to_owned()
    } else {
        format!("Offered cipher specs: {}", specs.join(", "))
    };
    Some(Finding::new(FindingId::ProtoSslv2, Severity::Crit, "SSLv2 supported (DROWN)").with_detail(format!(
        "SSLv2 is broken (RFC 6176): attackers can use it to decrypt TLS connections to every server using \
         the same RSA key (DROWN, CVE-2016-0800); disable it. {offered}"
    )))
}

fn sslv3(scan: &Scan) -> Option<Finding> {
    supported(scan).any(|v| protocol(v) == Some(ProtocolVersion::Ssl3)).then(|| {
        Finding::new(FindingId::ProtoSslv3, Severity::Crit, "SSLv3 supported (POODLE)")
            .with_detail("SSLv3 is broken (RFC 7568); disable it")
    })
}

fn legacy_tls(scan: &Scan) -> Option<Finding> {
    let legacy: Vec<_> = supported(scan)
        .filter(|v| matches!(protocol(v), Some(ProtocolVersion::Tls10 | ProtocolVersion::Tls11)))
        .map(|v| v.version.name.as_str())
        .collect();
    (!legacy.is_empty()).then(|| {
        Finding::new(
            FindingId::ProtoLegacyTls,
            Severity::Warn,
            format!("Deprecated TLS versions supported: {}", legacy.join(", ")),
        )
        .with_detail("TLS 1.0 and 1.1 are deprecated (RFC 8996); current clients no longer use them")
    })
}

/// Only when TLS 1.3 is known to be rejected, not when its probe failed.
fn no_tls13(scan: &Scan) -> Option<Finding> {
    scan.versions
        .iter()
        .any(|v| protocol(v) == Some(ProtocolVersion::Tls13) && v.support == Support::NotSupported)
        .then(|| {
            Finding::new(FindingId::ProtoNoTls13, Severity::Warn, "TLS 1.3 not supported")
                .with_detail("TLS 1.3 is faster and removes legacy cryptography; enable it")
        })
}

/// `WARN`, or `INFO` when the server's answer carries the TLS 1.3 downgrade sentinel; only when the fallback
/// is known to be accepted, not when the probe failed.
fn no_fallback_scsv(scan: &Scan) -> Option<Finding> {
    let fallback = scan.fallback_scsv.as_ref().filter(|f| f.supported == Some(false))?;
    let sentinel = fallback.downgrade_sentinel == Some(true);
    let mut detail = format!(
        "The server accepted {} from a client signalling a fallback (RFC 7507), so attackers can make clients \
         that retry with lower versions use weaker ones; support TLS_FALLBACK_SCSV",
        fallback.version
    );
    if sentinel {
        detail.push_str(
            "; clients supporting TLS 1.3 still detect the downgrade (RFC 8446 downgrade sentinel)",
        );
    }
    Some(
        Finding::new(
            FindingId::ProtoNoFallbackScsv,
            if sentinel { Severity::Info } else { Severity::Warn },
            "TLS_FALLBACK_SCSV not supported (downgrade protection)",
        )
        .with_detail(detail),
    )
}

/// `"<version>: <item>, <item>; <version>: …"` over the versions for which `items` lists something;
/// `None` if none does.
fn per_version(scan: &Scan, items: impl Fn(&VersionScan) -> Vec<String>) -> Option<String> {
    let parts: Vec<_> = supported(scan)
        .filter_map(|v| {
            let items = items(v);
            (!items.is_empty()).then(|| format!("{}: {}", v.version, items.join(", ")))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// The registered suites accepted with `v`, in enumeration order.
fn accepted_suites(v: &VersionScan) -> impl Iterator<Item = &'static CipherSuite> {
    v.cipher_suites.iter().flat_map(|e| &e.values).filter_map(|c| CipherSuite::from_id(c.id))
}

fn insecure_suites(scan: &Scan) -> Option<Finding> {
    let detail = per_version(scan, |v| {
        accepted_suites(v)
            .filter_map(|suite| {
                let reasons: Vec<_> = suite
                    .weaknesses()
                    .into_iter()
                    .filter(|w| w.strength() == CipherStrength::Insecure)
                    .map(Weakness::description)
                    .collect();
                (!reasons.is_empty()).then(|| format!("{suite} ({})", reasons.join(", ")))
            })
            .collect()
    })?;
    Some(
        Finding::new(FindingId::CipherInsecure, Severity::Crit, "Insecure cipher suites accepted")
            .with_detail(detail),
    )
}

fn suites_with(scan: &Scan, weakness: Weakness) -> Option<String> {
    per_version(scan, |v| {
        accepted_suites(v).filter(|s| s.weaknesses().contains(&weakness)).map(|s| s.name.to_owned()).collect()
    })
}

fn beast(scan: &Scan) -> Option<Finding> {
    let detail = per_version(scan, |v| {
        if !matches!(protocol(v), Some(ProtocolVersion::Ssl3 | ProtocolVersion::Tls10)) {
            return Vec::new();
        }
        accepted_suites(v).filter(|s| s.enc.mode() == CipherMode::Cbc).map(|s| s.name.to_owned()).collect()
    })?;
    Some(
        Finding::new(FindingId::CipherBeast, Severity::Warn, "CBC cipher suites with SSLv3/TLS 1.0 (BEAST)")
            .with_detail(detail),
    )
}

fn weak_dh(scan: &Scan) -> Option<Finding> {
    let weak = |v: &VersionScan| v.dh_bits.filter(|&bits| bits < DH_MIN_BITS);
    let detail =
        per_version(scan, |v| weak(v).map(|bits| format!("{bits}-bit DH prime")).into_iter().collect())?;
    let severity = if supported(scan).filter_map(weak).any(|bits| bits <= DH_BROKEN_BITS) {
        Severity::Crit
    } else {
        Severity::Warn
    };
    Some(
        Finding::new(FindingId::KxWeakDh, severity, "Weak DH parameters (Logjam)")
            .with_detail(format!("{detail}; use at least {DH_MIN_BITS} bit")),
    )
}

fn compression(scan: &Scan) -> Option<Finding> {
    let detail = per_version(scan, |v| {
        let method = v.renegotiation.as_ref().and_then(|r| r.compression_method).filter(|&m| m != 0);
        method
            .map(|m| match m {
                1 => "compression method 1 (DEFLATE)".to_owned(),
                64 => "compression method 64 (LZS)".to_owned(),
                m => format!("compression method {m}"),
            })
            .into_iter()
            .collect()
    })?;
    Some(
        Finding::new(FindingId::TlsCompression, Severity::Crit, "TLS compression enabled (CRIME)")
            .with_detail(detail),
    )
}

fn insecure_renegotiation(scan: &Scan) -> Option<Finding> {
    let versions: Vec<_> = supported(scan)
        .filter(|v| v.renegotiation.as_ref().is_some_and(|r| r.secure == Some(false)))
        .map(|v| v.version.name.as_str())
        .collect();
    (!versions.is_empty()).then(|| {
        Finding::new(
            FindingId::TlsInsecureRenegotiation,
            Severity::Crit,
            "Secure renegotiation not supported",
        )
        .with_detail(format!(
            "{}: no RFC 5746 renegotiation_info; if the server allows renegotiation, it is insecure",
            versions.join(", ")
        ))
    })
}

/// Only when the server is known to answer the over-long heartbeat request, not when the probe failed.
fn heartbleed(scan: &Scan) -> Option<Finding> {
    let heartbleed = scan.heartbleed.as_ref().filter(|h| h.vulnerable == Some(true))?;
    Some(
        Finding::new(FindingId::TlsHeartbleed, Severity::Crit, "Heartbleed (CVE-2014-0160)").with_detail(format!(
            "With {} the server answered a heartbeat request claiming more payload than it carried, sending \
             data from its memory: attackers can read private keys and other clients' data; update the TLS \
             library (OpenSSL 1.0.1g or later) or disable heartbeats, then replace the private key and revoke \
             the certificate",
            heartbleed.version
        )),
    )
}

/// Only when the server is known to accept the early `ChangeCipherSpec`, not when the probe failed.
fn ccs_injection(scan: &Scan) -> Option<Finding> {
    let ccs = scan.ccs_injection.as_ref().filter(|c| c.vulnerable == Some(true))?;
    Some(Finding::new(FindingId::TlsCcsInjection, Severity::Crit, "CCS injection (CVE-2014-0224)").with_detail(
        format!(
            "With {} the server accepted a ChangeCipherSpec before the key exchange (it then answered {}): a man \
             in the middle can make it use weak keys and read and modify the traffic; update the TLS library \
             (OpenSSL 0.9.8za, 1.0.0m, 1.0.1h or later)",
            ccs.version,
            ccs.reaction.as_deref().unwrap_or("-")
        ),
    ))
}

/// Only when the server is known to pad the session ID, not when the probe failed.
fn ticketbleed(scan: &Scan) -> Option<Finding> {
    scan.ticketbleed.as_ref().filter(|t| t.vulnerable == Some(true))?;
    Some(Finding::new(FindingId::TlsTicketbleed, Severity::Crit, "Ticketbleed (CVE-2016-9244)").with_detail(
        "Resuming a TLS 1.2 session from its ticket, the server echoed a 16-byte session ID as 32 bytes, padded \
         from its memory: attackers can read memory such as other clients' session keys; update the load \
         balancer (F5 BIG-IP: see K05121675) or disable session tickets",
    ))
}

/// Only when the server is known to be an oracle, not when the probe failed. Weak oracles are `CRIT` too:
/// they need more queries, but the attack stays practical.
fn robot(scan: &Scan) -> Option<Finding> {
    let robot = scan.robot.as_ref().filter(|r| r.vulnerable == Some(true))?;
    let strength = if robot.strong_oracle == Some(false) { "a weak oracle" } else { "a strong oracle" };
    let flow = if robot.shortened_flow == Some(true) {
        ", only without ChangeCipherSpec and Finished after the ClientKeyExchange"
    } else {
        ""
    };
    Some(Finding::new(FindingId::TlsRobot, Severity::Crit, "ROBOT (Bleichenbacher oracle)").with_detail(format!(
        "With {} the server reacts differently to RSA key exchange messages with valid and invalid PKCS#1 \
         padding ({strength}{flow}): attackers can decrypt recorded sessions that used RSA key exchange and sign \
         with the server's key; update the TLS library or the load balancer, or disable cipher suites with RSA \
         key exchange (TLS_RSA_*)",
        robot.version
    )))
}

/// `WARN` if a weak scheme may be chosen for a client offering stronger ones too (the server prefers it, or
/// follows the client's order), `INFO` if the server always prefers stronger ones.
fn weak_signature_schemes(scan: &Scan) -> Option<Finding> {
    let schemes = |v: &VersionScan| -> Vec<&'static SignatureScheme> {
        v.signature_schemes
            .iter()
            .flat_map(|e| &e.values)
            .filter_map(|c| SignatureScheme::from_id(c.id))
            .collect()
    };
    let detail = per_version(scan, |v| {
        schemes(v).into_iter().filter_map(|s| s.weak_hash().map(|hash| format!("{s} ({hash})"))).collect()
    })?;
    let preferred = supported(scan).any(|v| {
        let schemes = schemes(v);
        let server_order =
            v.signature_schemes.as_ref().is_some_and(|e| e.preference == Some(Preference::Server));
        schemes.iter().any(|s| s.weak_hash().is_some())
            && (!server_order || schemes.first().is_some_and(|s| s.weak_hash().is_some()))
    });
    let (severity, detail) = if preferred {
        (Severity::Warn, detail)
    } else {
        (Severity::Info, format!("{detail}; the server prefers stronger schemes"))
    };
    Some(
        Finding::new(FindingId::SigWeakScheme, severity, "Weak handshake signature schemes accepted")
            .with_detail(detail),
    )
}

#[cfg(test)]
mod tests {
    use tls_check_model::registry::ProtocolVersion;
    use tls_check_model::{
        CcsInjection, CodePoint, Enumeration, FallbackScsv, FindingId, Heartbleed, Preference, Renegotiation,
        Robot, Severity, Support, Ticketbleed, VersionScan,
    };

    use tls_check_model::CipherSpec;

    use super::*;
    use ProtocolVersion::{Ssl3, Tls10, Tls11, Tls12, Tls13};

    const ALL: [ProtocolVersion; 5] = [Ssl3, Tls10, Tls11, Tls12, Tls13];

    /// A scan where `supported` are supported with one strong suite (and nothing else probed), the others
    /// not supported.
    fn scan(supported: &[ProtocolVersion]) -> Scan {
        Scan {
            versions: ALL
                .into_iter()
                .map(|version| {
                    if supported.contains(&version) {
                        let suite = if version == Tls13 { 0x1301 } else { 0xc02f };
                        VersionScan {
                            support: Support::Supported,
                            detail: None,
                            cipher_specs: None,
                            cipher_suites: Some(enumeration(CodePoint::cipher_suite, &[suite], None)),
                            ..unsupported(version)
                        }
                    } else {
                        unsupported(version)
                    }
                })
                .collect(),
            fallback_scsv: None,
            heartbleed: None,
            robot: None,
            ccs_injection: None,
            ticketbleed: None,
        }
    }

    fn unsupported(version: ProtocolVersion) -> VersionScan {
        VersionScan {
            version: CodePoint::version(version.id()),
            support: Support::NotSupported,
            detail: Some("connection closed without an answer".into()),
            cipher_specs: None,
            cipher_suites: None,
            groups: None,
            dh_bits: None,
            signature_schemes: None,
            renegotiation: None,
        }
    }

    fn enumeration(
        code_point: fn(u16) -> CodePoint,
        ids: &[u16],
        preference: Option<Preference>,
    ) -> Enumeration {
        Enumeration { values: ids.iter().copied().map(code_point).collect(), preference, incomplete: None }
    }

    fn version(scan: &mut Scan, version: ProtocolVersion) -> &mut VersionScan {
        scan.versions.iter_mut().find(|v| v.version.id == version.id()).unwrap()
    }

    fn suites(scan: &mut Scan, v: ProtocolVersion, ids: &[u16]) {
        version(scan, v).cipher_suites = Some(enumeration(CodePoint::cipher_suite, ids, None));
    }

    fn summary(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    fn only(findings: &[Finding], id: FindingId) -> &Finding {
        let matching: Vec<_> = findings.iter().filter(|f| f.id == id).collect();
        assert_eq!(matching.len(), 1, "{findings:?}");
        matching[0]
    }

    #[test]
    fn modern_configuration_has_no_findings() {
        assert_eq!(findings(&scan(&[Tls12, Tls13])), []);
    }

    #[test]
    fn legacy_and_missing_protocol_versions() {
        let findings = findings(&scan(&[Ssl3, Tls10, Tls11, Tls12]));
        assert_eq!(
            summary(&findings),
            [
                ("proto.sslv3", Severity::Crit),
                ("proto.legacy_tls", Severity::Warn),
                ("proto.no_tls13", Severity::Warn),
            ]
        );
        assert_eq!(findings[0].title, "SSLv3 supported (POODLE)");
        assert_eq!(findings[1].title, "Deprecated TLS versions supported: TLSv1.0, TLSv1.1");
        assert_eq!(findings[2].title, "TLS 1.3 not supported");
    }

    fn with_fallback(mut scan: Scan, supported: Option<bool>, downgrade_sentinel: Option<bool>) -> Scan {
        scan.fallback_scsv = Some(FallbackScsv {
            version: CodePoint::version(Tls12.id()),
            supported,
            downgrade_sentinel,
            detail: supported.is_none().then(|| "reset".into()),
        });
        scan
    }

    #[test]
    fn accepted_fallback_is_no_fallback_scsv() {
        let findings = findings(&with_fallback(scan(&[Tls12, Tls13]), Some(false), Some(false)));
        assert_eq!(summary(&findings), [("proto.no_fallback_scsv", Severity::Warn)]);
        assert_eq!(findings[0].title, "TLS_FALLBACK_SCSV not supported (downgrade protection)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "The server accepted TLSv1.2 from a client signalling a fallback (RFC 7507), so attackers can \
                 make clients that retry with lower versions use weaker ones; support TLS_FALLBACK_SCSV"
            )
        );
    }

    #[test]
    fn accepted_fallback_with_the_downgrade_sentinel_is_info() {
        let findings = findings(&with_fallback(scan(&[Tls12, Tls13]), Some(false), Some(true)));
        assert_eq!(summary(&findings), [("proto.no_fallback_scsv", Severity::Info)]);
        assert!(
            findings[0].detail.as_deref().unwrap().ends_with(
                "; clients supporting TLS 1.3 still detect the downgrade (RFC 8446 downgrade sentinel)"
            ),
            "{:?}",
            findings[0].detail
        );
    }

    #[test]
    fn refused_or_unknown_fallback_is_no_finding() {
        assert_eq!(findings(&with_fallback(scan(&[Tls12, Tls13]), Some(true), None)), []);
        assert_eq!(findings(&with_fallback(scan(&[Tls12, Tls13]), None, None)), []);
    }

    fn with_heartbleed(mut scan: Scan, vulnerable: Option<bool>) -> Scan {
        scan.heartbleed = Some(Heartbleed {
            version: CodePoint::version(Tls12.id()),
            vulnerable,
            heartbeat: vulnerable.map(|_| true),
            detail: vulnerable.is_none().then(|| "reset".into()),
        });
        scan
    }

    #[test]
    fn answered_overlong_heartbeat_is_heartbleed() {
        let findings = findings(&with_heartbleed(scan(&[Tls12, Tls13]), Some(true)));
        assert_eq!(summary(&findings), [("tls.heartbleed", Severity::Crit)]);
        assert_eq!(findings[0].title, "Heartbleed (CVE-2014-0160)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "With TLSv1.2 the server answered a heartbeat request claiming more payload than it carried, \
                 sending data from its memory: attackers can read private keys and other clients' data; update \
                 the TLS library (OpenSSL 1.0.1g or later) or disable heartbeats, then replace the private key \
                 and revoke the certificate"
            )
        );
    }

    #[test]
    fn not_vulnerable_or_unknown_heartbleed_is_no_finding() {
        assert_eq!(findings(&with_heartbleed(scan(&[Tls12, Tls13]), Some(false))), []);
        assert_eq!(findings(&with_heartbleed(scan(&[Tls12, Tls13]), None)), []);
    }

    fn with_robot(mut scan: Scan, vulnerable: Option<bool>, strong: bool, shortened: bool) -> Scan {
        scan.robot = Some(Robot {
            version: CodePoint::version(Tls12.id()),
            vulnerable,
            rsa_key_exchange: vulnerable.map(|_| true),
            strong_oracle: (vulnerable == Some(true)).then_some(strong),
            shortened_flow: (vulnerable == Some(true)).then_some(shortened),
            detail: vulnerable.is_none().then(|| "reset".into()),
        });
        scan
    }

    #[test]
    fn an_oracle_is_robot() {
        let findings = findings(&with_robot(scan(&[Tls12, Tls13]), Some(true), true, false));
        assert_eq!(summary(&findings), [("tls.robot", Severity::Crit)]);
        assert_eq!(findings[0].title, "ROBOT (Bleichenbacher oracle)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "With TLSv1.2 the server reacts differently to RSA key exchange messages with valid and invalid \
                 PKCS#1 padding (a strong oracle): attackers can decrypt recorded sessions that used RSA key \
                 exchange and sign with the server's key; update the TLS library or the load balancer, or disable \
                 cipher suites with RSA key exchange (TLS_RSA_*)"
            )
        );
        let weak = super::findings(&with_robot(scan(&[Tls12, Tls13]), Some(true), false, true));
        assert!(
            weak[0].detail.as_deref().unwrap().contains(
                "(a weak oracle, only without ChangeCipherSpec and Finished after the ClientKeyExchange)"
            ),
            "{weak:?}"
        );
    }

    #[test]
    fn not_vulnerable_or_unknown_robot_is_no_finding() {
        assert_eq!(findings(&with_robot(scan(&[Tls12, Tls13]), Some(false), false, false)), []);
        assert_eq!(findings(&with_robot(scan(&[Tls12, Tls13]), None, false, false)), []);
    }

    fn with_ssl2(mut scan: Scan, support: Support, specs: Option<&[u32]>) -> Scan {
        scan.versions.insert(
            0,
            VersionScan {
                support,
                cipher_specs: specs.map(|s| s.iter().copied().map(CipherSpec::ssl2).collect()),
                ..unsupported(ProtocolVersion::Ssl2)
            },
        );
        scan
    }

    #[test]
    fn ssl2_is_drown_with_the_offered_specs() {
        let findings =
            findings(&with_ssl2(scan(&[Tls12, Tls13]), Support::Supported, Some(&[0x01_0080, 0x02_0080])));
        assert_eq!(summary(&findings), [("proto.sslv2", Severity::Crit)]);
        assert_eq!(findings[0].title, "SSLv2 supported (DROWN)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "SSLv2 is broken (RFC 6176): attackers can use it to decrypt TLS connections to every server \
                 using the same RSA key (DROWN, CVE-2016-0800); disable it. Offered cipher specs: \
                 SSL_CK_RC4_128_WITH_MD5, SSL_CK_RC4_128_EXPORT40_WITH_MD5 (export)"
            )
        );
    }

    #[test]
    fn ssl2_without_specs_is_still_drown() {
        let findings = findings(&with_ssl2(scan(&[Tls12, Tls13]), Support::Supported, Some(&[])));
        let detail = only(&findings, FindingId::ProtoSslv2).detail.as_deref().unwrap();
        assert!(
            detail.ends_with(
                "disable it. The server offered no cipher specs but may accept them anyway (CVE-2015-3197)"
            ),
            "{detail}"
        );
    }

    #[test]
    fn rejected_or_unknown_ssl2_is_no_finding() {
        for support in [Support::NotSupported, Support::Unknown] {
            assert_eq!(findings(&with_ssl2(scan(&[Tls12, Tls13]), support, None)), []);
        }
    }

    #[test]
    fn unknown_tls13_support_is_no_finding() {
        let mut scan = scan(&[Tls12]);
        let tls13 = version(&mut scan, Tls13);
        tls13.support = Support::Unknown;
        tls13.detail = Some("connect: refused".into());
        assert_eq!(findings(&scan), []);
    }

    #[test]
    fn insecure_suites_listed_per_version_with_their_weaknesses() {
        let mut scan = scan(&[Tls10, Tls12, Tls13]);
        // RC4-MD5 export, RC4-SHA, anonymous DH, plus a strong suite and the renegotiation SCSV
        suites(&mut scan, Tls10, &[0x0003, 0x0005, 0x0034, 0xc013, 0x00ff]);
        // NULL-SHA256, an unregistered value
        suites(&mut scan, Tls12, &[0xc02f, 0x003b, 0x5a5a]);

        let findings = findings(&scan);

        let insecure = only(&findings, FindingId::CipherInsecure);
        assert_eq!(insecure.severity, Severity::Crit);
        assert_eq!(insecure.title, "Insecure cipher suites accepted");
        assert_eq!(
            insecure.detail.as_deref(),
            Some(
                "TLSv1.0: TLS_RSA_EXPORT_WITH_RC4_40_MD5 (export-grade (FREAK, Logjam), RC4), \
                 TLS_RSA_WITH_RC4_128_SHA (RC4), TLS_DH_anon_WITH_AES_128_CBC_SHA (no server authentication \
                 (anonymous)); TLSv1.2: TLS_RSA_WITH_NULL_SHA256 (no encryption (NULL))"
            )
        );
    }

    #[test]
    fn weak_suites_sweet32_and_no_forward_secrecy() {
        let mut scan = scan(&[Tls12, Tls13]);
        // ECDHE 3DES, RSA AES-GCM, RSA 3DES
        suites(&mut scan, Tls12, &[0xc02f, 0xc012, 0x009c, 0x000a]);

        let findings = findings(&scan);

        assert_eq!(
            summary(&findings),
            [("cipher.block64", Severity::Warn), ("cipher.no_forward_secrecy", Severity::Warn)]
        );
        assert_eq!(findings[0].title, "64-bit block cipher suites accepted (SWEET32)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("TLSv1.2: TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        );
        assert_eq!(findings[1].title, "Cipher suites without forward secrecy accepted");
        assert_eq!(
            findings[1].detail.as_deref(),
            Some("TLSv1.2: TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        );
    }

    #[test]
    fn cbc_suites_with_tls10_or_sslv3_are_beast() {
        let mut scan = scan(&[Ssl3, Tls10, Tls11, Tls12, Tls13]);
        // SSLv3/TLS 1.0: ECDHE AES-CBC, ECDHE RC4 (stream: no BEAST); TLS 1.1/1.2 CBC is no BEAST
        suites(&mut scan, Ssl3, &[0xc013]);
        suites(&mut scan, Tls10, &[0xc013, 0xc011]);
        suites(&mut scan, Tls11, &[0xc013]);
        suites(&mut scan, Tls12, &[0xc013]);

        let findings = findings(&scan);

        let beast = only(&findings, FindingId::CipherBeast);
        assert_eq!(
            (beast.severity, beast.title.as_str()),
            (Severity::Warn, "CBC cipher suites with SSLv3/TLS 1.0 (BEAST)")
        );
        assert_eq!(
            beast.detail.as_deref(),
            Some("SSLv3: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA; TLSv1.0: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
        );
    }

    #[test]
    fn short_dh_parameters_are_logjam() {
        let mut weak = scan(&[Tls12, Tls13]);
        version(&mut weak, Tls12).dh_bits = Some(1536);
        let finding = only(&findings(&weak), FindingId::KxWeakDh).clone();
        assert_eq!(
            (finding.severity, finding.title.as_str(), finding.detail.as_deref()),
            (
                Severity::Warn,
                "Weak DH parameters (Logjam)",
                Some("TLSv1.2: 1536-bit DH prime; use at least 2048 bit")
            )
        );

        version(&mut weak, Tls12).dh_bits = Some(1024);
        assert_eq!(only(&findings(&weak), FindingId::KxWeakDh).severity, Severity::Crit);

        version(&mut weak, Tls12).dh_bits = Some(2048);
        assert_eq!(findings(&weak), []);
    }

    #[test]
    fn compression_and_insecure_renegotiation() {
        let mut scan = scan(&[Ssl3, Tls12, Tls13]);
        version(&mut scan, Ssl3).renegotiation =
            Some(Renegotiation { secure: Some(false), compression_method: Some(0), detail: None });
        version(&mut scan, Tls12).renegotiation =
            Some(Renegotiation { secure: Some(false), compression_method: Some(1), detail: None });

        let findings = findings(&scan);

        let compression = only(&findings, FindingId::TlsCompression);
        assert_eq!(
            (compression.severity, compression.title.as_str(), compression.detail.as_deref()),
            (
                Severity::Crit,
                "TLS compression enabled (CRIME)",
                Some("TLSv1.2: compression method 1 (DEFLATE)")
            )
        );
        let renegotiation = only(&findings, FindingId::TlsInsecureRenegotiation);
        assert_eq!(
            (renegotiation.severity, renegotiation.title.as_str(), renegotiation.detail.as_deref()),
            (
                Severity::Crit,
                "Secure renegotiation not supported",
                Some(
                    "SSLv3, TLSv1.2: no RFC 5746 renegotiation_info; if the server allows renegotiation, it is \
                     insecure"
                )
            )
        );
    }

    #[test]
    fn failed_renegotiation_probe_is_no_finding() {
        let mut scan = scan(&[Tls12, Tls13]);
        version(&mut scan, Tls12).renegotiation =
            Some(Renegotiation { secure: None, compression_method: None, detail: Some("reset".into()) });
        assert_eq!(findings(&scan), []);
    }

    #[test]
    fn weak_signature_schemes_preferred_by_the_server_last_are_info() {
        let mut scan = scan(&[Tls12, Tls13]);
        // rsa_pss_rsae_sha256, ecdsa_sha1 (last), server preference
        version(&mut scan, Tls12).signature_schemes =
            Some(enumeration(CodePoint::signature_scheme, &[0x0804, 0x0203], Some(Preference::Server)));

        let findings = findings(&scan);

        let weak = only(&findings, FindingId::SigWeakScheme);
        assert_eq!(
            (weak.severity, weak.title.as_str(), weak.detail.as_deref()),
            (
                Severity::Info,
                "Weak handshake signature schemes accepted",
                Some("TLSv1.2: ecdsa_sha1 (SHA-1); the server prefers stronger schemes")
            )
        );
    }

    #[test]
    fn weak_signature_schemes_preferred_or_client_chosen_are_warn() {
        for (ids, preference) in [
            (&[0x0201, 0x0804][..], Some(Preference::Server)),
            (&[0x0804, 0x0201][..], Some(Preference::Client)),
            (&[0x0804, 0x0201][..], Some(Preference::Mixed)),
            (&[0x0101][..], None),
        ] {
            let mut scan = scan(&[Tls12, Tls13]);
            version(&mut scan, Tls12).signature_schemes =
                Some(enumeration(CodePoint::signature_scheme, ids, preference));

            let findings = findings(&scan);

            let weak = only(&findings, FindingId::SigWeakScheme);
            assert_eq!(weak.severity, Severity::Warn, "{ids:?} {preference:?}");
            assert!(!weak.detail.as_deref().unwrap().contains("prefers"), "{weak:?}");
        }
    }

    fn with_ccs(mut scan: Scan, vulnerable: Option<bool>) -> Scan {
        scan.ccs_injection = Some(CcsInjection {
            version: CodePoint::version(Tls12.id()),
            vulnerable,
            reaction: vulnerable.map(|v| {
                if v { "fatal alert bad_record_mac (20)" } else { "fatal alert unexpected_message (10)" }
                    .into()
            }),
            detail: vulnerable.is_none().then(|| "connection refused".into()),
        });
        scan
    }

    #[test]
    fn accepted_early_ccs_is_ccs_injection() {
        let findings = findings(&with_ccs(scan(&[Tls12, Tls13]), Some(true)));
        assert_eq!(summary(&findings), [("tls.ccs_injection", Severity::Crit)]);
        assert_eq!(findings[0].title, "CCS injection (CVE-2014-0224)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "With TLSv1.2 the server accepted a ChangeCipherSpec before the key exchange (it then answered \
                 fatal alert bad_record_mac (20)): a man in the middle can make it use weak keys and read and \
                 modify the traffic; update the TLS library (OpenSSL 0.9.8za, 1.0.0m, 1.0.1h or later)"
            )
        );
    }

    #[test]
    fn refused_or_unknown_ccs_injection_is_no_finding() {
        assert_eq!(findings(&with_ccs(scan(&[Tls12, Tls13]), Some(false))), []);
        assert_eq!(findings(&with_ccs(scan(&[Tls12, Tls13]), None)), []);
    }

    fn with_ticketbleed(mut scan: Scan, vulnerable: Option<bool>) -> Scan {
        scan.ticketbleed = Some(Ticketbleed {
            version: CodePoint::version(Tls12.id()),
            vulnerable,
            session_ticket: vulnerable.map(|_| true),
            detail: vulnerable.is_none().then(|| "connection refused".into()),
        });
        scan
    }

    #[test]
    fn padded_session_id_is_ticketbleed() {
        let findings = findings(&with_ticketbleed(scan(&[Tls12, Tls13]), Some(true)));
        assert_eq!(summary(&findings), [("tls.ticketbleed", Severity::Crit)]);
        assert_eq!(findings[0].title, "Ticketbleed (CVE-2016-9244)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "Resuming a TLS 1.2 session from its ticket, the server echoed a 16-byte session ID as 32 bytes, \
                 padded from its memory: attackers can read memory such as other clients' session keys; update \
                 the load balancer (F5 BIG-IP: see K05121675) or disable session tickets"
            )
        );
    }

    #[test]
    fn not_vulnerable_or_unknown_ticketbleed_is_no_finding() {
        assert_eq!(findings(&with_ticketbleed(scan(&[Tls12, Tls13]), Some(false))), []);
        assert_eq!(findings(&with_ticketbleed(scan(&[Tls12, Tls13]), None)), []);
    }

    #[test]
    fn findings_in_severity_independent_fixed_order() {
        let mut scan = scan(&[Ssl3, Tls10, Tls12]);
        suites(&mut scan, Tls10, &[0x0005, 0x000a, 0x002f]);
        version(&mut scan, Tls12).dh_bits = Some(1024);
        version(&mut scan, Tls12).renegotiation =
            Some(Renegotiation { secure: Some(false), compression_method: Some(1), detail: None });
        version(&mut scan, Tls12).signature_schemes =
            Some(enumeration(CodePoint::signature_scheme, &[0x0201], None));
        let scan = with_fallback(scan, Some(false), Some(false));
        let scan = with_heartbleed(scan, Some(true));
        let scan = with_robot(scan, Some(true), true, false);
        let scan = with_ccs(scan, Some(true));
        let scan = with_ticketbleed(scan, Some(true));

        let ids: Vec<_> = findings(&scan).iter().map(|f| f.id.as_str()).collect();

        assert_eq!(
            ids,
            [
                "proto.sslv3",
                "proto.legacy_tls",
                "proto.no_tls13",
                "proto.no_fallback_scsv",
                "cipher.insecure",
                "cipher.block64",
                "cipher.no_forward_secrecy",
                "cipher.beast",
                "kx.weak_dh",
                "tls.compression",
                "tls.insecure_renegotiation",
                "tls.heartbleed",
                "tls.robot",
                "tls.ccs_injection",
                "tls.ticketbleed",
                "sig.weak_scheme",
            ]
        );
    }
}

//! The overall letter grade of a full-mode report (README "Grade"): `A`, capped by the worst finding.
//!
//! Every finding of the report (its own and every endpoint's) may cap the grade, see [`cap`]; the grade is the
//! worst cap. The same risk found on several addresses caps once. `A+` needs no cap at all and every checked
//! endpoint serving HSTS with a `max-age` of at least [`hsts::MIN_MAX_AGE`] (so only HTTP targets get it).

use tls_check_model::{DnssecStatus, Endpoint, Finding, FindingId, Grade, GradeCap, Report, Severity};

use crate::hsts;

/// Sets `report.grade` and `report.grade_caps`.
pub(crate) fn apply(report: &mut Report) {
    let dnssec = report.dane.as_ref().and_then(|d| d.dnssec);
    let mut caps: Vec<GradeCap> = Vec::new();
    for finding in report.all_findings() {
        let Some(grade) = cap(finding, dnssec) else { continue };
        match caps.iter_mut().find(|c| c.id == finding.id) {
            Some(existing) => existing.grade = existing.grade.max(grade),
            None => caps.push(GradeCap { id: finding.id, grade }),
        }
    }
    // Stable: equal grades keep the order of the findings.
    caps.sort_by_key(|c| std::cmp::Reverse(c.grade));
    let grade = caps.first().map_or(Grade::A, |c| c.grade);
    let hsts_everywhere = report.endpoints.iter().all(|endpoint| match endpoint {
        Endpoint::Checked(e) => {
            e.hsts.as_ref().and_then(|h| h.max_age).is_some_and(|age| age >= hsts::MIN_MAX_AGE)
        }
        Endpoint::Failed(_) => false,
    });
    report.grade = Some(if grade == Grade::A && hsts_everywhere && !report.endpoints.is_empty() {
        Grade::APlus
    } else {
        grade
    });
    report.grade_caps = caps;
}

/// The best grade the report can get with `finding`; `None` if it does not cap (`OK`, most `INFO`).
///
/// `CRIT` caps at `F`; `WARN` at `C` for TLS 1.0/1.1, at `A-` for the "modern best practice" warnings (no TLS
/// 1.3, no post-quantum key exchange, missing, invalid or short HSTS) and at `B` otherwise; a failed HSTS request
/// at `A` (no `A+` without a policy). `dane.insecure` does not cap when the DNSSEC status is indeterminate
/// (`dnssec` of the report's DANE lookup): the local resolver may merely strip the DNSSEC records.
fn cap(finding: &Finding, dnssec: Option<DnssecStatus>) -> Option<Grade> {
    use FindingId as Id;
    match (finding.severity, finding.id) {
        (Severity::Crit, _) => Some(Grade::F),
        (Severity::Info, Id::HstsRequestFailed) => Some(Grade::A),
        (Severity::Ok | Severity::Info, _) => None,
        (Severity::Warn, Id::ProtoLegacyTls) => Some(Grade::C),
        (
            Severity::Warn,
            Id::ProtoNoTls13 | Id::KxNoPq | Id::HstsShortMaxAge | Id::HstsMissing | Id::HstsInvalid,
        ) => Some(Grade::AMinus),
        (Severity::Warn, Id::DaneInsecure) if dnssec.is_none_or(|d| d == DnssecStatus::Indeterminate) => None,
        (Severity::Warn, _) => Some(Grade::B),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tls_check_model::{
        CheckedEndpoint, CodePoint, Dane, ErrorInfo, ErrorKind, FailedEndpoint, Handshake, Hsts, Target,
    };

    use super::*;

    fn checked(peer: &str, hsts: Option<u64>, findings: Vec<Finding>) -> Endpoint {
        Endpoint::Checked(CheckedEndpoint {
            peer: peer.parse().unwrap(),
            connect_time: Duration::ZERO,
            handshake: Handshake {
                sni: None,
                version: CodePoint::new(0x0304, "TLSv1.3"),
                cipher_suite: CodePoint::new(0x1301, "TLS_AES_128_GCM_SHA256"),
                key_exchange_group: None,
                alpn: None,
                ocsp_stapled: false,
                client_auth: None,
                sct_count: None,
                handshake_time: Duration::ZERO,
            },
            chain: Vec::new(),
            trust: Vec::new(),
            aia_fetched: Vec::new(),
            revocation: tls_check_model::Revocation::default(),
            ct: tls_check_model::Ct::default(),
            dane: None,
            scan: None,
            hsts: hsts.map(|max_age| Hsts {
                status: Some(200),
                header: Some(format!("max-age={max_age}")),
                max_age: Some(max_age),
                include_subdomains: false,
                preload: false,
                detail: None,
            }),
            findings,
        })
    }

    fn failed(peer: &str) -> Endpoint {
        Endpoint::Failed(FailedEndpoint {
            peer: peer.parse().unwrap(),
            error: ErrorInfo { kind: ErrorKind::Handshake, message: "handshake failed".into() },
            scan: None,
        })
    }

    fn finding(id: FindingId, severity: Severity) -> Finding {
        Finding::new(id, severity, id.as_str())
    }

    const YEAR: u64 = 365 * 86_400;

    fn graded(endpoints: Vec<Endpoint>, findings: Vec<Finding>) -> Report {
        let mut report = Report::new("example.com".parse::<Target>().unwrap());
        report.endpoints = endpoints;
        report.findings = findings;
        apply(&mut report);
        report
    }

    fn caps(report: &Report) -> Vec<(&'static str, Grade)> {
        report.grade_caps.iter().map(|c| (c.id.as_str(), c.grade)).collect()
    }

    #[test]
    fn without_findings_the_grade_is_a() {
        let report = graded(vec![checked("192.0.2.1:443", None, Vec::new())], Vec::new());
        assert_eq!(report.grade, Some(Grade::A));
        assert_eq!(caps(&report), []);
    }

    #[test]
    fn ok_and_info_findings_do_not_cap() {
        let findings = vec![
            finding(FindingId::CertExpiresSoon, Severity::Ok),
            finding(FindingId::OcspNotStapled, Severity::Info),
            finding(FindingId::ScanIncomplete, Severity::Info),
        ];
        let report = graded(vec![checked("192.0.2.1:443", None, findings)], Vec::new());
        assert_eq!(report.grade, Some(Grade::A));
        assert_eq!(caps(&report), []);
    }

    #[test]
    fn hsts_of_at_least_six_months_on_every_endpoint_gives_a_plus() {
        let report = graded(
            vec![
                checked("192.0.2.1:443", Some(YEAR), Vec::new()),
                checked("192.0.2.2:443", Some(hsts::MIN_MAX_AGE), Vec::new()),
            ],
            Vec::new(),
        );
        assert_eq!(report.grade, Some(Grade::APlus));
    }

    #[test]
    fn a_plus_needs_hsts_on_every_checked_endpoint() {
        // Not an HTTP target (no HSTS evaluated) on one of them.
        let report = graded(
            vec![
                checked("192.0.2.1:443", Some(YEAR), Vec::new()),
                checked("192.0.2.2:443", None, Vec::new()),
            ],
            Vec::new(),
        );
        assert_eq!(report.grade, Some(Grade::A));
    }

    #[test]
    fn a_failed_request_for_the_hsts_header_rules_out_a_plus() {
        let findings = vec![finding(FindingId::HstsRequestFailed, Severity::Info)];
        let mut endpoint = checked("192.0.2.1:443", Some(YEAR), findings);
        if let Endpoint::Checked(e) = &mut endpoint {
            e.hsts.as_mut().unwrap().max_age = None;
        }
        let report = graded(vec![endpoint], Vec::new());
        assert_eq!(report.grade, Some(Grade::A));
        assert_eq!(caps(&report), [("hsts.request_failed", Grade::A)]);
    }

    #[test]
    fn modern_best_practice_warnings_cap_at_a_minus() {
        for id in [
            FindingId::ProtoNoTls13,
            FindingId::KxNoPq,
            FindingId::HstsShortMaxAge,
            FindingId::HstsMissing,
            FindingId::HstsInvalid,
        ] {
            let report = graded(
                vec![checked("192.0.2.1:443", Some(YEAR), vec![finding(id, Severity::Warn)])],
                Vec::new(),
            );
            assert_eq!(report.grade, Some(Grade::AMinus), "{id}");
            assert_eq!(caps(&report), [(id.as_str(), Grade::AMinus)]);
        }
    }

    #[test]
    fn other_warnings_cap_at_b() {
        for id in [
            FindingId::CipherNoForwardSecrecy,
            FindingId::CipherBlock64,
            FindingId::CertChainOrder,
            FindingId::CertChainIncomplete,
            FindingId::KxWeakDh,
            FindingId::IpFailed,
        ] {
            let report =
                graded(vec![checked("192.0.2.1:443", None, vec![finding(id, Severity::Warn)])], Vec::new());
            assert_eq!(report.grade, Some(Grade::B), "{id}");
        }
    }

    #[test]
    fn legacy_tls_caps_at_c() {
        let findings = vec![finding(FindingId::ProtoLegacyTls, Severity::Warn)];
        let report = graded(vec![checked("192.0.2.1:443", None, findings)], Vec::new());
        assert_eq!(report.grade, Some(Grade::C));
    }

    #[test]
    fn any_critical_finding_caps_at_f() {
        for id in [FindingId::CertExpired, FindingId::KxWeakDh, FindingId::CertChainIncomplete] {
            let report =
                graded(vec![checked("192.0.2.1:443", None, vec![finding(id, Severity::Crit)])], Vec::new());
            assert_eq!(report.grade, Some(Grade::F), "{id}");
            assert_eq!(caps(&report), [(id.as_str(), Grade::F)]);
        }
    }

    #[test]
    fn report_level_findings_cap_too() {
        let report = graded(
            vec![checked("192.0.2.1:443", None, Vec::new()), failed("192.0.2.2:443")],
            vec![finding(FindingId::TlsHandshakeFailed, Severity::Crit)],
        );
        assert_eq!(report.grade, Some(Grade::F));
        assert_eq!(caps(&report), [("tls.handshake_failed", Grade::F)]);
    }

    #[test]
    fn the_worst_cap_wins_and_caps_are_listed_worst_first_once_per_id() {
        let first = vec![
            finding(FindingId::KxNoPq, Severity::Warn),
            finding(FindingId::ProtoLegacyTls, Severity::Warn),
            finding(FindingId::CipherBlock64, Severity::Warn),
        ];
        let second = vec![
            finding(FindingId::ProtoLegacyTls, Severity::Warn),
            finding(FindingId::KxWeakDh, Severity::Warn),
            finding(FindingId::KxWeakDh, Severity::Crit),
        ];
        let report = graded(
            vec![checked("192.0.2.1:443", Some(YEAR), first), checked("192.0.2.2:443", Some(YEAR), second)],
            Vec::new(),
        );
        assert_eq!(report.grade, Some(Grade::F));
        assert_eq!(
            caps(&report),
            [
                ("kx.weak_dh", Grade::F),
                ("proto.legacy_tls", Grade::C),
                ("cipher.block64", Grade::B),
                ("kx.no_pq", Grade::AMinus),
            ]
        );
    }

    #[test]
    fn tlsa_records_of_indeterminate_dnssec_status_do_not_cap() {
        // The local resolver may just strip the DNSSEC records: that says nothing about the server.
        let findings = vec![finding(FindingId::DaneInsecure, Severity::Warn)];
        for (dnssec, grade) in [(DnssecStatus::Indeterminate, Grade::A), (DnssecStatus::Insecure, Grade::B)] {
            let mut report = Report::new("example.com".parse::<Target>().unwrap());
            report.endpoints = vec![checked("192.0.2.1:443", None, Vec::new())];
            report.findings.clone_from(&findings);
            report.dane = Some(Dane { dnssec: Some(dnssec), ..Dane::default() });
            apply(&mut report);
            assert_eq!(report.grade, Some(grade), "{dnssec:?}");
        }
    }
}

//! Certificate Transparency: the SCTs delivered with the leaf (see [`collect`], also offline: embedded, in a
//! stapled OCSP response, in the TLS extension requested by a separate raw handshake) and, online,
//! their logs according to the CT log list and Chrome's CT policy (see [`apply_log_list`]).

use std::collections::BTreeSet;

use rustls::pki_types::CertificateDer;
use time::{Duration, OffsetDateTime};
use tls_check_cert::{self as cert, SctError};
use tls_check_model::{
    CheckedEndpoint, Ct, CtLogState, Endpoint, Finding, FindingId, Report, Sct, SctSource, Severity,
    TrustStoreKind,
};
use tls_check_online::LogList;
use tls_check_probe::ExtensionScts;

/// Certificates valid for longer than this need 3 embedded SCTs instead of 2 (Chrome's CT policy).
const SHORT_LIFETIME: Duration = Duration::days(180);

/// The SCTs embedded in the leaf of `chain`, then those of the `stapled` OCSP response if it is valid (the
/// leaf's issuer must be among the certificates, as for the revocation check), then those of the TLS
/// `extension` if its handshake got the same leaf (otherwise, or if it failed, [`Ct::extension_detail`]
/// says so); `ct.malformed` (`WARN`) for an SCT list that cannot be parsed. The logs are not looked up yet
/// (see [`apply_log_list`]).
pub(crate) fn collect(
    chain: &[CertificateDer<'_>],
    stapled: Option<&[u8]>,
    extension: &Result<ExtensionScts, String>,
    now: OffsetDateTime,
) -> (Ct, Vec<Finding>) {
    let mut ct = Ct::default();
    let mut findings = Vec::new();
    let Some(leaf) = chain.first() else {
        return (ct, findings);
    };
    let mut scts = Vec::new();
    let mut add = |source: SctSource, list: Result<Vec<cert::Sct>, SctError>| match list {
        Ok(list) => scts.extend(list.into_iter().map(|sct| Sct {
            source,
            log_id: sct.log_id_base64(),
            timestamp: sct.timestamp,
            log: None,
        })),
        Err(e) => findings.push(
            Finding::new(FindingId::CtMalformed, Severity::Warn, "SCT list cannot be parsed")
                .with_detail(format!("{e} ({source}); its SCTs are not counted")),
        ),
    };
    add(SctSource::Embedded, cert::embedded_scts(leaf));
    let issuer = cert::find_issuer(chain).map(|i| &chain[i]);
    if let (Some(stapled), Some(issuer)) = (stapled, issuer)
        && let Ok(response) = cert::evaluate_ocsp(stapled, leaf, issuer, now)
    {
        add(SctSource::OcspStapled, response.scts);
    }
    match extension {
        Ok(extension) if extension.leaf.as_deref() == Some(leaf.as_ref()) => {
            if let Some(list) = &extension.sct_list {
                add(SctSource::TlsExtension, cert::tls_extension_scts(list));
            }
        }
        Ok(_) => {
            ct.extension_detail = Some(
                "TLS extension not counted (the separate handshake requesting it got another certificate)"
                    .to_owned(),
            );
        }
        Err(e) => ct.extension_detail = Some(format!("TLS extension not read ({e})")),
    }
    ct.scts = scts;
    (ct, findings)
}

/// Why the CT log list is not available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoLogList {
    Offline,
    /// The download failed (message).
    Failed(String),
}

/// Looks up the logs of every checked endpoint's SCTs in `list` and judges them:
///
/// - `ct.unknown_log` (`INFO`) per SCT from a log not in the list;
/// - for a leaf trusted by the Mozilla roots (publicly trusted): `ct.no_scts` (`INFO`) without SCTs,
///   `ct.policy_not_met` (`WARN`) if they do not satisfy Chrome's CT policy (sets [`Ct::policy_met`]).
///
/// Without a list, [`Ct::detail`] says why for endpoints with SCTs; a failed download is also
/// `ct.log_list_failed` (`INFO`) in the report's findings.
pub(crate) fn apply_log_list(report: &mut Report, list: Result<&LogList, &NoLogList>) {
    let checked = report.endpoints.iter_mut().filter_map(|endpoint| match endpoint {
        Endpoint::Checked(endpoint) => Some(endpoint),
        Endpoint::Failed(_) => None,
    });
    match list {
        Ok(list) => checked.for_each(|endpoint| judge(endpoint, list)),
        Err(reason) => {
            let detail = match reason {
                NoLogList::Offline => "log list not checked (--offline)".to_owned(),
                NoLogList::Failed(e) => format!("log list not checked ({e})"),
            };
            let mut relevant = false;
            for endpoint in checked {
                relevant |= !endpoint.ct.scts.is_empty() || publicly_trusted(endpoint);
                if !endpoint.ct.scts.is_empty() {
                    endpoint.ct.detail = Some(detail.clone());
                }
            }
            if let (NoLogList::Failed(e), true) = (reason, relevant) {
                report.findings.push(
                    Finding::new(
                        FindingId::CtLogListFailed,
                        Severity::Info,
                        "CT log list could not be downloaded",
                    )
                    .with_detail(format!("{e}; SCTs were not checked against the known CT logs")),
                );
            }
        }
    }
}

fn publicly_trusted(endpoint: &CheckedEndpoint) -> bool {
    endpoint.trust.iter().any(|result| result.store == TrustStoreKind::Mozilla && result.trusted)
}

fn judge(endpoint: &mut CheckedEndpoint, list: &LogList) {
    let mut counting = Vec::new();
    for sct in &mut endpoint.ct.scts {
        let Some(listed) = list.get(&sct.log_id) else {
            endpoint.findings.push(
                Finding::new(FindingId::CtUnknownLog, Severity::Info, "SCT from an unknown CT log")
                    .with_detail(format!(
                        "log id {} ({}) is not in the CT log list; the SCT does not count",
                        sct.log_id, sct.source
                    )),
            );
            continue;
        };
        sct.log = Some(listed.log.clone());
        let counts = match listed.log.state {
            CtLogState::Qualified | CtLogState::Usable | CtLogState::Readonly => true,
            // Only for SCTs embedded before the retirement.
            CtLogState::Retired => sct.source == SctSource::Embedded && sct.timestamp < listed.since,
            CtLogState::Pending | CtLogState::Rejected => false,
        };
        if counts {
            counting.push((sct.source, listed.log.operator.clone()));
        }
    }
    if !publicly_trusted(endpoint) {
        return;
    }
    if endpoint.ct.scts.is_empty() {
        endpoint.findings.push(
            Finding::new(FindingId::CtNoScts, Severity::Info, "No SCTs").with_detail(
                [
                    Some(
                        "neither embedded in the certificate nor delivered in a stapled OCSP response or the TLS \
                         extension; browsers enforcing Certificate Transparency reject publicly trusted \
                         certificates without SCTs",
                    ),
                    endpoint.ct.extension_detail.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; "),
            ),
        );
        return;
    }
    let lifetime = endpoint
        .chain
        .first()
        .and_then(|entry| entry.certificate())
        .map(|leaf| leaf.validity.not_after - leaf.validity.not_before);
    let required = if lifetime.is_some_and(|lifetime| lifetime <= SHORT_LIFETIME) { 2 } else { 3 };
    // Embedded SCTs count on their own; those delivered by the server (OCSP staple, TLS extension) together.
    let satisfied = |embedded: bool, required: usize| {
        let of_kind: Vec<_> =
            counting.iter().filter(|(source, _)| (*source == SctSource::Embedded) == embedded).collect();
        let operators: BTreeSet<_> = of_kind.iter().map(|(_, operator)| operator).collect();
        of_kind.len() >= required && operators.len() >= 2
    };
    let met = satisfied(true, required) || satisfied(false, 2);
    endpoint.ct.policy_met = Some(met);
    if !met {
        let operators: BTreeSet<_> = counting.iter().map(|(_, operator)| operator.as_str()).collect();
        let operators = if operators.is_empty() {
            String::new()
        } else {
            format!(" ({})", operators.into_iter().collect::<Vec<_>>().join(", "))
        };
        endpoint.findings.push(
            Finding::new(FindingId::CtPolicyNotMet, Severity::Warn, "SCTs do not satisfy the CT policy")
                .with_detail(format!(
                    "{} of {} SCTs are from logs that count, from {} operator(s){operators}; Chrome requires {required} \
                     embedded SCTs for this certificate's lifetime, or 2 delivered in a stapled OCSP response or \
                     the TLS extension, from at least 2 operators; browsers enforcing Certificate Transparency \
                     reject the certificate",
                    counting.len(),
                    endpoint.ct.scts.len(),
                    counting.iter().map(|(_, operator)| operator).collect::<BTreeSet<_>>().len(),
                )),
        );
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_model::{ChainEntry, CodePoint, Handshake, Revocation, Target, TrustResult};
    use tls_check_testkit::Pki;
    use tls_check_testkit::ct::{self as testct, Log, base64, log_list};
    use tls_check_testkit::ocsp::{Response, Status};

    use super::*;

    fn now() -> OffsetDateTime {
        datetime!(2026-12-04 12:00 UTC)
    }

    fn sct(id: u8) -> testct::Sct {
        testct::Sct::new([id; 32], datetime!(2026-06-01 00:00 UTC))
    }

    fn staple(pki: &Pki, list: Vec<u8>) -> Vec<u8> {
        let response =
            Response::new(Status::Good, datetime!(2026-12-04 00:00 UTC), datetime!(2026-12-11 00:00 UTC));
        pki.ocsp(&Response { sct_list: Some(list), ..response })
    }

    fn unread() -> Result<ExtensionScts, String> {
        Err("timed out".into())
    }

    /// The raw handshake got `leaf` with the TLS-encoded `list`.
    #[expect(clippy::unnecessary_wraps, reason = "the form `collect` takes")]
    fn extension(leaf: &CertificateDer<'_>, list: Option<Vec<u8>>) -> Result<ExtensionScts, String> {
        Ok(ExtensionScts { version: 0x0304, sct_list: list, leaf: Some(leaf.to_vec()) })
    }

    #[test]
    fn tls_extension_scts_are_collected_last_for_the_same_leaf() {
        let pki = Pki::with_scts(&["example.com"], &[sct(1)]);
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let stapled = staple(&pki, testct::sct_list(&[sct(2)]));
        let from_extension = extension(&pki.leaf, Some(testct::sct_list(&[sct(3), sct(4)])));
        let (ct, findings) = collect(&chain, Some(&stapled), &from_extension, now());
        assert_eq!(findings, []);
        let summary: Vec<_> = ct.scts.iter().map(|s| (s.source, s.log_id.clone())).collect();
        assert_eq!(
            summary,
            [
                (SctSource::Embedded, base64(&[1; 32])),
                (SctSource::OcspStapled, base64(&[2; 32])),
                (SctSource::TlsExtension, base64(&[3; 32])),
                (SctSource::TlsExtension, base64(&[4; 32])),
            ]
        );
        assert_eq!(ct.extension_detail, None);

        // read, but without the extension
        let (ct, _) = collect(&chain, None, &extension(&pki.leaf, None), now());
        assert_eq!((ct.scts.len(), ct.extension_detail), (1, None));
    }

    #[test]
    fn tls_extension_of_another_leaf_or_unread_is_explained() {
        let pki = Pki::new(&["example.com"]);
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let other = extension(&pki.intermediate, Some(testct::sct_list(&[sct(3)])));
        let (ct, findings) = collect(&chain, None, &other, now());
        assert_eq!((ct.scts.len(), findings.len()), (0, 0));
        assert_eq!(
            ct.extension_detail.as_deref(),
            Some("TLS extension not counted (the separate handshake requesting it got another certificate)")
        );
        let anonymous = Ok(ExtensionScts { version: 0x0303, sct_list: None, leaf: None });
        let (ct, _) = collect(&chain, None, &anonymous, now());
        assert!(ct.extension_detail.is_some());
        let (ct, _) = collect(&chain, None, &unread(), now());
        assert_eq!(ct.extension_detail.as_deref(), Some("TLS extension not read (timed out)"));
    }

    #[test]
    fn malformed_tls_extension_is_a_finding() {
        let pki = Pki::new(&["example.com"]);
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let (ct, findings) = collect(&chain, None, &extension(&pki.leaf, Some(vec![0, 9])), now());
        assert_eq!(ct.scts, []);
        assert_eq!(ids(&findings), ["ct.malformed"]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("malformed SCT list (TLS extension); its SCTs are not counted")
        );
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn embedded_then_stapled_scts_are_collected() {
        let pki = Pki::with_scts(&["example.com"], &[sct(1), sct(2)]);
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let stapled = staple(&pki, testct::sct_list(&[sct(3)]));
        let (ct, findings) = collect(&chain, Some(&stapled), &unread(), now());
        assert_eq!(findings, []);
        let summary: Vec<_> = ct.scts.iter().map(|s| (s.source, s.log_id.clone())).collect();
        assert_eq!(
            summary,
            [
                (SctSource::Embedded, base64(&[1; 32])),
                (SctSource::Embedded, base64(&[2; 32])),
                (SctSource::OcspStapled, base64(&[3; 32])),
            ]
        );
        assert_eq!(ct.scts[0].timestamp, datetime!(2026-06-01 00:00 UTC));
        assert_eq!((ct.policy_met, ct.detail.as_deref(), ct.scts[0].log.as_ref()), (None, None, None));
    }

    #[test]
    fn invalid_staples_and_staples_without_issuer_are_ignored() {
        let pki = Pki::new(&["example.com"]);
        let stapled = staple(&pki, testct::sct_list(&[sct(3)]));
        // issuer not sent
        let (ct, _) = collect(std::slice::from_ref(&pki.leaf), Some(&stapled), &unread(), now());
        assert_eq!(ct.scts, []);
        // expired response
        let (ct, _) = collect(
            &[pki.leaf.clone(), pki.intermediate.clone()],
            Some(&stapled),
            &unread(),
            datetime!(2027-01-01 0:00 UTC),
        );
        assert_eq!(ct.scts, []);
        let (ct, findings) = collect(&[], Some(&stapled), &unread(), now());
        assert_eq!((ct.scts.len(), findings.len()), (0, 0));
    }

    #[test]
    fn malformed_lists_are_findings() {
        let pki = Pki::with_sct_list(&["example.com"], &[0, 9]);
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let stapled = staple(&pki, vec![1]);
        let (ct, findings) = collect(&chain, Some(&stapled), &unread(), now());
        assert_eq!(ct.scts, []);
        assert_eq!(ids(&findings), ["ct.malformed", "ct.malformed"]);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("malformed SCT list (embedded); its SCTs are not counted")
        );
        assert_eq!(
            findings[1].detail.as_deref(),
            Some("malformed SCT list (stapled OCSP response); its SCTs are not counted")
        );
    }

    /// Logs 1–2 of Google, 3 of Sectigo (usable), 4 of Sectigo (retired 2026-03-01), 5 of Other (pending).
    fn list() -> LogList {
        let log = |description, id, state| Log {
            description,
            log_id: [id; 32],
            state,
            state_since: "2026-03-01T00:00:00Z",
            tiled: false,
        };
        let json = log_list(&[
            ("Google", &[log("Google 'A'", 1, "usable"), log("Google 'B'", 2, "qualified")]),
            ("Sectigo", &[log("Sectigo 'C'", 3, "usable"), log("Sectigo 'D'", 4, "retired")]),
            ("Other", &[log("Other 'E'", 5, "pending")]),
        ]);
        LogList::parse(&json).unwrap()
    }

    /// A report with one endpoint whose leaf (valid for `days`, trusted by Mozilla if `public`) came with
    /// `scts` (source, log id byte, timestamp).
    fn report(days: i64, public: bool, scts: &[(SctSource, u8, OffsetDateTime)]) -> Report {
        let pki = Pki::new(&["example.com"]);
        let mut chain = cert::parse_chain(std::slice::from_ref(&pki.leaf)).entries;
        if let ChainEntry::Parsed(leaf) = &mut chain[0] {
            leaf.validity.not_before = datetime!(2026-01-01 00:00 UTC);
            leaf.validity.not_after = leaf.validity.not_before + Duration::days(days);
        }
        let trust =
            vec![TrustResult { store: TrustStoreKind::Mozilla, trusted: public, anchor: None, error: None }];
        let scts = scts
            .iter()
            .map(|&(source, id, timestamp)| Sct { source, log_id: base64(&[id; 32]), timestamp, log: None })
            .collect();
        let mut report = Report::new("example.com".parse::<Target>().unwrap());
        report.endpoints.push(Endpoint::Checked(CheckedEndpoint {
            peer: "192.0.2.1:443".parse().unwrap(),
            connect_time: std::time::Duration::ZERO,
            handshake: Handshake {
                sni: None,
                version: CodePoint::new(0x0304, "TLSv1.3"),
                cipher_suite: CodePoint::new(0x1301, "TLS_AES_128_GCM_SHA256"),
                key_exchange_group: None,
                alpn: None,
                ocsp_stapled: false,
                client_auth: None,
                sct_count: None,
                handshake_time: std::time::Duration::ZERO,
            },
            chain,
            trust,
            aia_fetched: Vec::new(),
            revocation: Revocation::default(),
            ct: Ct { scts, ..Ct::default() },
            dane: None,
            scan: None,
            hsts: None,
            findings: Vec::new(),
        }));
        report
    }

    fn checked(report: &Report) -> &CheckedEndpoint {
        report.endpoints[0].checked().unwrap()
    }

    const EMBEDDED: SctSource = SctSource::Embedded;
    const STAPLED: SctSource = SctSource::OcspStapled;
    const EXTENSION: SctSource = SctSource::TlsExtension;
    const T: OffsetDateTime = datetime!(2026-01-01 00:00 UTC);

    fn judged(days: i64, public: bool, scts: &[(SctSource, u8, OffsetDateTime)]) -> Report {
        let mut report = report(days, public, scts);
        apply_log_list(&mut report, Ok(&list()));
        report
    }

    #[test]
    fn logs_are_looked_up_and_two_operators_satisfy_the_policy() {
        let report = judged(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 3, T)]);
        let endpoint = checked(&report);
        assert_eq!(ids(&endpoint.findings), Vec::<&str>::new());
        assert_eq!(endpoint.ct.policy_met, Some(true));
        let log = endpoint.ct.scts[1].log.as_ref().unwrap();
        assert_eq!(
            (log.description.as_str(), log.operator.as_str(), log.state),
            ("Sectigo 'C'", "Sectigo", CtLogState::Usable)
        );
        assert_eq!(endpoint.ct.detail, None);
    }

    #[test]
    fn long_lived_certificates_need_three_embedded_scts() {
        let report = judged(397, true, &[(EMBEDDED, 1, T), (EMBEDDED, 3, T)]);
        let endpoint = checked(&report);
        assert_eq!(endpoint.ct.policy_met, Some(false));
        assert_eq!(ids(&endpoint.findings), ["ct.policy_not_met"]);
        assert_eq!(endpoint.findings[0].severity, Severity::Warn);
        assert_eq!(
            endpoint.findings[0].detail.as_deref(),
            Some(
                "2 of 2 SCTs are from logs that count, from 2 operator(s) (Google, Sectigo); Chrome requires 3 \
                 embedded SCTs for this certificate's lifetime, or 2 delivered in a stapled OCSP response or the \
                 TLS extension, from at least 2 operators; browsers enforcing Certificate Transparency reject the \
                 certificate"
            )
        );
        let report = judged(397, true, &[(EMBEDDED, 1, T), (EMBEDDED, 2, T), (EMBEDDED, 3, T)]);
        assert_eq!(checked(&report).ct.policy_met, Some(true));
    }

    #[test]
    fn one_operator_is_not_enough() {
        let report = judged(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 2, T)]);
        assert_eq!(checked(&report).ct.policy_met, Some(false));
    }

    #[test]
    fn retired_logs_count_only_for_scts_embedded_before_the_retirement() {
        let before = datetime!(2026-02-01 00:00 UTC);
        let after = datetime!(2026-04-01 00:00 UTC);
        assert_eq!(
            checked(&judged(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 4, before)])).ct.policy_met,
            Some(true)
        );
        assert_eq!(
            checked(&judged(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 4, after)])).ct.policy_met,
            Some(false)
        );
        assert_eq!(
            checked(&judged(90, true, &[(STAPLED, 1, T), (STAPLED, 4, before)])).ct.policy_met,
            Some(false)
        );
    }

    #[test]
    fn stapled_scts_need_two_operators_whatever_the_lifetime() {
        assert_eq!(
            checked(&judged(397, true, &[(STAPLED, 1, T), (STAPLED, 3, T)])).ct.policy_met,
            Some(true)
        );
        // embedded and stapled do not add up
        assert_eq!(
            checked(&judged(90, true, &[(EMBEDDED, 1, T), (STAPLED, 3, T)])).ct.policy_met,
            Some(false)
        );
        // stapled and TLS extension do (both delivered by the server)
        assert_eq!(
            checked(&judged(397, true, &[(EXTENSION, 1, T), (EXTENSION, 3, T)])).ct.policy_met,
            Some(true)
        );
        assert_eq!(
            checked(&judged(397, true, &[(STAPLED, 1, T), (EXTENSION, 3, T)])).ct.policy_met,
            Some(true)
        );
        assert_eq!(
            checked(&judged(90, true, &[(EXTENSION, 1, T), (EXTENSION, 4, datetime!(2026-02-01 00:00 UTC))]))
                .ct
                .policy_met,
            Some(false)
        );
    }

    #[test]
    fn pending_and_unknown_logs_do_not_count() {
        let report = judged(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 5, T), (EMBEDDED, 9, T)]);
        let endpoint = checked(&report);
        assert_eq!(ids(&endpoint.findings), ["ct.unknown_log", "ct.policy_not_met"]);
        assert_eq!(endpoint.findings[0].severity, Severity::Info);
        assert_eq!(
            endpoint.findings[0].detail.as_deref(),
            Some(
                format!(
                    "log id {} (embedded) is not in the CT log list; the SCT does not count",
                    base64(&[9; 32])
                )
                .as_str()
            )
        );
        assert_eq!(endpoint.ct.scts[1].log.as_ref().unwrap().state, CtLogState::Pending);
        assert_eq!(endpoint.ct.scts[2].log, None);
        assert!(
            endpoint.findings[1]
                .detail
                .as_deref()
                .unwrap()
                .starts_with("1 of 3 SCTs are from logs that count, from 1 operator(s) (Google);")
        );
    }

    #[test]
    fn no_scts_is_reported_for_publicly_trusted_leaves_only() {
        let report = judged(90, true, &[]);
        let endpoint = checked(&report);
        assert_eq!(ids(&endpoint.findings), ["ct.no_scts"]);
        assert_eq!(endpoint.findings[0].severity, Severity::Info);
        assert_eq!(
            endpoint.findings[0].detail.as_deref(),
            Some(
                "neither embedded in the certificate nor delivered in a stapled OCSP response or the TLS \
                 extension; browsers enforcing Certificate Transparency reject publicly trusted certificates \
                 without SCTs"
            )
        );
        assert_eq!(endpoint.ct.policy_met, None);
        let mut report = self::report(90, true, &[]);
        if let Endpoint::Checked(endpoint) = &mut report.endpoints[0] {
            endpoint.ct.extension_detail = Some("TLS extension not read (timed out)".into());
        }
        apply_log_list(&mut report, Ok(&list()));
        assert!(
            checked(&report).findings[0]
                .detail
                .as_deref()
                .unwrap()
                .ends_with("without SCTs; TLS extension not read (timed out)")
        );
        assert_eq!(ids(&checked(&judged(90, false, &[])).findings), Vec::<&str>::new());
    }

    #[test]
    fn private_leaves_are_not_judged_by_the_policy() {
        let report = judged(90, false, &[(EMBEDDED, 1, T), (EMBEDDED, 9, T)]);
        let endpoint = checked(&report);
        assert_eq!(ids(&endpoint.findings), ["ct.unknown_log"]);
        assert_eq!(endpoint.ct.policy_met, None);
        assert!(endpoint.ct.scts[0].log.is_some());
    }

    #[test]
    fn offline_the_detail_says_why_the_logs_are_unknown() {
        let mut report = report(90, true, &[(EMBEDDED, 1, T)]);
        apply_log_list(&mut report, Err(&NoLogList::Offline));
        let endpoint = checked(&report);
        assert_eq!(endpoint.ct.detail.as_deref(), Some("log list not checked (--offline)"));
        assert_eq!((endpoint.findings.len(), report.findings.len()), (0, 0));

        let mut report = self::report(90, true, &[]);
        apply_log_list(&mut report, Err(&NoLogList::Offline));
        assert_eq!(checked(&report).ct.detail, None);
    }

    #[test]
    fn failed_download_is_a_report_finding_if_there_was_anything_to_check() {
        let failed = NoLogList::Failed("HTTP status 503".into());
        let mut report = report(90, false, &[(EMBEDDED, 1, T)]);
        apply_log_list(&mut report, Err(&failed));
        assert_eq!(checked(&report).ct.detail.as_deref(), Some("log list not checked (HTTP status 503)"));
        assert_eq!(ids(&report.findings), ["ct.log_list_failed"]);
        assert_eq!(report.findings[0].severity, Severity::Info);
        assert_eq!(
            report.findings[0].detail.as_deref(),
            Some("HTTP status 503; SCTs were not checked against the known CT logs")
        );

        let mut report = self::report(90, true, &[]);
        apply_log_list(&mut report, Err(&failed));
        assert_eq!(ids(&report.findings), ["ct.log_list_failed"]);

        let mut report = self::report(90, false, &[]);
        apply_log_list(&mut report, Err(&failed));
        assert_eq!(report.findings, []);
    }

    #[test]
    fn unparseable_leaf_needs_three_scts() {
        let mut report = report(90, true, &[(EMBEDDED, 1, T), (EMBEDDED, 3, T)]);
        if let Endpoint::Checked(endpoint) = &mut report.endpoints[0] {
            endpoint.chain.clear();
        }
        apply_log_list(&mut report, Ok(&list()));
        assert_eq!(checked(&report).ct.policy_met, Some(false));
    }
}

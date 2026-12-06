//! DANE (RFC 6698, RFC 7671), online only: the TLSA records of the target's service (see [`lookup`], run
//! concurrently with the handshake, DNSSEC-validated locally) matched against each checked endpoint's chain as
//! sent (see [`apply`]).

use rustls::pki_types::CertificateDer;
use tls_check_model::{
    Dane, DaneMatch, DnssecStatus, Endpoint, Finding, FindingId, Host, Report, Severity, Target,
};
use tls_check_online::{TlsaAnswer, TlsaLookup};

use crate::Options;
use crate::progress::{Phase, Reporter};

/// The run-level TLSA lookup.
#[derive(Debug)]
pub(crate) enum Lookup {
    /// IP target: there is no name to look up.
    NotApplicable,
    Offline {
        name: String,
    },
    /// The records could not be looked up (message).
    Failed {
        name: String,
        error: String,
    },
    Found {
        name: String,
        answer: TlsaAnswer,
    },
}

/// Looks up the TLSA records of the target's service (online only).
pub(crate) async fn lookup(target: &Target, options: &Options) -> Lookup {
    let Host::Name(host) = &target.host else {
        return Lookup::NotApplicable;
    };
    let name = tls_check_online::tlsa_name(host, target.port);
    let Ok(third_party) = options.policy.third_party() else {
        return Lookup::Offline { name };
    };
    let _phase = Reporter::new(options.progress.as_ref(), None).phase(Phase::Dane);
    let dns = match third_party.dns(options.timeout) {
        Ok(dns) => dns,
        Err(e) => return Lookup::Failed { name, error: e.to_string() },
    };
    match dns.tlsa(&name).await {
        Ok(answer) => Lookup::Found { name, answer },
        Err(e) => Lookup::Failed { name, error: e.to_string() },
    }
}

/// Records the lookup in [`Report::dane`] and matches every checked endpoint's chain (`chains`, DER as sent,
/// by endpoint index; `None` for failed endpoints) against the usable records:
///
/// - `dane.mismatch` (endpoint; `CRIT` with DNSSEC-secure records, else `WARN`) if no usable record matches;
/// - `dane.insecure` (`WARN`) if the records are not DNSSEC-secure (DANE clients ignore them);
/// - `dane.bogus` (`CRIT`) if DNSSEC validation failed (no matching then);
/// - `dane.unusable` (`INFO`) if there are records, but none is usable;
/// - `dane.lookup_failed` (`INFO`) if the records could not be looked up.
///
/// Without records, DANE does not apply: no findings.
pub(crate) fn apply(report: &mut Report, lookup: Lookup, chains: &[Option<Vec<CertificateDer<'static>>>]) {
    let dane = match lookup {
        Lookup::NotApplicable => return,
        Lookup::Offline { name } => {
            Dane { name, detail: Some("not looked up (--offline)".into()), ..Dane::default() }
        }
        Lookup::Failed { name, error } => {
            report.findings.push(
                Finding::new(
                    FindingId::DaneLookupFailed,
                    Severity::Info,
                    "TLSA records could not be looked up",
                )
                .with_detail(format!("{name}: {error}; the chain was not checked against DANE records")),
            );
            Dane { name, detail: Some(format!("lookup failed ({error})")), ..Dane::default() }
        }
        Lookup::Found { name, answer: TlsaAnswer { records, dnssec } } => {
            let mut dane = Dane { name, dnssec: Some(dnssec), records, detail: None };
            judge(&mut dane, report, chains);
            dane
        }
    };
    report.dane = Some(dane);
}

fn judge(dane: &mut Dane, report: &mut Report, chains: &[Option<Vec<CertificateDer<'static>>>]) {
    let name = dane.name.clone();
    let dnssec = dane.dnssec.unwrap_or(DnssecStatus::Indeterminate);
    if dnssec == DnssecStatus::Bogus {
        dane.detail = Some("DNSSEC validation failed".into());
        report.findings.push(
            Finding::new(
                FindingId::DaneBogus,
                Severity::Crit,
                "DNSSEC validation of the TLSA records failed",
            )
            .with_detail(format!(
                "The answer for {name} is signed, but its DNSSEC signatures do not validate; validating \
                     resolvers answer SERVFAIL, so DANE clients cannot connect (mail is deferred)"
            )),
        );
        return;
    }
    if dane.records.is_empty() {
        return;
    }
    let usable: Vec<_> = dane.records.iter().filter(|r| tls_check_cert::tlsa_usable(r)).collect();
    if usable.is_empty() {
        dane.detail = Some("no usable records".into());
        report.findings.push(
            Finding::new(FindingId::DaneUnusable, Severity::Info, "No usable TLSA records").with_detail(
                format!(
                    "None of the TLSA records at {name} has a known certificate usage, selector and matching \
                     type with well-formed data, so DANE clients ignore them"
                ),
            ),
        );
        return;
    }
    let secure = dnssec == DnssecStatus::Secure;
    if !secure {
        let why = if dnssec == DnssecStatus::Insecure {
            "the zone is not DNSSEC-signed".to_owned()
        } else {
            "their DNSSEC status could not be determined (the system resolver may not pass DNSSEC records)"
                .to_owned()
        };
        report.findings.push(
            Finding::new(FindingId::DaneInsecure, Severity::Warn, "TLSA records are not DNSSEC-secure")
                .with_detail(format!(
                    "The TLSA records at {name} are not validated: {why}; DANE clients ignore them"
                )),
        );
    }
    for (endpoint, chain) in report.endpoints.iter_mut().zip(chains) {
        let (Endpoint::Checked(endpoint), Some(chain)) = (endpoint, chain) else {
            continue;
        };
        let pkix_valid = endpoint.trust.iter().any(|t| t.trusted);
        let record = usable.iter().find(|r| tls_check_cert::tlsa_matches(r, chain, pkix_valid));
        endpoint.dane = Some(DaneMatch { matched: record.is_some(), record: record.map(|r| (*r).clone()) });
        if record.is_none() {
            let severity = if secure { Severity::Crit } else { Severity::Warn };
            let records: Vec<_> = usable.iter().map(ToString::to_string).collect();
            endpoint.findings.push(
                Finding::new(
                    FindingId::DaneMismatch,
                    severity,
                    "Certificate chain does not match the TLSA records",
                )
                .with_detail(format!(
                    "No usable TLSA record at {name} matches the chain of {}: {}; DANE clients refuse the \
                         connection",
                    endpoint.peer,
                    records.join(", ")
                )),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use aws_lc_rs::digest;
    use tls_check_cert as cert;
    use tls_check_model::{
        CheckedEndpoint, CodePoint, Ct, ErrorInfo, ErrorKind, FailedEndpoint, Handshake, Revocation,
        TlsaRecord, TrustResult, TrustStoreKind,
    };
    use tls_check_testkit::Pki;

    use super::*;

    const NAME: &str = "_443._tcp.www.example.com";

    fn tlsa(usage: u8, cert: &[u8]) -> TlsaRecord {
        let data = digest::digest(&digest::SHA256, cert).as_ref().iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        TlsaRecord { usage, selector: 0, matching_type: 1, data }
    }

    fn found(records: Vec<TlsaRecord>, dnssec: DnssecStatus) -> Lookup {
        Lookup::Found { name: NAME.into(), answer: TlsaAnswer { records, dnssec } }
    }

    fn checked(pki: &Pki, i: usize, trusted: bool) -> Endpoint {
        Endpoint::Checked(CheckedEndpoint {
            peer: format!("192.0.2.{}:443", i + 1).parse().unwrap(),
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
            chain: cert::parse_chain(&[pki.leaf.clone(), pki.intermediate.clone()]).entries,
            trust: vec![TrustResult { store: TrustStoreKind::Mozilla, trusted, anchor: None, error: None }],
            aia_fetched: Vec::new(),
            revocation: Revocation::default(),
            ct: Ct::default(),
            dane: None,
            scan: None,
            hsts: None,
            findings: Vec::new(),
        })
    }

    /// One checked endpoint per PKI (trusted or not), then `failed` failed ones.
    fn applied(pkis: &[(&Pki, bool)], failed: usize, lookup: Lookup) -> Report {
        let mut report = Report::new("www.example.com".parse::<Target>().unwrap());
        let mut chains = Vec::new();
        for (i, (pki, trusted)) in pkis.iter().enumerate() {
            report.endpoints.push(checked(pki, i, *trusted));
            chains.push(Some(vec![pki.leaf.clone(), pki.intermediate.clone()]));
        }
        for i in 0..failed {
            report.endpoints.push(Endpoint::Failed(FailedEndpoint {
                peer: format!("198.51.100.{}:443", i + 1).parse().unwrap(),
                error: ErrorInfo { kind: ErrorKind::Connect, message: "refused".into() },
                scan: None,
            }));
            chains.push(None);
        }
        apply(&mut report, lookup, &chains);
        report
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn endpoint(report: &Report, i: usize) -> &CheckedEndpoint {
        report.endpoints[i].checked().unwrap()
    }

    #[test]
    fn matching_records_have_no_findings() {
        let pki = Pki::new(&["www.example.com"]);
        let records = vec![tlsa(3, &Pki::new(&["x"]).leaf), tlsa(3, &pki.leaf)];
        let report = applied(&[(&pki, false)], 1, found(records.clone(), DnssecStatus::Secure));
        assert_eq!(ids(&report.findings), Vec::<&str>::new());
        assert_eq!(ids(&endpoint(&report, 0).findings), Vec::<&str>::new());
        assert_eq!(
            endpoint(&report, 0).dane,
            Some(DaneMatch { matched: true, record: Some(records[1].clone()) })
        );
        assert_eq!(
            report.dane,
            Some(Dane { name: NAME.into(), dnssec: Some(DnssecStatus::Secure), records, detail: None })
        );
    }

    #[test]
    fn secure_mismatch_is_critical_per_endpoint() {
        let (good, bad) = (Pki::new(&["www.example.com"]), Pki::new(&["www.example.com"]));
        let report = applied(
            &[(&good, true), (&bad, true)],
            0,
            found(vec![tlsa(2, &good.intermediate)], DnssecStatus::Secure),
        );
        assert_eq!(ids(&report.findings), Vec::<&str>::new());
        assert!(endpoint(&report, 0).dane.as_ref().unwrap().matched);
        assert_eq!(endpoint(&report, 1).dane, Some(DaneMatch { matched: false, record: None }));
        let finding = &endpoint(&report, 1).findings[0];
        assert_eq!(
            (finding.id, finding.severity, finding.title.as_str()),
            (FindingId::DaneMismatch, Severity::Crit, "Certificate chain does not match the TLSA records")
        );
        assert_eq!(
            finding.detail.as_deref().unwrap(),
            format!(
                "No usable TLSA record at {NAME} matches the chain of 192.0.2.2:443: {}; DANE clients refuse the \
                 connection",
                tlsa(2, &good.intermediate)
            )
        );
    }

    #[test]
    fn pkix_usages_need_a_trusted_chain() {
        let pki = Pki::new(&["www.example.com"]);
        let records = vec![tlsa(1, &pki.leaf)];
        let trusted = applied(&[(&pki, true)], 0, found(records.clone(), DnssecStatus::Secure));
        assert!(endpoint(&trusted, 0).dane.as_ref().unwrap().matched);
        let untrusted = applied(&[(&pki, false)], 0, found(records, DnssecStatus::Secure));
        assert_eq!(ids(&endpoint(&untrusted, 0).findings), ["dane.mismatch"]);
    }

    #[test]
    fn insecure_records_are_a_warning_and_so_is_their_mismatch() {
        let (pki, other) = (Pki::new(&["www.example.com"]), Pki::new(&["www.example.com"]));
        for (dnssec, why) in [
            (DnssecStatus::Insecure, "the zone is not DNSSEC-signed"),
            (
                DnssecStatus::Indeterminate,
                "their DNSSEC status could not be determined (the system resolver may not pass DNSSEC records)",
            ),
        ] {
            let report =
                applied(&[(&pki, false), (&other, false)], 0, found(vec![tlsa(3, &pki.leaf)], dnssec));
            assert_eq!(ids(&report.findings), ["dane.insecure"]);
            let finding = &report.findings[0];
            assert_eq!(
                (finding.severity, finding.title.as_str()),
                (Severity::Warn, "TLSA records are not DNSSEC-secure")
            );
            assert_eq!(
                finding.detail.as_deref().unwrap(),
                format!("The TLSA records at {NAME} are not validated: {why}; DANE clients ignore them")
            );
            assert!(endpoint(&report, 0).dane.as_ref().unwrap().matched);
            let mismatch = &endpoint(&report, 1).findings;
            assert_eq!((ids(mismatch), mismatch[0].severity), (vec!["dane.mismatch"], Severity::Warn));
        }
    }

    #[test]
    fn bogus_answer_is_critical_without_matching() {
        let pki = Pki::new(&["www.example.com"]);
        for records in [Vec::new(), vec![tlsa(3, &pki.leaf)]] {
            let report = applied(&[(&pki, true)], 0, found(records, DnssecStatus::Bogus));
            assert_eq!(ids(&report.findings), ["dane.bogus"]);
            assert_eq!(report.findings[0].severity, Severity::Crit);
            assert_eq!(endpoint(&report, 0).dane, None);
            assert_eq!(report.dane.as_ref().unwrap().detail.as_deref(), Some("DNSSEC validation failed"));
        }
    }

    #[test]
    fn without_records_dane_does_not_apply() {
        let pki = Pki::new(&["www.example.com"]);
        for dnssec in [DnssecStatus::Secure, DnssecStatus::Insecure, DnssecStatus::Indeterminate] {
            let report = applied(&[(&pki, true)], 0, found(Vec::new(), dnssec));
            assert_eq!(ids(&report.findings), Vec::<&str>::new());
            assert_eq!((endpoint(&report, 0).dane.as_ref(), endpoint(&report, 0).findings.len()), (None, 0));
            assert_eq!(report.dane.as_ref().unwrap().dnssec, Some(dnssec));
        }
    }

    #[test]
    fn only_unusable_records_are_info() {
        let pki = Pki::new(&["www.example.com"]);
        let unusable = TlsaRecord { usage: 4, ..tlsa(3, &pki.leaf) };
        let report = applied(&[(&pki, true)], 0, found(vec![unusable], DnssecStatus::Insecure));
        assert_eq!(ids(&report.findings), ["dane.unusable"]);
        assert_eq!(report.findings[0].severity, Severity::Info);
        assert_eq!(endpoint(&report, 0).dane, None);
        assert_eq!(report.dane.as_ref().unwrap().detail.as_deref(), Some("no usable records"));
        // Unusable records next to usable ones are ignored.
        let mixed = vec![TlsaRecord { usage: 4, ..tlsa(3, &pki.leaf) }, tlsa(3, &pki.intermediate)];
        let report = applied(&[(&pki, true)], 0, found(mixed, DnssecStatus::Secure));
        let detail = endpoint(&report, 0).findings[0].detail.clone().unwrap();
        assert!(!detail.contains("4 0 1"), "{detail}");
    }

    #[test]
    fn offline_failed_and_ip_targets() {
        let pki = Pki::new(&["www.example.com"]);
        let offline = applied(&[(&pki, true)], 0, Lookup::Offline { name: NAME.into() });
        assert_eq!(
            offline.dane,
            Some(Dane {
                name: NAME.into(),
                detail: Some("not looked up (--offline)".into()),
                ..Dane::default()
            })
        );
        assert_eq!(offline.findings.len(), 0);

        let failed =
            applied(&[(&pki, true)], 0, Lookup::Failed { name: NAME.into(), error: "timed out".into() });
        assert_eq!(ids(&failed.findings), ["dane.lookup_failed"]);
        assert_eq!(failed.findings[0].severity, Severity::Info);
        assert_eq!(
            failed.findings[0].detail.as_deref(),
            Some("_443._tcp.www.example.com: timed out; the chain was not checked against DANE records")
        );
        assert_eq!(failed.dane.unwrap().detail.as_deref(), Some("lookup failed (timed out)"));

        let ip = applied(&[(&pki, true)], 0, Lookup::NotApplicable);
        assert_eq!(ip.dane, None);
    }

    #[tokio::test]
    async fn lookup_needs_a_name_and_online() {
        let options = crate::tests::options();
        let ip: Target = "192.0.2.1:443".parse().unwrap();
        assert!(matches!(lookup(&ip, &options).await, Lookup::NotApplicable));
        let name: Target = "Mail.Example.com:25".parse().unwrap();
        // The engine's test options are offline.
        match lookup(&name, &options).await {
            Lookup::Offline { name } => assert_eq!(name, "_25._tcp.mail.example.com"),
            other => panic!("{other:?}"),
        }
    }
}

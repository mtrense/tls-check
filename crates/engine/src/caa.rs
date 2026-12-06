//! CAA (RFC 8659), host-level and online only: the target's relevant CAA records (see [`lookup`], run
//! concurrently with the handshake) judged against the issuers of the publicly trusted leaf certificates
//! (see [`apply`]). Issuers are identified by the leaf's authority key identifier in CCADB's list of CAA
//! identifiers, downloaded only if the records restrict issuance.

use tls_check_model::{
    AltName, Caa, CaaIssuer, CaaRecord, Certificate, CheckedEndpoint, Finding, FindingId, Host, Report,
    Severity, Target, TrustStoreKind,
};
use tls_check_online::{CaaIdentifiers, CaaIdentifiersClient, RelevantSet};

use crate::Options;
use crate::progress::{Phase, Reporter};

/// Property tags CAs understand (RFC 8659, RFC 8657, RFC 9495, BIMI); a critical record with any other
/// tag forbids issuance.
const KNOWN_TAGS: &[&str] =
    &["issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"];

/// The run-level CAA lookup.
#[derive(Debug)]
pub(crate) enum Lookup {
    /// IP target: CAA does not apply.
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
        /// `None`: no CAA records.
        set: Option<RelevantSet>,
        /// Fetched only if the records restrict issuance (`issue`/`issuewild`); `Err` = download failed.
        identifiers: Option<Result<CaaIdentifiers, String>>,
    },
}

/// Looks up the relevant CAA records of the target host and, if they restrict issuance, CCADB's CAA
/// identifiers (online only).
pub(crate) async fn lookup(target: &Target, options: &Options) -> Lookup {
    let Host::Name(name) = &target.host else {
        return Lookup::NotApplicable;
    };
    let name = name.clone();
    let Ok(third_party) = options.policy.third_party() else {
        return Lookup::Offline { name };
    };
    let _phase = Reporter::new(options.progress.as_ref(), None).phase(Phase::Caa);
    let dns = match third_party.dns(options.timeout) {
        Ok(dns) => dns,
        Err(e) => return Lookup::Failed { name, error: e.to_string() },
    };
    let set = match tls_check_online::relevant_records(&dns, &name).await {
        Ok(set) => set,
        Err(e) => return Lookup::Failed { name, error: e.to_string() },
    };
    let identifiers = if set.as_ref().is_some_and(|set| restricts(&set.records)) {
        let fetched = match CaaIdentifiersClient::new(third_party, options.timeout) {
            Ok(client) => client.fetch().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        Some(fetched)
    } else {
        None
    };
    Lookup::Found { name, set, identifiers }
}

/// Whether issuer identities are needed to judge `records`.
fn restricts(records: &[CaaRecord]) -> bool {
    records.iter().any(|r| is_tag(r, "issue") || is_tag(r, "issuewild"))
}

fn is_tag(record: &CaaRecord, tag: &str) -> bool {
    record.tag.eq_ignore_ascii_case(tag)
}

/// Records the lookup in [`Report::caa`] and judges every distinct issuer of the publicly trusted leaves:
///
/// - `caa.not_permitted` (`WARN`) if the records do not permit it (`issuewild` for a leaf covering the target
///   only with a wildcard name, if there are such records, else `issue`; a critical unknown tag forbids all);
/// - `caa.unknown_issuer` (`INFO`) if it is not in CCADB's CAA identifiers;
/// - `caa.identifiers_failed` (`INFO`) if those could not be downloaded;
/// - `caa.lookup_failed` (`INFO`) if the records could not be looked up.
///
/// Findings go into the report's own findings (CAA is host-level).
pub(crate) fn apply(report: &mut Report, lookup: Lookup) {
    let caa = match lookup {
        Lookup::NotApplicable => return,
        Lookup::Offline { name } => {
            Caa { name, detail: Some("not looked up (--offline)".into()), ..Caa::default() }
        }
        Lookup::Failed { name, error } => {
            report.findings.push(
                Finding::new(
                    FindingId::CaaLookupFailed,
                    Severity::Info,
                    "CAA records could not be looked up",
                )
                .with_detail(format!("{error}; the certificate's issuer was not checked against them")),
            );
            Caa { name, detail: Some(format!("lookup failed ({error})")), ..Caa::default() }
        }
        Lookup::Found { name, set: None, .. } => Caa { name, ..Caa::default() },
        Lookup::Found { name, set: Some(set), identifiers } => {
            let mut caa = Caa { name, owner: Some(set.owner), records: set.records, ..Caa::default() };
            judge(&mut caa, report, identifiers.as_ref());
            caa
        }
    };
    report.caa = Some(caa);
}

fn judge(caa: &mut Caa, report: &mut Report, identifiers: Option<&Result<CaaIdentifiers, String>>) {
    let owner = caa.owner.clone().unwrap_or_default();
    let host = match &report.target.host {
        Host::Name(name) => name.clone(),
        Host::Ip(_) => return,
    };
    let leaves =
        report.endpoints.iter().filter_map(|e| e.checked()).filter(|e| publicly_trusted(e)).filter_map(leaf);
    let mut findings = Vec::new();
    let mut identifiers_failed = None;
    for leaf in leaves {
        let wildcard = only_wildcard(leaf, &host);
        if caa
            .issuers
            .iter()
            .any(|i| i.key_id == leaf.authority_key_id && i.issuer == leaf.issuer && i.wildcard == wildcard)
        {
            continue;
        }
        let mut issuer = CaaIssuer {
            issuer: leaf.issuer.clone(),
            key_id: leaf.authority_key_id.clone(),
            wildcard,
            domains: Vec::new(),
            permitted: None,
            permitted_by: None,
        };
        let applicable = applicable(&caa.records, wildcard);
        if let Some(critical) =
            caa.records.iter().find(|r| r.critical && !KNOWN_TAGS.iter().any(|t| is_tag(r, t)))
        {
            issuer.permitted = Some(false);
            findings.push(not_permitted(
                &issuer,
                format!(
                    "the CAA records at {owner} contain a critical property CAs do not understand ({critical}), \
                     so no CA may issue"
                ),
            ));
        } else if applicable.is_empty() {
            issuer.permitted = Some(true);
        } else {
            match identifiers {
                Some(Ok(identifiers)) => match issuer.key_id.as_deref().and_then(|id| identifiers.get(id)) {
                    Some(domains) => {
                        issuer.domains = domains.to_vec();
                        issuer.permitted_by = applicable
                            .iter()
                            .filter_map(|r| issuer_domain(&r.value))
                            .find(|d| issuer.domains.contains(d));
                        let permitted = issuer.permitted_by.is_some();
                        issuer.permitted = Some(permitted);
                        if !permitted {
                            let disclosed = if domains.is_empty() {
                                "no CAA domains disclosed to CCADB".to_owned()
                            } else {
                                format!("CAA domains {}", domains.join(", "))
                            };
                            let records: Vec<_> = applicable.iter().map(ToString::to_string).collect();
                            findings.push(not_permitted(
                                &issuer,
                                format!(
                                    "{} ({disclosed}) is not permitted by the CAA records at {owner}: {}; CAs check \
                                     CAA at issuance, so the records may have changed since, but renewing with this \
                                     CA would fail",
                                    issuer.issuer,
                                    records.join(", ")
                                ),
                            ));
                        }
                    }
                    None => findings.push(
                        Finding::new(FindingId::CaaUnknownIssuer, Severity::Info, "Certificate issuer has no known CAA identity")
                            .with_detail(format!(
                                "{} (key id {}) is not in CCADB's CAA identifiers; it was not checked against the CAA \
                                 records at {owner}",
                                issuer.issuer,
                                issuer.key_id.as_deref().unwrap_or("none")
                            )),
                    ),
                },
                Some(Err(e)) => identifiers_failed = Some(e.clone()),
                // Not fetched although the records restrict issuance: cannot happen with `lookup`.
                None => {}
            }
        }
        caa.issuers.push(issuer);
    }
    if let Some(e) = identifiers_failed {
        caa.detail = Some(format!("issuer not checked (CAA identifiers: {e})"));
        findings.push(
            Finding::new(
                FindingId::CaaIdentifiersFailed,
                Severity::Info,
                "CCADB's CAA identifiers could not be downloaded",
            )
            .with_detail(format!(
                "{e}; the certificate's issuer was not checked against the CAA records at {owner}"
            )),
        );
    }
    report.findings.extend(findings);
}

fn not_permitted(issuer: &CaaIssuer, detail: String) -> Finding {
    let title = if issuer.wildcard {
        "CAA records do not permit the certificate's issuer (wildcard)"
    } else {
        "CAA records do not permit the certificate's issuer"
    };
    Finding::new(FindingId::CaaNotPermitted, Severity::Warn, title).with_detail(detail)
}

/// The records deciding about a leaf: `issuewild` ones for a wildcard leaf if there are any, else `issue`.
fn applicable(records: &[CaaRecord], wildcard: bool) -> Vec<&CaaRecord> {
    let of = |tag| records.iter().filter(|r| is_tag(r, tag)).collect::<Vec<_>>();
    let wild = of("issuewild");
    if wildcard && !wild.is_empty() { wild } else { of("issue") }
}

/// The issuer domain name of an `issue`/`issuewild` value (`letsencrypt.org; accounturi=…`), lowercase;
/// `None` if empty (`;`, no CA may issue).
fn issuer_domain(value: &str) -> Option<String> {
    let domain = value.split(';').next().unwrap_or_default().trim().trim_end_matches('.');
    (!domain.is_empty()).then(|| domain.to_ascii_lowercase())
}

fn publicly_trusted(endpoint: &CheckedEndpoint) -> bool {
    endpoint.trust.iter().any(|result| result.store == TrustStoreKind::Mozilla && result.trusted)
}

fn leaf(endpoint: &CheckedEndpoint) -> Option<&Certificate> {
    endpoint.chain.first().and_then(|entry| entry.certificate())
}

/// The leaf names `host` only with a wildcard (`*.example.com`), not exactly.
fn only_wildcard(leaf: &Certificate, host: &str) -> bool {
    let dns = || {
        leaf.subject_alt_names.iter().filter_map(|san| match san {
            AltName::Dns(name) => Some(name.trim_end_matches('.').to_ascii_lowercase()),
            _ => None,
        })
    };
    let parent = host.split_once('.').map_or("", |(_, parent)| parent);
    !dns().any(|name| name == host) && dns().any(|name| name.strip_prefix("*.") == Some(parent))
}

#[cfg(test)]
mod tests {
    use tls_check_cert as cert;
    use tls_check_model::{ChainEntry, CodePoint, Ct, Endpoint, Handshake, Revocation, TrustResult};
    use tls_check_testkit::Pki;

    use super::*;

    /// CCADB rows: key 01 → letsencrypt.org; 02 → sectigo.com, comodoca.com; 03 → nothing disclosed.
    fn identifiers() -> CaaIdentifiers {
        let csv = "Subject Key Identifier (Hex),Recognized CAA Domains\n01,letsencrypt.org\n02,\"sectigo.com, comodoca.com\"\n03,\n";
        CaaIdentifiers::parse(csv.as_bytes()).unwrap()
    }

    fn record(critical: bool, tag: &str, value: &str) -> CaaRecord {
        CaaRecord { critical, tag: tag.into(), value: value.into() }
    }

    fn issue(value: &str) -> CaaRecord {
        record(false, "issue", value)
    }

    fn found(records: Vec<CaaRecord>) -> Lookup {
        Lookup::Found {
            name: "www.example.com".into(),
            set: Some(RelevantSet { owner: "example.com".into(), records }),
            identifiers: Some(Ok(identifiers())),
        }
    }

    /// One endpoint per leaf: (issuer key id, DNS SANs, trusted by Mozilla).
    fn report(leaves: &[(Option<&str>, &[&str], bool)]) -> Report {
        let pki = Pki::new(&["www.example.com"]);
        let mut report = Report::new("www.example.com".parse::<Target>().unwrap());
        for (i, &(key_id, names, public)) in leaves.iter().enumerate() {
            let mut chain = cert::parse_chain(std::slice::from_ref(&pki.leaf)).entries;
            if let ChainEntry::Parsed(leaf) = &mut chain[0] {
                leaf.issuer = format!("CN=CA {}", key_id.unwrap_or("none"));
                leaf.authority_key_id = key_id.map(str::to_owned);
                leaf.subject_alt_names = names.iter().map(|n| AltName::Dns((*n).into())).collect();
            }
            report.endpoints.push(Endpoint::Checked(CheckedEndpoint {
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
                chain,
                trust: vec![TrustResult {
                    store: TrustStoreKind::Mozilla,
                    trusted: public,
                    anchor: None,
                    error: None,
                }],
                aia_fetched: Vec::new(),
                revocation: Revocation::default(),
                ct: Ct::default(),
                dane: None,
                scan: None,
                hsts: None,
                findings: Vec::new(),
            }));
        }
        report
    }

    const LEAF: &[&str] = &["www.example.com"];
    const WILDCARD: &[&str] = &["*.example.com"];

    fn applied(leaves: &[(Option<&str>, &[&str], bool)], lookup: Lookup) -> Report {
        let mut report = report(leaves);
        apply(&mut report, lookup);
        report
    }

    fn ids(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn caa(report: &Report) -> &Caa {
        report.caa.as_ref().unwrap()
    }

    fn permitted(report: &Report) -> Vec<Option<bool>> {
        caa(report).issuers.iter().map(|i| i.permitted).collect()
    }

    #[test]
    fn permitted_issuer() {
        let report =
            applied(&[(Some("01"), LEAF, true)], found(vec![issue("LetsEncrypt.org."), issue("pki.goog")]));
        assert_eq!(ids(&report), Vec::<&str>::new());
        let caa = caa(&report);
        assert_eq!(
            (caa.name.as_str(), caa.owner.as_deref(), caa.records.len()),
            ("www.example.com", Some("example.com"), 2)
        );
        assert_eq!(
            caa.issuers,
            [CaaIssuer {
                issuer: "CN=CA 01".into(),
                key_id: Some("01".into()),
                wildcard: false,
                domains: vec!["letsencrypt.org".into()],
                permitted: Some(true),
                permitted_by: Some("letsencrypt.org".into()),
            }]
        );
        assert_eq!(caa.detail, None);
    }

    #[test]
    fn parameters_are_ignored_and_any_alias_matches() {
        let report =
            applied(&[(Some("02"), LEAF, true)], found(vec![issue("comodoca.com; accounturi=https://x/1")]));
        assert_eq!((ids(&report), permitted(&report)), (Vec::<&str>::new(), vec![Some(true)]));
    }

    #[test]
    fn issuer_not_permitted() {
        let report = applied(
            &[(Some("02"), LEAF, true)],
            found(vec![issue("letsencrypt.org"), record(false, "iodef", "mailto:x@example.com")]),
        );
        assert_eq!(ids(&report), ["caa.not_permitted"]);
        assert_eq!(permitted(&report), [Some(false)]);
        let finding = &report.findings[0];
        assert_eq!(
            (finding.severity, finding.title.as_str()),
            (Severity::Warn, "CAA records do not permit the certificate's issuer")
        );
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "CN=CA 02 (CAA domains sectigo.com, comodoca.com) is not permitted by the CAA records at example.com: \
                 0 issue \"letsencrypt.org\"; CAs check CAA at issuance, so the records may have changed since, but \
                 renewing with this CA would fail"
            )
        );
    }

    #[test]
    fn empty_issue_value_permits_no_one() {
        let report = applied(&[(Some("01"), LEAF, true)], found(vec![issue(";")]));
        assert_eq!((ids(&report), permitted(&report)), (vec!["caa.not_permitted"], vec![Some(false)]));
        let report = applied(&[(Some("03"), LEAF, true)], found(vec![issue("letsencrypt.org")]));
        assert!(
            report.findings[0]
                .detail
                .as_deref()
                .unwrap()
                .starts_with("CN=CA 03 (no CAA domains disclosed to CCADB) is not")
        );
    }

    #[test]
    fn wildcard_leaves_use_issuewild_if_present() {
        let records = vec![issue("letsencrypt.org"), record(false, "issuewild", "sectigo.com")];
        // Only issuewild counts for a wildcard leaf …
        let report = applied(&[(Some("02"), WILDCARD, true)], found(records.clone()));
        assert_eq!((ids(&report), permitted(&report)), (Vec::<&str>::new(), vec![Some(true)]));
        assert!(caa(&report).issuers[0].wildcard);
        let report = applied(&[(Some("01"), WILDCARD, true)], found(records.clone()));
        assert_eq!(ids(&report), ["caa.not_permitted"]);
        assert_eq!(report.findings[0].title, "CAA records do not permit the certificate's issuer (wildcard)");
        // … and is ignored for a leaf naming the host exactly (also when it has a wildcard too).
        let report = applied(&[(Some("01"), &["*.example.com", "www.example.com"], true)], found(records));
        assert_eq!((ids(&report), permitted(&report)), (Vec::<&str>::new(), vec![Some(true)]));
        assert!(!caa(&report).issuers[0].wildcard);
        // Without issuewild records, issue applies to wildcards.
        let report = applied(&[(Some("02"), WILDCARD, true)], found(vec![issue("letsencrypt.org")]));
        assert_eq!(ids(&report), ["caa.not_permitted"]);
    }

    #[test]
    fn records_without_issue_properties_permit_any_ca() {
        let only_wild = vec![record(false, "issuewild", ";"), record(false, "iodef", "mailto:x@example.com")];
        let lookup = Lookup::Found {
            name: "www.example.com".into(),
            set: Some(RelevantSet { owner: "example.com".into(), records: only_wild }),
            identifiers: None,
        };
        let report = applied(&[(Some("99"), LEAF, true)], lookup);
        assert_eq!((ids(&report), permitted(&report)), (Vec::<&str>::new(), vec![Some(true)]));
        assert_eq!(caa(&report).issuers[0].permitted_by, None);
    }

    #[test]
    fn critical_unknown_tag_forbids_issuance() {
        let records = vec![
            issue("letsencrypt.org"),
            record(true, "tbs", "unknown"),
            record(true, "IODEF", "mailto:x@example.com"),
        ];
        let report = applied(&[(Some("01"), LEAF, true)], found(records));
        assert_eq!((ids(&report), permitted(&report)), (vec!["caa.not_permitted"], vec![Some(false)]));
        assert_eq!(
            report.findings[0].detail.as_deref(),
            Some(
                "the CAA records at example.com contain a critical property CAs do not understand (128 tbs \"unknown\"), so no CA may issue"
            )
        );
    }

    #[test]
    fn unknown_issuer_is_info() {
        let report =
            applied(&[(Some("99"), LEAF, true), (None, LEAF, true)], found(vec![issue("letsencrypt.org")]));
        assert_eq!(ids(&report), ["caa.unknown_issuer", "caa.unknown_issuer"]);
        assert_eq!(report.findings[0].severity, Severity::Info);
        assert_eq!(
            report.findings[1].detail.as_deref(),
            Some(
                "CN=CA none (key id none) is not in CCADB's CAA identifiers; it was not checked against the CAA records at example.com"
            )
        );
        assert_eq!(permitted(&report), [None, None]);
    }

    #[test]
    fn only_publicly_trusted_leaves_are_judged_once_per_issuer() {
        let report = applied(
            &[
                (Some("02"), LEAF, false),
                (Some("01"), LEAF, true),
                (Some("01"), LEAF, true),
                (Some("02"), LEAF, true),
            ],
            found(vec![issue("letsencrypt.org")]),
        );
        let keys: Vec<_> = caa(&report).issuers.iter().map(|i| i.key_id.as_deref()).collect();
        assert_eq!(keys, [Some("01"), Some("02")]);
        assert_eq!(ids(&report), ["caa.not_permitted"]);
    }

    #[test]
    fn failed_identifiers_download() {
        let lookup = Lookup::Found {
            name: "www.example.com".into(),
            set: Some(RelevantSet { owner: "example.com".into(), records: vec![issue("letsencrypt.org")] }),
            identifiers: Some(Err("HTTP status 503".into())),
        };
        let report = applied(&[(Some("01"), LEAF, true), (Some("02"), LEAF, true)], lookup);
        assert_eq!(ids(&report), ["caa.identifiers_failed"]);
        assert_eq!(report.findings[0].severity, Severity::Info);
        assert_eq!(
            report.findings[0].detail.as_deref(),
            Some(
                "HTTP status 503; the certificate's issuer was not checked against the CAA records at example.com"
            )
        );
        assert_eq!(
            caa(&report).detail.as_deref(),
            Some("issuer not checked (CAA identifiers: HTTP status 503)")
        );
        assert_eq!(permitted(&report), [None, None]);
    }

    #[test]
    fn no_records() {
        let lookup = Lookup::Found { name: "www.example.com".into(), set: None, identifiers: None };
        let report = applied(&[(Some("01"), LEAF, true)], lookup);
        assert_eq!(ids(&report), Vec::<&str>::new());
        assert_eq!(report.caa, Some(Caa { name: "www.example.com".into(), ..Caa::default() }));
    }

    #[test]
    fn offline_failed_and_not_applicable() {
        let report = applied(&[(Some("01"), LEAF, true)], Lookup::Offline { name: "www.example.com".into() });
        assert_eq!(ids(&report), Vec::<&str>::new());
        assert_eq!(caa(&report).detail.as_deref(), Some("not looked up (--offline)"));

        let failed = Lookup::Failed {
            name: "www.example.com".into(),
            error: "CAA query for 'example.com' failed: SERVFAIL".into(),
        };
        let report = applied(&[(Some("01"), LEAF, true)], failed);
        assert_eq!(ids(&report), ["caa.lookup_failed"]);
        assert_eq!(
            report.findings[0].detail.as_deref(),
            Some(
                "CAA query for 'example.com' failed: SERVFAIL; the certificate's issuer was not checked against them"
            )
        );
        assert_eq!(
            caa(&report).detail.as_deref(),
            Some("lookup failed (CAA query for 'example.com' failed: SERVFAIL)")
        );
        assert_eq!(caa(&report).owner, None);

        let report = applied(&[(Some("01"), LEAF, true)], Lookup::NotApplicable);
        assert_eq!(report.caa, None);
    }

    #[tokio::test]
    async fn lookup_skips_ip_targets_and_offline_runs() {
        let offline = crate::tests::options();
        let online = Options { policy: crate::Policy::Online, ..offline.clone() };
        let ip: Target = "192.0.2.1".parse().unwrap();
        assert!(matches!(lookup(&ip, &online).await, Lookup::NotApplicable));
        let name: Target = "www.example.com".parse().unwrap();
        assert!(
            matches!(lookup(&name, &offline).await, Lookup::Offline { name } if name == "www.example.com")
        );
    }
}

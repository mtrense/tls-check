//! Completing a chain with missing intermediates via Authority Information Access (`caIssuers`, online).

use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use tls_check_cert::{self as cert, Fetched, TrustCheck, TrustStore};
use tls_check_model::{FetchedCertificate, FindingId};

use crate::lookups::Lookups;

/// At most this many certificates are downloaded per chain.
const MAX_FETCHES: usize = 4;

/// If `trust` (of `chain` as sent) reports `cert.chain_incomplete`, downloads the missing issuers from the
/// CA issuers URLs (online only, `lookups`' `Err` holds why not), one level at a time from the topmost
/// certificate reached from the leaf, and validates again (see [`cert::check_trust_completed`]).
///
/// Returns the trust check to report and the certificates that completed the chain: if the downloads make
/// the chain trusted, the check of the completed chain (`cert.chain_incomplete` as `WARN`) and the
/// downloads; otherwise `trust` with the reasons appended to the `cert.chain_incomplete` detail and no
/// downloads. Only `http://` URLs are fetched.
pub(crate) async fn complete<L: Lookups>(
    chain: &[CertificateDer<'_>],
    trust: TrustCheck,
    stores: &[TrustStore],
    lookups: Result<&L, &str>,
    now: OffsetDateTime,
) -> (TrustCheck, Vec<Fetched>) {
    if !trust.findings.iter().any(|f| f.id == FindingId::CertChainIncomplete.as_str()) {
        return (trust, Vec::new());
    }
    let reasons = match lookups {
        Err(reason) => vec![format!("AIA {reason}")],
        Ok(lookups) => match fetch(chain, stores, lookups, now).await {
            Ok(completed) => return completed,
            Err(reasons) => reasons,
        },
    };
    let mut trust = trust;
    for finding in trust.findings.iter_mut().filter(|f| f.id == FindingId::CertChainIncomplete.as_str()) {
        let detail = finding.detail.get_or_insert_default();
        detail.push_str("; ");
        detail.push_str(&reasons.join("; "));
    }
    (trust, Vec::new())
}

/// Downloads missing issuers until the chain is trusted (the completed check and the downloads), cannot be
/// completed further or [`MAX_FETCHES`] are reached (`Err` with why).
async fn fetch<L: Lookups>(
    chain: &[CertificateDer<'_>],
    stores: &[TrustStore],
    lookups: &L,
    now: OffsetDateTime,
) -> Result<(TrustCheck, Vec<Fetched>), Vec<String>> {
    let mut fetched: Vec<Fetched> = Vec::new();
    let mut reasons = Vec::new();
    while fetched.len() < MAX_FETCHES {
        let completed: Vec<&[u8]> =
            chain.iter().map(AsRef::as_ref).chain(fetched.iter().map(|f| f.certificate.as_ref())).collect();
        let Some(missing) = cert::missing_issuer(&completed) else {
            break;
        };
        let urls: Vec<_> = missing.urls.iter().filter(|url| url.starts_with("http://")).collect();
        if urls.is_empty() {
            let kind = if missing.urls.is_empty() { "" } else { "http:// " };
            reasons.push(format!("{} names no {kind}CA issuers URL", missing.subject));
            break;
        }
        let mut found = None;
        for url in urls {
            let download = match lookups.fetch_issuer(url).await {
                Ok(download) => download,
                Err(e) => {
                    reasons.push(format!("{url}: {e}"));
                    continue;
                }
            };
            match missing.issuers_in(&download) {
                Ok(issuers) => {
                    // A certificate already in the chain would not get any further (cross-sign cycles).
                    found = issuers
                        .into_iter()
                        .find(|issuer| !completed.contains(&issuer.as_ref()))
                        .map(|certificate| Fetched { url: url.clone(), certificate });
                    if found.is_some() {
                        break;
                    }
                    reasons.push(format!("{url}: only certificates already in the chain"));
                }
                Err(e) => reasons.push(format!("{url}: {e}")),
            }
        }
        let Some(found) = found else {
            break;
        };
        fetched.push(found);
        reasons.clear();
        if let Some(completed) = cert::check_trust_completed(chain, &fetched, stores, now) {
            return Ok((completed, fetched));
        }
    }
    if !fetched.is_empty() {
        let list: Vec<String> = fetched
            .iter()
            .map(|f| {
                let FetchedCertificate { url, subject } = summary(f);
                format!("{subject} ({url})")
            })
            .collect();
        reasons.insert(0, format!("fetched {}, still no path to a trusted root", list.join(", ")));
    }
    // Not empty: every way out of the loop above records why (a self-signed top means a fetched root).
    Err(vec![format!("not completed via AIA: {}", reasons.join("; "))])
}

/// The report entry of a fetched certificate.
pub(crate) fn summary(fetched: &Fetched) -> FetchedCertificate {
    let subject = cert::parse(&fetched.certificate).map_or_else(|_| "?".to_owned(), |c| c.subject);
    FetchedCertificate { url: fetched.url.clone(), subject }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use time::macros::datetime;
    use tls_check_model::{Finding, Severity, TrustStoreKind};
    use tls_check_testkit::{Pki, aia::pkcs7_certs_only};

    use super::*;

    const LEAF_URL: &str = "http://ca.example.test/intermediate.crt";
    const INTERMEDIATE_URL: &str = "http://ca.example.test/root.p7c";

    fn now() -> OffsetDateTime {
        datetime!(2026-12-04 12:00 UTC)
    }

    fn pki() -> Pki {
        Pki::with_ca_issuers(&["example.com"], LEAF_URL, Some(INTERMEDIATE_URL))
    }

    fn stores(roots: &[&CertificateDer<'static>]) -> Vec<TrustStore> {
        let roots: Vec<_> = roots.iter().map(|&r| r.clone()).collect();
        vec![
            TrustStore::new(TrustStoreKind::System, &roots).unwrap(),
            TrustStore::new(TrustStoreKind::Mozilla, &roots).unwrap(),
        ]
    }

    /// Serves issuer downloads from a prepared list; records the URLs asked for.
    struct FakeAia {
        downloads: Vec<(&'static str, Result<Vec<u8>, String>)>,
        fetched: Mutex<Vec<String>>,
    }

    impl FakeAia {
        fn new(downloads: Vec<(&'static str, Result<Vec<u8>, String>)>) -> Self {
            FakeAia { downloads, fetched: Mutex::new(Vec::new()) }
        }

        fn fetched(&self) -> Vec<String> {
            self.fetched.lock().unwrap().clone()
        }
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookups for FakeAia {
        async fn query_ocsp(&self, _url: &str, _request: Vec<u8>) -> Result<Vec<u8>, String> {
            unreachable!("AIA completion queries no OCSP responder")
        }

        async fn fetch_crl(&self, _url: &str) -> Result<Vec<u8>, String> {
            unreachable!("AIA completion fetches no CRL")
        }

        async fn fetch_issuer(&self, url: &str) -> Result<Vec<u8>, String> {
            self.fetched.lock().unwrap().push(url.to_owned());
            self.downloads
                .iter()
                .find(|(u, _)| *u == url)
                .map_or_else(|| Err("HTTP status 404".into()), |(_, d)| d.clone())
        }
    }

    async fn run(
        chain: &[CertificateDer<'static>],
        stores: &[TrustStore],
        lookups: Result<&FakeAia, &str>,
    ) -> (TrustCheck, Vec<Fetched>) {
        let trust = cert::check_trust(chain, stores, now());
        complete(chain, trust, stores, lookups, now()).await
    }

    fn ids(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    fn incomplete_detail(trust: &TrustCheck) -> &str {
        trust.findings.iter().find(|f| f.id == "cert.chain_incomplete").unwrap().detail.as_deref().unwrap()
    }

    #[tokio::test]
    async fn missing_intermediate_is_fetched_and_the_chain_trusted() {
        let pki = pki();
        let aia = FakeAia::new(vec![(LEAF_URL, Ok(pki.intermediate.to_vec()))]);
        let (trust, fetched) = run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(trust.trusted());
        assert_eq!(ids(&trust.findings), [("cert.chain_incomplete", Severity::Warn)]);
        assert_eq!(fetched, [Fetched { url: LEAF_URL.into(), certificate: pki.intermediate.clone() }]);
        assert_eq!(aia.fetched(), [LEAF_URL]);
    }

    #[tokio::test]
    async fn complete_chain_fetches_nothing() {
        let pki = pki();
        let aia = FakeAia::new(Vec::new());
        let chain = [pki.leaf.clone(), pki.intermediate.clone()];
        let (trust, fetched) = run(&chain, &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(trust.trusted());
        assert_eq!(trust.findings, []);
        assert_eq!(fetched, []);
        assert_eq!(aia.fetched(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn offline_nothing_is_fetched() {
        let pki = pki();
        let (trust, fetched) =
            run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Err("not queried (--offline)")).await;
        assert_eq!(ids(&trust.findings), [("cert.chain_incomplete", Severity::Crit)]);
        assert!(incomplete_detail(&trust).ends_with("; AIA not queried (--offline)"), "{trust:?}");
        assert_eq!(fetched, []);
    }

    #[tokio::test]
    async fn unknown_ca_is_followed_to_its_root_and_stays_critical() {
        // Intermediate and root (PKCS#7 bundle) are fetched, but no store trusts the root.
        let pki = pki();
        let aia = FakeAia::new(vec![
            (LEAF_URL, Ok(pki.intermediate.to_vec())),
            (INTERMEDIATE_URL, Ok(pkcs7_certs_only(&[&pki.root]))),
        ]);
        let (trust, fetched) = run(std::slice::from_ref(&pki.leaf), &stores(&[]), Ok(&aia)).await;
        assert!(!trust.trusted());
        assert_eq!(ids(&trust.findings), [("cert.chain_incomplete", Severity::Crit)]);
        assert!(
            incomplete_detail(&trust).ends_with(
                "; not completed via AIA: fetched CN=Test Intermediate (http://ca.example.test/intermediate.crt), \
                 CN=Test Root (http://ca.example.test/root.p7c), still no path to a trusted root"
            ),
            "{trust:?}"
        );
        assert_eq!(fetched, []);
        assert_eq!(aia.fetched(), [LEAF_URL, INTERMEDIATE_URL]);
    }

    #[tokio::test]
    async fn failed_and_unusable_downloads_are_explained() {
        let pki = Pki::with_ca_issuers(&["example.com"], LEAF_URL, None);
        let other = Pki::new(&["example.com"]);
        let aia = FakeAia::new(vec![(LEAF_URL, Ok(other.intermediate.to_vec()))]);
        let (trust, _) = run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(
            incomplete_detail(&trust).ends_with(
                "; not completed via AIA: http://ca.example.test/intermediate.crt: contains no issuer of \
                 CN=rcgen self signed cert"
            ),
            "{trust:?}"
        );

        let aia = FakeAia::new(Vec::new());
        let (trust, _) = run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(
            incomplete_detail(&trust).ends_with(
                "; not completed via AIA: http://ca.example.test/intermediate.crt: HTTP status 404"
            ),
            "{trust:?}"
        );
    }

    #[tokio::test]
    async fn certificates_without_usable_url_are_explained() {
        let pki = Pki::new(&["example.com"]);
        let aia = FakeAia::new(Vec::new());
        let (trust, _) = run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(
            incomplete_detail(&trust)
                .ends_with("; not completed via AIA: CN=rcgen self signed cert names no CA issuers URL"),
            "{trust:?}"
        );

        let pki = Pki::with_ca_issuers(&["example.com"], "ldap://ca.example.test/", None);
        let (trust, _) = run(std::slice::from_ref(&pki.leaf), &stores(&[&pki.root]), Ok(&aia)).await;
        assert!(
            incomplete_detail(&trust).ends_with(
                "; not completed via AIA: CN=rcgen self signed cert names no http:// CA issuers URL"
            ),
            "{trust:?}"
        );
        assert_eq!(aia.fetched(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn the_same_certificate_is_not_fetched_twice() {
        // The intermediate's URL serves the intermediate again (a misconfigured CA): no loop.
        let pki = pki();
        let aia = FakeAia::new(vec![
            (LEAF_URL, Ok(pki.intermediate.to_vec())),
            (INTERMEDIATE_URL, Ok(pki.intermediate.to_vec())),
        ]);
        let (trust, fetched) = run(std::slice::from_ref(&pki.leaf), &stores(&[]), Ok(&aia)).await;
        assert_eq!(fetched, []);
        assert!(
            incomplete_detail(&trust)
                .contains("http://ca.example.test/root.p7c: contains no issuer of CN=Test Intermediate"),
            "{trust:?}"
        );
        assert_eq!(aia.fetched(), [LEAF_URL, INTERMEDIATE_URL]);
    }
}

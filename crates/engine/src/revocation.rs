//! Revocation status of the leaf: the stapled OCSP response, else (online) the OCSP responder, else (online)
//! the CRL.

use std::future::Future;

use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tls_check_cert::{self as cert, CertStatus, CrlStatus, OcspResponse};
use tls_check_model::{Finding, FindingId, Revocation, RevocationSource, RevocationStatus, Severity};
use tls_check_online::{CrlClient, OcspClient};

/// Third-party revocation lookups; [`Online`] in production, fakes in tests.
pub(crate) trait Lookups {
    /// The DER response of the OCSP responder at `url` to the DER `request`, or why there is none.
    fn query_ocsp(&self, url: &str, request: Vec<u8>) -> impl Future<Output = Result<Vec<u8>, String>>;
    /// The DER CRL at `url`, or why there is none.
    fn fetch_crl(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, String>>;
}

/// The production lookups.
#[derive(Debug)]
pub(crate) struct Online {
    pub(crate) ocsp: OcspClient,
    pub(crate) crl: CrlClient,
}

impl Lookups for Online {
    async fn query_ocsp(&self, url: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
        self.ocsp.query(url, request).await.map_err(|e| e.to_string())
    }

    async fn fetch_crl(&self, url: &str) -> Result<Vec<u8>, String> {
        self.crl.fetch(url).await.map_err(|e| e.to_string())
    }
}

/// A verified answer about the leaf, from an OCSP response or a CRL.
struct Answer {
    status: CertStatus,
    this_update: OffsetDateTime,
    next_update: Option<OffsetDateTime>,
}

impl From<OcspResponse> for Answer {
    fn from(r: OcspResponse) -> Self {
        Answer { status: r.status, this_update: r.this_update, next_update: r.next_update }
    }
}

impl From<CrlStatus> for Answer {
    fn from(r: CrlStatus) -> Self {
        Answer { status: r.status, this_update: r.this_update, next_update: r.next_update }
    }
}

/// The revocation status of the leaf of `chain` (as sent) and the findings about it: OCSP first (see
/// [`check_ocsp`]); if that leaves the status unknown, the CRLs of the leaf's `http://` distribution points
/// are downloaded in order (online only, `lookups`' `Err` holds why not) until one is usable:
///
/// - failing to download one is `crl.fetch_failed` (`INFO`), an unusable one `crl.invalid` (`WARN`);
/// - a usable one decides: `cert.revoked` (`CRIT`) if it lists the leaf, else good.
///
/// CRLs, like OCSP responses, can only be verified with the leaf's issuer among the certificates sent.
pub(crate) async fn check<L: Lookups>(
    chain: &[CertificateDer<'_>],
    stapled: Option<&[u8]>,
    lookups: Result<&L, &str>,
    now: OffsetDateTime,
) -> (Revocation, Vec<Finding>) {
    let (mut revocation, mut findings) = check_ocsp(chain, stapled, lookups, now).await;
    let Some(leaf) = chain.first() else {
        return (revocation, findings);
    };
    let points = cert::crl_distribution_points(leaf);
    revocation.crl_distribution_point = points.first().cloned();
    if revocation.status != RevocationStatus::Unknown || points.is_empty() {
        return (revocation, findings);
    }
    let Some(issuer) = cert::find_issuer(chain).map(|i| &chain[i]) else {
        // check_ocsp's detail already says why.
        return (revocation, findings);
    };
    let mut reasons = Vec::new();
    let http: Vec<_> = points.iter().filter(|url| url.starts_with("http://")).collect();
    match lookups {
        _ if http.is_empty() => reasons.push("no http:// CRL distribution point".to_owned()),
        // With a responder, check_ocsp's detail already names the reason, which applies to the CRL alike.
        Err(reason) if revocation.ocsp_responder.is_none() => reasons.push(format!("CRL {reason}")),
        Err(_) => {}
        Ok(lookups) => {
            for url in http {
                let crl = match lookups.fetch_crl(url).await {
                    Ok(crl) => crl,
                    Err(e) => {
                        findings.push(
                            Finding::new(
                                FindingId::CrlFetchFailed,
                                Severity::Info,
                                "CRL could not be downloaded",
                            )
                            .with_detail(format!("{url}: {e}")),
                        );
                        reasons.push(format!("CRL download failed: {e}"));
                        continue;
                    }
                };
                match cert::evaluate_crl(&crl, leaf, issuer, now) {
                    Ok(status) => {
                        let answer = Answer::from(status);
                        findings.extend(status_findings(&answer, RevocationSource::Crl));
                        let mut decided =
                            revocation_from(revocation.ocsp_responder, &answer, RevocationSource::Crl);
                        decided.crl_distribution_point = Some(url.clone());
                        return (decided, findings);
                    }
                    Err(e) => {
                        findings.push(
                            Finding::new(FindingId::CrlInvalid, Severity::Warn, "CRL is invalid")
                                .with_detail(format!("{url}: {e}")),
                        );
                        reasons.push(format!("CRL invalid: {e}"));
                    }
                }
            }
        }
    }
    if !reasons.is_empty() {
        revocation.detail = Some(revocation.detail.into_iter().chain(reasons).collect::<Vec<_>>().join("; "));
    }
    (revocation, findings)
}

/// The revocation status of the leaf of `chain` according to OCSP, and the findings about it:
///
/// - a valid `stapled` response decides; an invalid one is `ocsp.invalid` (`WARN`) and the responder is
///   asked instead;
/// - `ocsp.not_stapled` (`INFO`) if nothing is stapled although the leaf names a responder;
/// - the responder is queried if available (`Err` holds why not, e.g. `--offline`); failing that is
///   `ocsp.query_failed` (`INFO`), an invalid answer `ocsp.invalid` (`WARN`);
/// - from the response used: `cert.revoked` (`CRIT`) or `ocsp.unknown` (`WARN`).
///
/// Responses can only be verified with the leaf's issuer among the certificates sent; without it the status
/// stays unknown.
async fn check_ocsp<L: Lookups>(
    chain: &[CertificateDer<'_>],
    stapled: Option<&[u8]>,
    responder: Result<&L, &str>,
    now: OffsetDateTime,
) -> (Revocation, Vec<Finding>) {
    let mut findings = Vec::new();
    let Some(leaf) = chain.first() else {
        return (unknown(None, "no certificate sent"), findings);
    };
    let url = cert::ocsp_responder(leaf);
    if stapled.is_none()
        && let Some(url) = &url
    {
        findings.push(
            Finding::new(FindingId::OcspNotStapled, Severity::Info, "No stapled OCSP response").with_detail(
                format!(
                    "clients have to query {url} themselves (slower, and tells the CA which site is visited)"
                ),
            ),
        );
    }
    let Some(issuer) = cert::find_issuer(chain).map(|i| &chain[i]) else {
        return (unknown(url, "issuer certificate not sent, responses cannot be verified"), findings);
    };

    let mut detail = None;
    if let Some(stapled) = stapled {
        match cert::evaluate_ocsp(stapled, leaf, issuer, now) {
            Ok(response) => {
                let answer = Answer::from(response);
                findings.extend(status_findings(&answer, RevocationSource::OcspStapled));
                return (revocation_from(url, &answer, RevocationSource::OcspStapled), findings);
            }
            Err(e) => {
                findings.push(
                    Finding::new(FindingId::OcspInvalid, Severity::Warn, "Stapled OCSP response is invalid")
                        .with_detail(format!("{e}; clients ignore or reject it")),
                );
                detail = Some(format!("stapled response invalid: {e}"));
            }
        }
    }
    let Some(url) = url else {
        return (
            unknown(None, detail.as_deref().unwrap_or("no OCSP responder in the certificate")),
            findings,
        );
    };
    let responder = match responder {
        Ok(responder) => responder,
        Err(reason) => {
            let detail = detail.map_or_else(|| reason.to_owned(), |d| format!("{d}; responder {reason}"));
            return (unknown(Some(url), &detail), findings);
        }
    };
    let Ok(request) = cert::ocsp_request(leaf, issuer) else {
        return (unknown(Some(url), "certificate cannot be parsed"), findings);
    };
    let response = match responder.query_ocsp(&url, request).await {
        Ok(response) => response,
        Err(e) => {
            findings.push(
                Finding::new(
                    FindingId::OcspQueryFailed,
                    Severity::Info,
                    "OCSP responder could not be queried",
                )
                .with_detail(format!("{url}: {e}")),
            );
            return (unknown(Some(url), &format!("responder query failed: {e}")), findings);
        }
    };
    match cert::evaluate_ocsp(&response, leaf, issuer, now) {
        Ok(response) => {
            let answer = Answer::from(response);
            findings.extend(status_findings(&answer, RevocationSource::OcspResponder));
            (revocation_from(Some(url), &answer, RevocationSource::OcspResponder), findings)
        }
        Err(e) => {
            findings.push(
                Finding::new(FindingId::OcspInvalid, Severity::Warn, "OCSP responder's response is invalid")
                    .with_detail(format!("{url}: {e}")),
            );
            (unknown(Some(url), &format!("responder's response invalid: {e}")), findings)
        }
    }
}

fn unknown(ocsp_responder: Option<String>, detail: &str) -> Revocation {
    Revocation { ocsp_responder, detail: Some(detail.to_owned()), ..Revocation::default() }
}

fn revocation_from(ocsp_responder: Option<String>, answer: &Answer, source: RevocationSource) -> Revocation {
    let (status, revoked_at, reason, detail) = match answer.status {
        CertStatus::Good => (RevocationStatus::Good, None, None, None),
        CertStatus::Revoked { at, reason } => {
            (RevocationStatus::Revoked, Some(at), reason.map(cert::RevocationReason::name), None)
        }
        CertStatus::Unknown => (
            RevocationStatus::Unknown,
            None,
            None,
            Some("the responder does not know the certificate".to_owned()),
        ),
    };
    Revocation {
        status,
        source: Some(source),
        ocsp_responder,
        crl_distribution_point: None,
        this_update: Some(answer.this_update),
        next_update: answer.next_update,
        revoked_at,
        revocation_reason: reason,
        detail,
    }
}

fn status_findings(answer: &Answer, source: RevocationSource) -> Option<Finding> {
    match answer.status {
        CertStatus::Good => None,
        CertStatus::Revoked { at, reason } => {
            let at = at.format(&Rfc3339).unwrap_or_else(|_| at.to_string());
            let reason = reason.map_or_default(|r| format!(" ({})", r.name()));
            Some(
                Finding::new(FindingId::CertRevoked, Severity::Crit, "Certificate revoked")
                    .with_detail(format!("revoked at {at}{reason}, according to the {source}")),
            )
        }
        CertStatus::Unknown => Some(
            Finding::new(
                FindingId::OcspUnknown,
                Severity::Warn,
                "OCSP responder does not know the certificate",
            )
            .with_detail(format!("according to the {source}")),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use time::macros::datetime;
    use tls_check_testkit::Pki;
    use tls_check_testkit::crl::{Crl, Signer as CrlSigner};
    use tls_check_testkit::ocsp::{Response, Status, unsuccessful};

    use super::*;

    const URL: &str = "http://ocsp.example.test/";

    fn now() -> OffsetDateTime {
        datetime!(2026-12-04 12:00 UTC)
    }

    fn pki() -> Pki {
        Pki::with_ocsp_url(&["example.com"], URL)
    }

    fn chain(pki: &Pki) -> Vec<CertificateDer<'static>> {
        vec![pki.leaf.clone(), pki.intermediate.clone()]
    }

    fn response(status: Status) -> Response {
        Response::new(status, datetime!(2026-12-04 00:00 UTC), datetime!(2026-12-11 00:00 UTC))
    }

    /// Answers OCSP queries with a prepared result and CRL downloads from a prepared list; records both.
    struct FakeResponder {
        answer: Result<Vec<u8>, String>,
        crls: Vec<(&'static str, Result<Vec<u8>, String>)>,
        asked: Mutex<Vec<(String, Vec<u8>)>>,
        fetched: Mutex<Vec<String>>,
    }

    impl FakeResponder {
        fn new(answer: Result<Vec<u8>, String>) -> Self {
            FakeResponder {
                answer,
                crls: Vec::new(),
                asked: Mutex::new(Vec::new()),
                fetched: Mutex::new(Vec::new()),
            }
        }

        /// No OCSP answer; the CRLs at the URLs given.
        fn crls(crls: Vec<(&'static str, Result<Vec<u8>, String>)>) -> Self {
            FakeResponder { crls, ..FakeResponder::new(Err("unused".into())) }
        }

        fn asked(&self) -> Vec<(String, Vec<u8>)> {
            self.asked.lock().unwrap().clone()
        }

        fn fetched(&self) -> Vec<String> {
            self.fetched.lock().unwrap().clone()
        }
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookups for FakeResponder {
        async fn query_ocsp(&self, url: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
            self.asked.lock().unwrap().push((url.to_owned(), request));
            self.answer.clone()
        }

        async fn fetch_crl(&self, url: &str) -> Result<Vec<u8>, String> {
            self.fetched.lock().unwrap().push(url.to_owned());
            self.crls
                .iter()
                .find(|(u, _)| *u == url)
                .map_or_else(|| Err("not found".into()), |(_, crl)| crl.clone())
        }
    }

    fn ids(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    #[tokio::test]
    async fn valid_stapled_response_decides_without_query() {
        let pki = pki();
        let stapled = pki.ocsp(&response(Status::Good));
        let responder = FakeResponder::new(Err("unused".into()));
        let (revocation, findings) = check(&chain(&pki), Some(&stapled), Ok(&responder), now()).await;
        assert_eq!(
            revocation,
            Revocation {
                status: RevocationStatus::Good,
                source: Some(RevocationSource::OcspStapled),
                ocsp_responder: Some(URL.into()),
                crl_distribution_point: None,
                this_update: Some(datetime!(2026-12-04 00:00 UTC)),
                next_update: Some(datetime!(2026-12-11 00:00 UTC)),
                revoked_at: None,
                revocation_reason: None,
                detail: None,
            }
        );
        assert_eq!(findings, []);
        assert_eq!(responder.asked(), []);
    }

    #[tokio::test]
    async fn stapled_revoked_is_critical() {
        let pki = pki();
        let stapled = pki.ocsp(&response(Status::Revoked(datetime!(2026-11-01 08:00 UTC), Some(1))));
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), Some(&stapled), Err("offline"), now()).await;
        assert_eq!(revocation.status, RevocationStatus::Revoked);
        assert_eq!(revocation.revoked_at, Some(datetime!(2026-11-01 08:00 UTC)));
        assert_eq!(revocation.revocation_reason.as_deref(), Some("keyCompromise"));
        assert_eq!(ids(&findings), [("cert.revoked", Severity::Crit)]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("revoked at 2026-11-01T08:00:00Z (keyCompromise), according to the stapled OCSP response")
        );
    }

    #[tokio::test]
    async fn stapled_unknown_is_a_warning() {
        let pki = pki();
        let stapled = pki.ocsp(&response(Status::Unknown));
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), Some(&stapled), Err("offline"), now()).await;
        assert_eq!(
            (revocation.status, revocation.source),
            (RevocationStatus::Unknown, Some(RevocationSource::OcspStapled))
        );
        assert_eq!(revocation.detail.as_deref(), Some("the responder does not know the certificate"));
        assert_eq!(ids(&findings), [("ocsp.unknown", Severity::Warn)]);
    }

    #[tokio::test]
    async fn offline_without_staple_is_unknown() {
        let pki = pki();
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), None, Err("not queried (--offline)"), now()).await;
        assert_eq!(revocation, unknown(Some(URL.into()), "not queried (--offline)"));
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info)]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some(
                "clients have to query http://ocsp.example.test/ themselves (slower, and tells the CA which site is visited)"
            )
        );
    }

    #[tokio::test]
    async fn online_without_staple_queries_the_responder() {
        let pki = pki();
        let answer = pki.ocsp(&response(Status::Revoked(datetime!(2026-11-01 08:00 UTC), None)));
        let responder = FakeResponder::new(Ok(answer));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(
            (revocation.status, revocation.source),
            (RevocationStatus::Revoked, Some(RevocationSource::OcspResponder))
        );
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info), ("cert.revoked", Severity::Crit)]);
        assert_eq!(
            findings[1].detail.as_deref(),
            Some("revoked at 2026-11-01T08:00:00Z, according to the OCSP responder")
        );
        let asked = responder.asked();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0], (URL.to_owned(), cert::ocsp_request(&pki.leaf, &pki.intermediate).unwrap()));
    }

    #[tokio::test]
    async fn responder_good_and_unknown() {
        let pki = pki();
        let responder = FakeResponder::new(Ok(pki.ocsp(&response(Status::Good))));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(
            (revocation.status, revocation.source),
            (RevocationStatus::Good, Some(RevocationSource::OcspResponder))
        );
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info)]);

        let responder = FakeResponder::new(Ok(pki.ocsp(&response(Status::Unknown))));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(revocation.status, RevocationStatus::Unknown);
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info), ("ocsp.unknown", Severity::Warn)]);
        assert_eq!(findings[1].detail.as_deref(), Some("according to the OCSP responder"));
    }

    #[tokio::test]
    async fn invalid_staple_falls_back_to_the_responder() {
        let pki = pki();
        let expired =
            Response::new(Status::Good, datetime!(2026-11-20 00:00 UTC), datetime!(2026-11-27 00:00 UTC));
        let stapled = pki.ocsp(&expired);
        let responder = FakeResponder::new(Ok(pki.ocsp(&response(Status::Good))));
        let (revocation, findings) = check(&chain(&pki), Some(&stapled), Ok(&responder), now()).await;
        assert_eq!(
            (revocation.status, revocation.source),
            (RevocationStatus::Good, Some(RevocationSource::OcspResponder))
        );
        assert_eq!(ids(&findings), [("ocsp.invalid", Severity::Warn)]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("expired at 2026-11-27T00:00:00Z; clients ignore or reject it")
        );
    }

    #[tokio::test]
    async fn invalid_staple_offline() {
        let pki = pki();
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), Some(b"junk"), Err("not queried (--offline)"), now()).await;
        assert_eq!(
            revocation.detail.as_deref(),
            Some("stapled response invalid: malformed response; responder not queried (--offline)")
        );
        assert_eq!(ids(&findings), [("ocsp.invalid", Severity::Warn)]);
    }

    #[tokio::test]
    async fn invalid_staple_without_responder_url() {
        let pki = Pki::new(&["example.com"]);
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), Some(b"junk"), Err("offline"), now()).await;
        assert_eq!(revocation, unknown(None, "stapled response invalid: malformed response"));
        assert_eq!(ids(&findings), [("ocsp.invalid", Severity::Warn)]);
    }

    #[tokio::test]
    async fn failed_query_is_info() {
        let pki = pki();
        let responder = FakeResponder::new(Err("HTTP status 503".into()));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(revocation, unknown(Some(URL.into()), "responder query failed: HTTP status 503"));
        assert_eq!(
            ids(&findings),
            [("ocsp.not_stapled", Severity::Info), ("ocsp.query_failed", Severity::Info)]
        );
        assert_eq!(findings[1].detail.as_deref(), Some("http://ocsp.example.test/: HTTP status 503"));
    }

    #[tokio::test]
    async fn invalid_responder_answer_is_a_warning() {
        let pki = pki();
        let responder = FakeResponder::new(Ok(unsuccessful(3)));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(
            revocation,
            unknown(Some(URL.into()), "responder's response invalid: responder status tryLater")
        );
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info), ("ocsp.invalid", Severity::Warn)]);
        assert_eq!(findings[1].title, "OCSP responder's response is invalid");
    }

    #[tokio::test]
    async fn no_responder_url_and_no_staple() {
        let pki = Pki::new(&["example.com"]);
        let responder = FakeResponder::new(Err("unused".into()));
        let (revocation, findings) = check(&chain(&pki), None, Ok(&responder), now()).await;
        assert_eq!(revocation, unknown(None, "no OCSP responder in the certificate"));
        assert_eq!(findings, []);
        assert_eq!(responder.asked(), []);
    }

    #[tokio::test]
    async fn without_issuer_nothing_is_verified_or_queried() {
        let pki = pki();
        let stapled = pki.ocsp(&response(Status::Good));
        let responder = FakeResponder::new(Err("unused".into()));
        let (revocation, findings) =
            check(std::slice::from_ref(&pki.leaf), Some(&stapled), Ok(&responder), now()).await;
        assert_eq!(
            revocation,
            unknown(Some(URL.into()), "issuer certificate not sent, responses cannot be verified")
        );
        assert_eq!(findings, []);
        assert_eq!(responder.asked(), []);
    }

    #[tokio::test]
    async fn empty_chain() {
        let (revocation, findings) = check::<FakeResponder>(&[], None, Err("offline"), now()).await;
        assert_eq!(revocation, unknown(None, "no certificate sent"));
        assert_eq!(findings, []);
    }

    const CRL: &str = "http://crl.example.test/1.crl";
    const CRL2: &str = "http://crl2.example.test/1.crl";

    fn crl() -> Crl {
        Crl::new(datetime!(2026-12-04 00:00 UTC), datetime!(2026-12-11 00:00 UTC))
    }

    #[tokio::test]
    async fn without_ocsp_responder_the_crl_decides() {
        let pki = Pki::with_crl_url(&["example.com"], CRL);
        let lookups = FakeResponder::crls(vec![(CRL, Ok(pki.crl(&crl())))]);
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            revocation,
            Revocation {
                status: RevocationStatus::Good,
                source: Some(RevocationSource::Crl),
                ocsp_responder: None,
                crl_distribution_point: Some(CRL.into()),
                this_update: Some(datetime!(2026-12-04 00:00 UTC)),
                next_update: Some(datetime!(2026-12-11 00:00 UTC)),
                revoked_at: None,
                revocation_reason: None,
                detail: None,
            }
        );
        assert_eq!(findings, []);
        assert_eq!(lookups.asked(), []);
        assert_eq!(lookups.fetched(), [CRL]);
    }

    #[tokio::test]
    async fn crl_listing_the_leaf_is_critical() {
        let pki = Pki::with_crl_url(&["example.com"], CRL);
        let revoked = Crl { leaf_revoked: Some((datetime!(2026-11-01 08:00 UTC), Some(1))), ..crl() };
        let lookups = FakeResponder::crls(vec![(CRL, Ok(pki.crl(&revoked)))]);
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            (
                revocation.status,
                revocation.source,
                revocation.revoked_at,
                revocation.revocation_reason.as_deref()
            ),
            (
                RevocationStatus::Revoked,
                Some(RevocationSource::Crl),
                Some(datetime!(2026-11-01 08:00 UTC)),
                Some("keyCompromise")
            )
        );
        assert_eq!(ids(&findings), [("cert.revoked", Severity::Crit)]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("revoked at 2026-11-01T08:00:00Z (keyCompromise), according to the CRL")
        );
    }

    #[tokio::test]
    async fn offline_the_crl_is_not_fetched() {
        let pki = Pki::with_crl_url(&["example.com"], CRL);
        let (revocation, findings) =
            check::<FakeResponder>(&chain(&pki), None, Err("not queried (--offline)"), now()).await;
        assert_eq!(
            revocation,
            Revocation {
                crl_distribution_point: Some(CRL.into()),
                ..unknown(None, "no OCSP responder in the certificate; CRL not queried (--offline)")
            }
        );
        assert_eq!(findings, []);
    }

    #[tokio::test]
    async fn offline_with_responder_and_crl_the_reason_is_given_once() {
        let pki = Pki::with_revocation_urls(&["example.com"], Some(URL), &[CRL]);
        let (revocation, _) =
            check::<FakeResponder>(&chain(&pki), None, Err("not queried (--offline)"), now()).await;
        assert_eq!(revocation.detail.as_deref(), Some("not queried (--offline)"));
        assert_eq!(revocation.crl_distribution_point.as_deref(), Some(CRL));
    }

    #[tokio::test]
    async fn usable_ocsp_answer_skips_the_crl() {
        let pki = Pki::with_revocation_urls(&["example.com"], Some(URL), &[CRL]);
        let lookups = FakeResponder {
            crls: vec![(CRL, Err("unused".into()))],
            ..FakeResponder::new(Ok(pki.ocsp(&response(Status::Good))))
        };
        let (revocation, _) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(revocation.source, Some(RevocationSource::OcspResponder));
        assert_eq!(revocation.crl_distribution_point.as_deref(), Some(CRL));
        assert_eq!(lookups.fetched(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn failed_ocsp_query_falls_back_to_the_crl() {
        let pki = Pki::with_revocation_urls(&["example.com"], Some(URL), &[CRL]);
        let lookups = FakeResponder {
            crls: vec![(CRL, Ok(pki.crl(&crl())))],
            ..FakeResponder::new(Err("HTTP status 503".into()))
        };
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            (revocation.status, revocation.source, revocation.ocsp_responder.as_deref()),
            (RevocationStatus::Good, Some(RevocationSource::Crl), Some(URL))
        );
        assert_eq!(
            ids(&findings),
            [("ocsp.not_stapled", Severity::Info), ("ocsp.query_failed", Severity::Info)]
        );
    }

    #[tokio::test]
    async fn ocsp_unknown_falls_back_to_the_crl() {
        let pki = Pki::with_revocation_urls(&["example.com"], Some(URL), &[CRL]);
        let lookups = FakeResponder {
            crls: vec![(CRL, Ok(pki.crl(&crl())))],
            ..FakeResponder::new(Ok(pki.ocsp(&response(Status::Unknown))))
        };
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            (revocation.status, revocation.source),
            (RevocationStatus::Good, Some(RevocationSource::Crl))
        );
        assert_eq!(revocation.detail, None);
        assert_eq!(ids(&findings), [("ocsp.not_stapled", Severity::Info), ("ocsp.unknown", Severity::Warn)]);
    }

    #[tokio::test]
    async fn failing_distribution_points_are_tried_in_order() {
        let pki = Pki::with_revocation_urls(&["example.com"], None, &["ldap://crl.example.test/", CRL, CRL2]);
        let unrelated = Crl { signer: CrlSigner::Unrelated, ..crl() };
        let lookups =
            FakeResponder::crls(vec![(CRL, Ok(pki.crl(&unrelated))), (CRL2, Err("HTTP status 404".into()))]);
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            revocation,
            Revocation {
                crl_distribution_point: Some("ldap://crl.example.test/".into()),
                ..unknown(
                    None,
                    "no OCSP responder in the certificate; CRL invalid: signature does not verify; CRL download failed: HTTP status 404"
                )
            }
        );
        assert_eq!(ids(&findings), [("crl.invalid", Severity::Warn), ("crl.fetch_failed", Severity::Info)]);
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("http://crl.example.test/1.crl: signature does not verify")
        );
        assert_eq!(findings[1].detail.as_deref(), Some("http://crl2.example.test/1.crl: HTTP status 404"));
        assert_eq!(lookups.fetched(), [CRL, CRL2]);

        let lookups = FakeResponder::crls(vec![(CRL, Err("timed out".into())), (CRL2, Ok(pki.crl(&crl())))]);
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            (revocation.status, revocation.crl_distribution_point.as_deref()),
            (RevocationStatus::Good, Some(CRL2))
        );
        assert_eq!(ids(&findings), [("crl.fetch_failed", Severity::Info)]);
    }

    #[tokio::test]
    async fn without_http_distribution_point_nothing_is_fetched() {
        let pki = Pki::with_crl_url(&["example.com"], "ldap://crl.example.test/");
        let lookups = FakeResponder::crls(Vec::new());
        let (revocation, findings) = check(&chain(&pki), None, Ok(&lookups), now()).await;
        assert_eq!(
            revocation.detail.as_deref(),
            Some("no OCSP responder in the certificate; no http:// CRL distribution point")
        );
        assert_eq!(findings, []);
        assert_eq!(lookups.fetched(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn crl_without_issuer_is_not_fetched() {
        let pki = Pki::with_crl_url(&["example.com"], CRL);
        let lookups = FakeResponder::crls(Vec::new());
        let (revocation, _) = check(std::slice::from_ref(&pki.leaf), None, Ok(&lookups), now()).await;
        assert_eq!(
            revocation.detail.as_deref(),
            Some("issuer certificate not sent, responses cannot be verified")
        );
        assert_eq!(lookups.fetched(), Vec::<String>::new());
    }
}

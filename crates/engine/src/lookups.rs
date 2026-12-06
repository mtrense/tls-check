//! Third-party lookups of a check: OCSP, CRL and AIA downloads.

use std::future::Future;

use tls_check_online::{AiaClient, CrlClient, OcspClient};

use crate::progress::{Phase, Reporter};

/// Third-party lookups; [`Online`] in production, fakes in tests.
pub(crate) trait Lookups {
    /// The DER response of the OCSP responder at `url` to the DER `request`, or why there is none.
    fn query_ocsp(&self, url: &str, request: Vec<u8>) -> impl Future<Output = Result<Vec<u8>, String>>;
    /// The DER CRL at `url`, or why there is none.
    fn fetch_crl(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, String>>;
    /// The (unparsed) download from the CA issuers URL `url`, or why there is none.
    fn fetch_issuer(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, String>>;
}

/// The production lookups.
#[derive(Debug)]
pub(crate) struct Online {
    pub(crate) ocsp: OcspClient,
    pub(crate) crl: CrlClient,
    pub(crate) aia: AiaClient,
}

impl Lookups for Online {
    async fn query_ocsp(&self, url: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
        self.ocsp.query(url, request).await.map_err(|e| e.to_string())
    }

    async fn fetch_crl(&self, url: &str) -> Result<Vec<u8>, String> {
        self.crl.fetch(url).await.map_err(|e| e.to_string())
    }

    async fn fetch_issuer(&self, url: &str) -> Result<Vec<u8>, String> {
        self.aia.fetch(url).await.map_err(|e| e.to_string())
    }
}

/// `inner`, every lookup reported as a [`Phase::Ocsp`], [`Phase::Crl`] or [`Phase::Aia`].
pub(crate) struct Reported<'a, L> {
    pub(crate) inner: &'a L,
    pub(crate) reporter: Reporter<'a>,
}

impl<L: Lookups> Lookups for Reported<'_, L> {
    fn query_ocsp(&self, url: &str, request: Vec<u8>) -> impl Future<Output = Result<Vec<u8>, String>> {
        self.reporter.during(Phase::Ocsp, self.inner.query_ocsp(url, request))
    }

    fn fetch_crl(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, String>> {
        self.reporter.during(Phase::Crl, self.inner.fetch_crl(url))
    }

    fn fetch_issuer(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, String>> {
        self.reporter.during(Phase::Aia, self.inner.fetch_issuer(url))
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::progress::tests::collecting;
    use crate::progress::{Event, Phase, Progress, Reporter};

    struct Fake;

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookups for Fake {
        async fn query_ocsp(&self, url: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
            Ok([url.as_bytes(), &request].concat())
        }

        async fn fetch_crl(&self, url: &str) -> Result<Vec<u8>, String> {
            Err(format!("no CRL at {url}"))
        }

        async fn fetch_issuer(&self, url: &str) -> Result<Vec<u8>, String> {
            Ok(url.as_bytes().to_vec())
        }
    }

    #[tokio::test]
    async fn every_lookup_is_a_phase_of_the_endpoint() {
        let (sink, events) = collecting();
        let ip: IpAddr = [192, 0, 2, 1].into();
        let reported = Reported { inner: &Fake, reporter: Reporter::new(Some(&sink), Some(ip)) };

        assert_eq!(reported.query_ocsp("o", vec![1]).await, Ok(b"o\x01".to_vec()));
        assert_eq!(reported.fetch_crl("c").await, Err("no CRL at c".to_owned()));
        assert_eq!(reported.fetch_issuer("a").await, Ok(b"a".to_vec()));

        let at = |event| Progress { endpoint: Some(ip), event };
        assert_eq!(
            *events.lock().unwrap(),
            [Phase::Ocsp, Phase::Crl, Phase::Aia]
                .into_iter()
                .flat_map(|phase| [at(Event::Started(phase)), at(Event::Finished(phase))])
                .collect::<Vec<_>>()
        );
    }
}

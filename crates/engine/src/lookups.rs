//! Third-party lookups of a check: OCSP, CRL and AIA downloads.

use std::future::Future;

use tls_check_online::{AiaClient, CrlClient, OcspClient};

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

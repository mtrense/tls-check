//! Downloading CRLs (RFC 5280, HTTP `GET`).

use std::time::Duration;

use tls_check_net::{Http, HttpError, ThirdParty};

/// Largest CRL downloaded. Leaf CRLs of public CAs are mostly sharded and well below this; larger ones
/// would rarely download within the timeout anyway.
pub const MAX_CRL: usize = 20 * 1024 * 1024;

/// Downloads CRLs.
#[derive(Debug, Clone)]
pub struct CrlClient {
    http: Http,
}

impl CrlClient {
    /// A client whose downloads are limited by `timeout` each.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the HTTP client cannot be built.
    pub fn new(third_party: ThirdParty, timeout: Duration) -> Result<Self, HttpError> {
        Ok(CrlClient { http: third_party.http(timeout)? })
    }

    /// GETs the CRL at `url` (at most [`MAX_CRL`] bytes); returns the (unevaluated) DER CRL, see
    /// `tls_check_cert::evaluate_crl`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the CRL cannot be downloaded.
    pub async fn fetch(&self, url: &str) -> Result<Vec<u8>, HttpError> {
        self.http.get(url, MAX_CRL).await
    }
}

#[cfg(test)]
mod tests {
    use tls_check_net::Policy;

    use super::*;

    fn client() -> CrlClient {
        CrlClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn only_http_urls_are_fetched() {
        let result = client().fetch("ldap://crl.example.test/").await;
        assert_eq!(result, Err(HttpError::UnsupportedScheme { scheme: "ldap".into(), expected: "http" }));
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use tls_check_testkit::http_responder;

        use super::*;

        #[tokio::test]
        async fn gets_the_crl() {
            let (port, server) = http_responder(200, "application/pkix-crl", b"crl".to_vec());
            let crl = client().fetch(&format!("http://127.0.0.1:{port}/1.crl")).await;
            assert_eq!(crl.unwrap(), b"crl");
            assert_eq!(server.join().unwrap().request_line, "GET /1.crl HTTP/1.1");
        }
    }
}

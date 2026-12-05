//! Downloading CA certificates named by Authority Information Access (`caIssuers`, RFC 5280 4.2.2.1,
//! HTTP `GET`).

use std::time::Duration;

use tls_check_net::{Http, HttpError, ThirdParty};

/// Largest CA issuers download. A certificate or a PKCS#7 bundle of a few certificates is well below this.
pub const MAX_ISSUER: usize = 1024 * 1024;

/// Downloads issuer certificates.
#[derive(Debug, Clone)]
pub struct AiaClient {
    http: Http,
}

impl AiaClient {
    /// A client whose downloads are limited by `timeout` each.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the HTTP client cannot be built.
    pub fn new(third_party: ThirdParty, timeout: Duration) -> Result<Self, HttpError> {
        Ok(AiaClient { http: third_party.http(timeout)? })
    }

    /// GETs the issuer certificate(s) at `url` (at most [`MAX_ISSUER`] bytes); returns the (unparsed)
    /// download, see `tls_check_cert::MissingIssuer::issuers_in`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if nothing can be downloaded.
    pub async fn fetch(&self, url: &str) -> Result<Vec<u8>, HttpError> {
        self.http.get(url, MAX_ISSUER).await
    }
}

#[cfg(test)]
mod tests {
    use tls_check_net::Policy;

    use super::*;

    fn client() -> AiaClient {
        AiaClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn only_http_urls_are_fetched() {
        let result = client().fetch("ldap://ca.example.test/").await;
        assert_eq!(result, Err(HttpError::UnsupportedScheme { scheme: "ldap".into(), expected: "http" }));
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use tls_check_testkit::http_responder;

        use super::*;

        #[tokio::test]
        async fn gets_the_certificate() {
            let (port, server) = http_responder(200, "application/pkix-cert", b"cert".to_vec());
            let cert = client().fetch(&format!("http://127.0.0.1:{port}/i.crt")).await;
            assert_eq!(cert.unwrap(), b"cert");
            assert_eq!(server.join().unwrap().request_line, "GET /i.crt HTTP/1.1");
        }
    }
}

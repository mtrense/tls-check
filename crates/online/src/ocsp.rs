//! Querying OCSP responders (RFC 6960, HTTP `POST`).

use std::time::Duration;

use tls_check_net::{Http, HttpError, ThirdParty};

/// Queries OCSP responders.
#[derive(Debug, Clone)]
pub struct OcspClient {
    http: Http,
}

impl OcspClient {
    /// A client whose queries are limited by `timeout` each.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the HTTP client cannot be built.
    pub fn new(third_party: ThirdParty, timeout: Duration) -> Result<Self, HttpError> {
        Ok(OcspClient { http: third_party.http(timeout)? })
    }

    /// POSTs the DER `OCSPRequest` `request` to the responder at `url`; returns the (unevaluated) DER
    /// `OCSPResponse`, see `tls_check_cert::evaluate_ocsp`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the responder cannot be queried.
    pub async fn query(&self, url: &str, request: Vec<u8>) -> Result<Vec<u8>, HttpError> {
        self.http.post(url, "application/ocsp-request", request).await
    }
}

#[cfg(test)]
mod tests {
    use tls_check_net::Policy;

    use super::*;

    fn client() -> OcspClient {
        OcspClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn https_responders_are_not_queried() {
        let result = client().query("https://ocsp.example.test/", Vec::new()).await;
        assert_eq!(result, Err(HttpError::UnsupportedScheme { scheme: "https".into(), expected: "http" }));
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use tls_check_testkit::http_responder;

        use super::*;

        #[tokio::test]
        async fn posts_the_request_as_ocsp_request() {
            let (port, server) = http_responder(200, "application/ocsp-response", b"response".to_vec());
            let response = client().query(&format!("http://127.0.0.1:{port}/"), b"request".to_vec()).await;
            assert_eq!(response.unwrap(), b"response");
            let exchange = server.join().unwrap();
            assert_eq!(exchange.request_line, "POST / HTTP/1.1");
            assert_eq!(exchange.header("content-type"), Some("application/ocsp-request"));
            assert_eq!(exchange.body, b"request");
        }
    }
}

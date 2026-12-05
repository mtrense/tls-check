//! HTTP clients for third-party lookups, obtainable only through the [`ThirdParty`](crate::ThirdParty) token:
//! [`Http`] (plain HTTP, [`ThirdParty::http`](crate::ThirdParty::http)) for OCSP, CRL and AIA, and [`Https`]
//! ([`ThirdParty::https`](crate::ThirdParty::https)) for the CT log list.
//!
//! [`Http`] accepts `http://` URLs only: OCSP, CRL and AIA URLs are plain HTTP by convention (RFC 5280,
//! RFC 6960), as their TLS validation would depend on the very lookups they serve. [`Https`] accepts
//! `https://` URLs only and validates the server against the bundled Mozilla roots (`webpki-roots`), not
//! the system store, so the result does not depend on the machine.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

/// Largest response body accepted by [`Http::post`].
pub const MAX_BODY: usize = 1024 * 1024;

/// An HTTP request to a third-party host failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The URL cannot be parsed.
    InvalidUrl(String),
    /// The URL's scheme is not the one the client supports (`expected`).
    UnsupportedScheme { scheme: String, expected: &'static str },
    /// Connecting, sending or receiving failed (DNS, refused, reset, …).
    Request(String),
    /// No complete response within the timeout.
    Timeout(Duration),
    /// The server answered with a non-success status.
    Status(u16),
    /// The response body exceeds the limit (in bytes).
    TooLarge(usize),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidUrl(url) => write!(f, "invalid URL {url:?}"),
            HttpError::UnsupportedScheme { scheme, expected } => {
                write!(f, "unsupported URL scheme {scheme:?} (only {expected})")
            }
            HttpError::Request(reason) => f.write_str(reason),
            HttpError::Timeout(timeout) => write!(f, "no response within {}s", timeout.as_secs_f64()),
            HttpError::Status(status) => write!(f, "HTTP status {status}"),
            HttpError::TooLarge(limit) => write!(f, "response larger than {limit} bytes"),
        }
    }
}

impl std::error::Error for HttpError {}

/// HTTP client for third-party hosts; every request is limited by the timeout given at creation.
#[derive(Debug, Clone)]
pub struct Http {
    client: reqwest::Client,
    timeout: Duration,
}

impl Http {
    pub(crate) fn new(timeout: Duration) -> Result<Self, HttpError> {
        // Never used for TLS (`https` URLs are refused), but reqwest needs a configuration: no roots.
        Http::build(RootCertStore::empty(), timeout)
    }

    fn build(roots: RootCertStore, timeout: Duration) -> Result<Self, HttpError> {
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| HttpError::Request(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .user_agent(concat!("tls-check/", env!("CARGO_PKG_VERSION")))
            .timeout(timeout)
            .build()
            .map_err(|e| HttpError::Request(e.to_string()))?;
        Ok(Http { client, timeout })
    }

    /// POSTs `body` with `content_type` to `url`; returns the response body (at most [`MAX_BODY`] bytes) of a
    /// success status.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the URL is unusable, the request fails or times out, the status is no success or the
    /// body is too large.
    pub async fn post(&self, url: &str, content_type: &str, body: Vec<u8>) -> Result<Vec<u8>, HttpError> {
        let url = check_url(url, "http")?;
        let request = self.client.post(url).header(reqwest::header::CONTENT_TYPE, content_type).body(body);
        self.send(request, MAX_BODY).await
    }

    /// GETs `url`; returns the response body (at most `max_body` bytes) of a success status.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the URL is unusable, the request fails or times out, the status is no success or the
    /// body is too large.
    pub async fn get(&self, url: &str, max_body: usize) -> Result<Vec<u8>, HttpError> {
        let url = check_url(url, "http")?;
        self.send(self.client.get(url), max_body).await
    }

    async fn send(&self, request: reqwest::RequestBuilder, max_body: usize) -> Result<Vec<u8>, HttpError> {
        let mut response = request.send().await.map_err(|e| self.error(&e))?;
        if !response.status().is_success() {
            return Err(HttpError::Status(response.status().as_u16()));
        }
        if response.content_length().is_some_and(|length| length > max_body as u64) {
            return Err(HttpError::TooLarge(max_body));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| self.error(&e))? {
            if body.len() + chunk.len() > max_body {
                return Err(HttpError::TooLarge(max_body));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn error(&self, e: &reqwest::Error) -> HttpError {
        if e.is_timeout() {
            return HttpError::Timeout(self.timeout);
        }
        // reqwest's own message is generic ("error sending request"); the source chain names the cause.
        let mut message = e.to_string();
        let mut source = std::error::Error::source(e);
        while let Some(cause) = source {
            message = format!("{message}: {cause}");
            source = cause.source();
        }
        HttpError::Request(message)
    }
}

/// HTTPS client for third-party hosts (the CT log list); servers are validated against the bundled Mozilla
/// roots, every request is limited by the timeout given at creation.
#[derive(Debug, Clone)]
pub struct Https {
    http: Http,
}

impl Https {
    pub(crate) fn new(timeout: Duration) -> Result<Self, HttpError> {
        Https::with_roots(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }, timeout)
    }

    fn with_roots(roots: RootCertStore, timeout: Duration) -> Result<Self, HttpError> {
        Ok(Https { http: Http::build(roots, timeout)? })
    }

    /// GETs `url`; returns the response body (at most `max_body` bytes) of a success status.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the URL is unusable, the request fails (also if the server's certificate is not
    /// trusted) or times out, the status is no success or the body is too large.
    pub async fn get(&self, url: &str, max_body: usize) -> Result<Vec<u8>, HttpError> {
        let url = check_url(url, "https")?;
        self.http.send(self.http.client.get(url), max_body).await
    }
}

fn check_url(url: &str, expected: &'static str) -> Result<reqwest::Url, HttpError> {
    let parsed = reqwest::Url::parse(url).map_err(|_| HttpError::InvalidUrl(url.to_owned()))?;
    if parsed.scheme() != expected {
        return Err(HttpError::UnsupportedScheme { scheme: parsed.scheme().to_owned(), expected });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Policy;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn http() -> Http {
        Policy::Online.third_party().unwrap().http(TIMEOUT).unwrap()
    }

    #[tokio::test]
    async fn rejects_invalid_urls_and_other_schemes() {
        let http = http();
        assert_eq!(
            http.post("not a url", "a/b", Vec::new()).await,
            Err(HttpError::InvalidUrl("not a url".into()))
        );
        assert_eq!(
            http.post("https://ocsp.example.test/", "a/b", Vec::new()).await,
            Err(HttpError::UnsupportedScheme { scheme: "https".into(), expected: "http" })
        );
        assert_eq!(
            http.get("ldap://crl.example.test/", 1).await,
            Err(HttpError::UnsupportedScheme { scheme: "ldap".into(), expected: "http" })
        );
    }

    #[tokio::test]
    async fn https_rejects_invalid_urls_and_plain_http() {
        let https = Policy::Online.third_party().unwrap().https(TIMEOUT).unwrap();
        assert_eq!(https.get("not a url", 1).await, Err(HttpError::InvalidUrl("not a url".into())));
        assert_eq!(
            https.get("http://ct.example.test/log_list.json", 1).await,
            Err(HttpError::UnsupportedScheme { scheme: "http".into(), expected: "https" })
        );
    }

    #[test]
    fn error_messages() {
        let messages = [
            (HttpError::InvalidUrl("x".into()), "invalid URL \"x\""),
            (
                HttpError::UnsupportedScheme { scheme: "ftp".into(), expected: "http" },
                "unsupported URL scheme \"ftp\" (only http)",
            ),
            (HttpError::Request("connection refused".into()), "connection refused"),
            (HttpError::Timeout(Duration::from_millis(1500)), "no response within 1.5s"),
            (HttpError::Status(503), "HTTP status 503"),
            (HttpError::TooLarge(1024), "response larger than 1024 bytes"),
        ];
        for (error, message) in messages {
            assert_eq!(error.to_string(), message);
        }
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use tls_check_testkit::{self as testkit, http_responder, https_responder};

        use super::*;

        fn tls_server(pki: &testkit::Pki) -> Arc<rustls::ServerConfig> {
            testkit::server_config(pki.identity(&[&pki.leaf, &pki.intermediate]), &[&testkit::TLS13])
        }

        #[tokio::test]
        async fn https_gets_from_a_server_trusted_by_the_roots() {
            let pki = testkit::Pki::new(&["localhost"]);
            let (port, server) = https_responder(tls_server(&pki), 200, "application/json", b"{}".to_vec());
            let mut roots = RootCertStore::empty();
            roots.add(pki.root.clone()).unwrap();
            let https = Https::with_roots(roots, TIMEOUT).unwrap();
            let body = https.get(&format!("https://localhost:{port}/log_list.json"), 2).await.unwrap();
            assert_eq!(body, b"{}");
            let exchange = server.join().unwrap();
            assert_eq!(exchange.request_line, "GET /log_list.json HTTP/1.1");
            assert!(exchange.header("user-agent").unwrap().starts_with("tls-check/"));
        }

        #[tokio::test]
        async fn https_rejects_a_server_not_trusted_by_the_mozilla_roots() {
            let pki = testkit::Pki::new(&["localhost"]);
            let (port, _server) = https_responder(tls_server(&pki), 200, "application/json", b"{}".to_vec());
            let https = Policy::Online.third_party().unwrap().https(TIMEOUT).unwrap();
            let result = https.get(&format!("https://localhost:{port}/"), 2).await;
            assert!(
                matches!(&result, Err(HttpError::Request(m)) if m.contains("UnknownIssuer")),
                "{result:?}"
            );
        }

        #[tokio::test]
        async fn posts_the_body_and_returns_the_response() {
            let (port, server) = http_responder(200, "application/ocsp-response", b"answer".to_vec());
            let url = format!("http://127.0.0.1:{port}/ocsp");
            let body = http().post(&url, "application/ocsp-request", b"question".to_vec()).await.unwrap();
            assert_eq!(body, b"answer");
            let exchange = server.join().unwrap();
            assert_eq!(exchange.request_line, "POST /ocsp HTTP/1.1");
            assert_eq!(exchange.header("content-type"), Some("application/ocsp-request"));
            assert!(exchange.header("user-agent").unwrap().starts_with("tls-check/"));
            assert_eq!(exchange.body, b"question");
        }

        #[tokio::test]
        async fn error_status() {
            let (port, _server) = http_responder(503, "text/plain", b"busy".to_vec());
            let result = http().post(&format!("http://127.0.0.1:{port}/"), "a/b", Vec::new()).await;
            assert_eq!(result, Err(HttpError::Status(503)));
        }

        #[tokio::test]
        async fn too_large_body() {
            let (port, _server) = http_responder(200, "a/b", vec![0; MAX_BODY + 1]);
            let result = http().post(&format!("http://127.0.0.1:{port}/"), "a/b", Vec::new()).await;
            assert_eq!(result, Err(HttpError::TooLarge(MAX_BODY)));
        }

        #[tokio::test]
        async fn gets_the_url_and_returns_the_response() {
            let (port, server) = http_responder(200, "application/pkix-crl", b"list".to_vec());
            let body = http().get(&format!("http://127.0.0.1:{port}/a.crl"), 4).await.unwrap();
            assert_eq!(body, b"list");
            let exchange = server.join().unwrap();
            assert_eq!(exchange.request_line, "GET /a.crl HTTP/1.1");
            assert!(exchange.header("user-agent").unwrap().starts_with("tls-check/"));
        }

        #[tokio::test]
        async fn get_limits_the_body() {
            let (port, _server) = http_responder(200, "a/b", vec![0; 5]);
            let result = http().get(&format!("http://127.0.0.1:{port}/"), 4).await;
            assert_eq!(result, Err(HttpError::TooLarge(4)));
        }

        #[tokio::test]
        async fn refused_connection() {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let result = http().post(&format!("http://127.0.0.1:{port}/"), "a/b", Vec::new()).await;
            assert!(matches!(&result, Err(HttpError::Request(m)) if m.contains("refused")), "{result:?}");
        }
    }
}

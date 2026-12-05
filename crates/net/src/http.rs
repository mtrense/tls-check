//! Plain-HTTP client for third-party lookups (OCSP, later CRL and AIA), obtainable only through
//! [`ThirdParty::http`](crate::ThirdParty::http).
//!
//! Only `http://` URLs are supported: OCSP, CRL and AIA URLs are plain HTTP by convention (RFC 5280,
//! RFC 6960), as their TLS validation would depend on the very lookups they serve.

use std::fmt;
use std::time::Duration;

/// Largest response body accepted.
pub const MAX_BODY: usize = 1024 * 1024;

/// An HTTP request to a third-party host failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The URL cannot be parsed.
    InvalidUrl(String),
    /// The URL's scheme is not `http`.
    UnsupportedScheme(String),
    /// Connecting, sending or receiving failed (DNS, refused, reset, …).
    Request(String),
    /// No complete response within the timeout.
    Timeout(Duration),
    /// The server answered with a non-success status.
    Status(u16),
    /// The response body exceeds [`MAX_BODY`].
    TooLarge,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidUrl(url) => write!(f, "invalid URL {url:?}"),
            HttpError::UnsupportedScheme(scheme) => {
                write!(f, "unsupported URL scheme {scheme:?} (only http)")
            }
            HttpError::Request(reason) => f.write_str(reason),
            HttpError::Timeout(timeout) => write!(f, "no response within {}s", timeout.as_secs_f64()),
            HttpError::Status(status) => write!(f, "HTTP status {status}"),
            HttpError::TooLarge => write!(f, "response larger than {MAX_BODY} bytes"),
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
        let client = reqwest::Client::builder()
            .user_agent(concat!("tls-check/", env!("CARGO_PKG_VERSION")))
            .timeout(timeout)
            .build()
            .map_err(|e| HttpError::Request(e.to_string()))?;
        Ok(Http { client, timeout })
    }

    /// POSTs `body` with `content_type` to `url`; returns the response body of a success status.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the URL is unusable, the request fails or times out, the status is no success or the
    /// body is too large.
    pub async fn post(&self, url: &str, content_type: &str, body: Vec<u8>) -> Result<Vec<u8>, HttpError> {
        let url = check_url(url)?;
        let request = self.client.post(url).header(reqwest::header::CONTENT_TYPE, content_type).body(body);
        let mut response = request.send().await.map_err(|e| self.error(&e))?;
        if !response.status().is_success() {
            return Err(HttpError::Status(response.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| self.error(&e))? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(HttpError::TooLarge);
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

fn check_url(url: &str) -> Result<reqwest::Url, HttpError> {
    let parsed = reqwest::Url::parse(url).map_err(|_| HttpError::InvalidUrl(url.to_owned()))?;
    if parsed.scheme() != "http" {
        return Err(HttpError::UnsupportedScheme(parsed.scheme().to_owned()));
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
            Err(HttpError::UnsupportedScheme("https".into()))
        );
    }

    #[test]
    fn error_messages() {
        let messages = [
            (HttpError::InvalidUrl("x".into()), "invalid URL \"x\""),
            (HttpError::UnsupportedScheme("ftp".into()), "unsupported URL scheme \"ftp\" (only http)"),
            (HttpError::Request("connection refused".into()), "connection refused"),
            (HttpError::Timeout(Duration::from_millis(1500)), "no response within 1.5s"),
            (HttpError::Status(503), "HTTP status 503"),
            (HttpError::TooLarge, "response larger than 1048576 bytes"),
        ];
        for (error, message) in messages {
            assert_eq!(error.to_string(), message);
        }
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use tls_check_testkit::http_responder;

        use super::*;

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
            assert_eq!(result, Err(HttpError::TooLarge));
        }

        #[tokio::test]
        async fn refused_connection() {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let result = http().post(&format!("http://127.0.0.1:{port}/"), "a/b", Vec::new()).await;
            assert!(matches!(&result, Err(HttpError::Request(m)) if m.contains("refused")), "{result:?}");
        }
    }
}

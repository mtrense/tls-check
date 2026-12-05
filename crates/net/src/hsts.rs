//! The HSTS request to the target: one `HEAD /` over HTTP/1.1 on an established (TLS) stream, returning the
//! response's status and headers. No redirect is followed and no body is read.

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::tcp::format_duration;

/// Largest response head (status line and headers) accepted, in bytes.
pub const MAX_HEAD: usize = 64 * 1024;

/// Status and headers of the response to [`head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    /// Header names in lower case, values without surrounding whitespace, in the order sent.
    pub headers: Vec<(String, String)>,
}

impl ResponseHead {
    /// The value of the first header named `name` (lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// The `HEAD /` request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadError {
    /// Sending or receiving failed (reset, TLS alert, …).
    Io(String),
    /// The connection was closed before the response head was complete.
    Closed,
    /// No complete response head within the timeout.
    Timeout(Duration),
    /// The response is not HTTP/1.x (or malformed).
    Malformed(String),
    /// The response head exceeds [`MAX_HEAD`].
    TooLarge,
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HEAD /: ")?;
        match self {
            HeadError::Io(message) => f.write_str(message),
            HeadError::Closed => f.write_str("connection closed before the response was complete"),
            HeadError::Timeout(timeout) => write!(f, "no response within {}", format_duration(*timeout)),
            HeadError::Malformed(reason) => write!(f, "not an HTTP/1.x response ({reason})"),
            HeadError::TooLarge => write!(f, "response headers larger than {MAX_HEAD} bytes"),
        }
    }
}

impl std::error::Error for HeadError {}

/// Sends `HEAD / HTTP/1.1` with `Host: <host>` (and `Connection: close`) on `stream` and reads the response
/// head, all within `timeout`. `host` is the `Host` header value as is (with the port if not the default).
///
/// # Errors
///
/// [`HeadError`] if sending or receiving fails, times out, or the response is not a valid HTTP/1.x head.
pub async fn head<S>(stream: S, host: &str, timeout: Duration) -> Result<ResponseHead, HeadError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, exchange(stream, host)).await.map_err(|_| HeadError::Timeout(timeout))?
}

async fn exchange<S>(mut stream: S, host: &str) -> Result<ResponseHead, HeadError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tls-check/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(request.as_bytes()).await.map_err(|e| io_error(&e))?;
    stream.flush().await.map_err(|e| io_error(&e))?;
    let mut received = Vec::new();
    let mut buf = [0; 4096];
    loop {
        if let Some(end) = head_end(&received) {
            return parse(&received[..end]);
        }
        if received.len() > MAX_HEAD {
            return Err(HeadError::TooLarge);
        }
        match stream.read(&mut buf).await {
            Ok(0) => return Err(HeadError::Closed),
            Ok(n) => received.extend_from_slice(&buf[..n]),
            // A TLS peer closing without `close_notify`.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(HeadError::Closed),
            Err(e) => return Err(io_error(&e)),
        }
    }
}

fn io_error(error: &std::io::Error) -> HeadError {
    HeadError::Io(error.to_string())
}

/// The length of the response head in `received` (up to the empty line ending it), if complete; lines may
/// end in a bare LF.
fn head_end(received: &[u8]) -> Option<usize> {
    let mut start = 0;
    for (i, &byte) in received.iter().enumerate() {
        if byte == b'\n' {
            let line = &received[start..i];
            if line.is_empty() || line == b"\r" {
                return Some(start);
            }
            start = i + 1;
        }
    }
    None
}

/// Parses the status line and headers of `head` (without the empty line ending it).
fn parse(head: &[u8]) -> Result<ResponseHead, HeadError> {
    let malformed = |reason: &str| HeadError::Malformed(reason.to_owned());
    if head.len() > MAX_HEAD {
        return Err(HeadError::TooLarge);
    }
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line));
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    if !version.starts_with("HTTP/1.") {
        let shown: String = status_line.chars().take(40).collect();
        return Err(HeadError::Malformed(format!("status line {shown:?}")));
    }
    let status = match code.parse::<u16>() {
        Ok(status) if code.len() == 3 && (100..1000).contains(&status) => status,
        _ => return Err(malformed("invalid status code")),
    };
    let mut headers = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(|| malformed("header line without colon"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(ResponseHead { status, headers })
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    /// Runs [`head`] against a server answering with `response` (then closing); returns the result and the
    /// request the server received.
    async fn exchange_with(response: &'static [u8]) -> (Result<ResponseHead, HeadError>, String) {
        let (client, mut server) = duplex(256 * 1024);
        let server = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match server.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let _ = server.write_all(response).await;
            String::from_utf8(request).unwrap()
        });
        let result = head(client, "example.com", TIMEOUT).await;
        (result, server.await.unwrap())
    }

    #[tokio::test]
    async fn sends_a_head_request_for_the_root() {
        let (_, request) = exchange_with(b"HTTP/1.1 200 OK\r\n\r\n").await;
        let lines: Vec<_> = request.split("\r\n").collect();
        assert_eq!(lines[0], "HEAD / HTTP/1.1");
        assert!(lines.contains(&"Host: example.com"), "{request:?}");
        assert!(lines.contains(&"Connection: close"), "{request:?}");
        assert!(lines.iter().any(|l| l.starts_with("User-Agent: tls-check/")), "{request:?}");
        assert!(request.ends_with("\r\n\r\n"), "{request:?}");
    }

    #[tokio::test]
    async fn returns_status_and_headers() {
        let (result, _) = exchange_with(
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.example.com/\r\n\
              Strict-Transport-Security:  max-age=63072000; preload \r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let response = result.unwrap();
        assert_eq!(response.status, 301);
        assert_eq!(response.header("strict-transport-security"), Some("max-age=63072000; preload"));
        assert_eq!(response.header("location"), Some("https://www.example.com/"));
        assert_eq!(response.headers.len(), 3);
    }

    #[tokio::test]
    async fn header_returns_the_first_of_repeated_headers() {
        let (result, _) = exchange_with(
            b"HTTP/1.0 200 OK\r\nstrict-transport-security: max-age=1\r\n\
              Strict-Transport-Security: max-age=2\r\n\r\n",
        )
        .await;
        assert_eq!(result.unwrap().header("strict-transport-security"), Some("max-age=1"));
    }

    #[tokio::test]
    async fn accepts_bare_line_feeds() {
        let (result, _) = exchange_with(b"HTTP/1.1 200 OK\nServer: x\n\n").await;
        assert_eq!(result.unwrap().header("server"), Some("x"));
    }

    #[tokio::test]
    async fn closed_before_the_end_of_the_head() {
        let (result, _) = exchange_with(b"HTTP/1.1 200 OK\r\nServer: x\r\n").await;
        assert_eq!(result, Err(HeadError::Closed));
    }

    #[tokio::test]
    async fn rejects_non_http_responses() {
        let (result, _) = exchange_with(b"220 smtp.example.com ESMTP\r\n\r\n").await;
        assert!(matches!(result, Err(HeadError::Malformed(_))), "{result:?}");
        let (result, _) = exchange_with(b"HTTP/1.1 abc OK\r\n\r\n").await;
        assert!(matches!(result, Err(HeadError::Malformed(_))), "{result:?}");
        let (result, _) = exchange_with(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n").await;
        assert!(matches!(result, Err(HeadError::Malformed(_))), "{result:?}");
    }

    #[tokio::test]
    async fn rejects_oversized_heads() {
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        while response.len() <= MAX_HEAD {
            response.extend_from_slice(b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        response.extend_from_slice(b"\r\n");
        let (result, _) = exchange_with(response.leak()).await;
        assert_eq!(result, Err(HeadError::TooLarge));
    }

    #[tokio::test(start_paused = true)]
    async fn times_out_without_a_response() {
        let (client, _server) = duplex(1024);
        let result = head(client, "example.com", TIMEOUT).await;
        assert_eq!(result, Err(HeadError::Timeout(TIMEOUT)));
        assert_eq!(result.unwrap_err().to_string(), "HEAD /: no response within 5s");
    }
}

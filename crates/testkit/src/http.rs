//! One-shot HTTP servers on loopback: plain HTTP (OCSP responder, CRL/AIA hosts) and HTTPS (CT log list).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// What the client sent to an [`http_responder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpExchange {
    /// E.g. `POST /ocsp HTTP/1.1`.
    pub request_line: String,
    /// Header names in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpExchange {
    /// The value of header `name` (lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// Answers one HTTP request on a fresh `127.0.0.1` port from a separate thread with `status`,
/// `content_type` and `body`; returns the port and the thread, which yields what the client sent.
pub fn http_responder(status: u16, content_type: &str, body: Vec<u8>) -> (u16, JoinHandle<HttpExchange>) {
    let listener = HttpListener::bind();
    (listener.port(), listener.respond(status, content_type, body))
}

/// Like [`http_responder`], but over TLS with `config` (e.g. [`server_config`](crate::server_config)).
pub fn https_responder(
    config: Arc<ServerConfig>,
    status: u16,
    content_type: &str,
    body: Vec<u8>,
) -> (u16, JoinHandle<HttpExchange>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let head = response_head(status, content_type, body.len());
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
        let exchange = exchange(&mut stream, &head, &body);
        stream.conn.send_close_notify();
        let _ = stream.flush();
        exchange
    });
    (port, server)
}

fn response_head(status: u16, content_type: &str, length: usize) -> String {
    format!(
        "HTTP/1.1 {status} Status\r\nContent-Type: {content_type}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )
}

/// A bound loopback port that answers one HTTP request once told what to answer; for responses that depend
/// on the port (e.g. an OCSP response about a certificate naming the responder's URL).
#[derive(Debug)]
pub struct HttpListener(TcpListener);

impl HttpListener {
    /// Binds a fresh `127.0.0.1` port.
    pub fn bind() -> Self {
        HttpListener(TcpListener::bind("127.0.0.1:0").unwrap())
    }

    pub fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    /// Answers one request from a separate thread, see [`http_responder`].
    pub fn respond(self, status: u16, content_type: &str, body: Vec<u8>) -> JoinHandle<HttpExchange> {
        let listener = self.0;
        let head = response_head(status, content_type, body.len());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            exchange(&mut stream, &head, &body)
        })
    }
}

/// Reads one request from `stream` and answers it with `head` and `body`.
fn exchange(stream: &mut (impl Read + Write), head: &str, body: &[u8]) -> HttpExchange {
    let mut received = Vec::new();
    let mut buf = [0; 4096];
    let header_end = loop {
        if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "client closed before the end of the request head");
        received.extend_from_slice(&buf[..n]);
    };
    let head_text = String::from_utf8(received[..header_end].to_vec()).unwrap();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap().to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize =
        headers.iter().find(|(n, _)| n == "content-length").map_or(0, |(_, v)| v.parse().unwrap());
    let mut body_received = received[header_end + 4..].to_vec();
    while body_received.len() < length {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "client closed before the end of the request body");
        body_received.extend_from_slice(&buf[..n]);
    }
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    HttpExchange { request_line, headers, body: body_received }
}

//! STARTTLS: a plaintext dialog on a fresh connection that upgrades it to TLS.
//!
//! [`upgrade`] runs a protocol dialog (EHLO/STARTTLS, STLS, `SSLRequest`, …) on a [`Conversation`] and hands back
//! the stream, ready for [`crate::handshake`]. The conversation buffers what it reads; data the server sent
//! after its "go ahead" reply and before the TLS handshake is rejected ([`StartTlsError::TrailingData`]) instead
//! of being dropped or passed on, since it could only be injected plaintext (cf. CVE-2011-0411).

use std::fmt;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::tcp::format_duration;

mod ftp;
mod imap;
mod ldap;
mod pop3;
mod postgres;
mod reply;
mod smtp;
mod xmpp;

pub use ftp::ftp;
pub use imap::imap;
pub use ldap::ldap;
pub use pop3::pop3;
pub use postgres::postgres;
pub use smtp::smtp;
pub use xmpp::xmpp;

/// Longest reply unit (line, tag, …) a dialog accepts; protects against servers streaming without delimiter.
pub const MAX_REPLY: usize = 16 * 1024;

/// The plaintext dialog failed; the connection cannot be upgraded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartTlsError {
    /// The dialog did not finish within the timeout.
    Timeout(Duration),
    /// The server closed the connection during the dialog.
    Closed,
    /// Transport failure: connection reset, …
    Io { kind: io::ErrorKind, message: String },
    /// A reply unit exceeded [`MAX_REPLY`] bytes without its delimiter.
    TooLong(usize),
    /// The server does not offer STARTTLS (capability missing or the upgrade command refused); the reply as
    /// received.
    NotOffered(String),
    /// The server answered something the protocol does not allow at this point.
    Unexpected(String),
    /// The server sent this many bytes after accepting the upgrade, before the TLS handshake.
    TrailingData(usize),
}

impl fmt::Display for StartTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("STARTTLS: ")?;
        match self {
            StartTlsError::Timeout(timeout) => write!(f, "timed out after {}", format_duration(*timeout)),
            StartTlsError::Closed => f.write_str("connection closed by the server"),
            StartTlsError::Io { message, .. } => f.write_str(message),
            StartTlsError::TooLong(limit) => write!(f, "server reply longer than {limit} bytes"),
            StartTlsError::NotOffered(reply) => write!(f, "not offered by the server: {reply:?}"),
            StartTlsError::Unexpected(reply) => write!(f, "unexpected server reply: {reply:?}"),
            StartTlsError::TrailingData(n) => {
                write!(f, "server sent {n} unexpected bytes before the TLS handshake")
            }
        }
    }
}

impl std::error::Error for StartTlsError {}

impl From<io::Error> for StartTlsError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => StartTlsError::Closed,
            kind => StartTlsError::Io { kind, message: error.to_string() },
        }
    }
}

/// Plaintext side of a connection during a STARTTLS dialog: buffered reads by delimiter or length, writes.
#[derive(Debug)]
pub struct Conversation<S> {
    stream: S,
    /// Received but not yet consumed.
    buffer: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conversation<S> {
    fn new(stream: S) -> Self {
        Conversation { stream, buffer: Vec::new() }
    }

    /// Writes `bytes` completely and flushes.
    ///
    /// # Errors
    ///
    /// [`StartTlsError::Io`] / [`StartTlsError::Closed`] on transport failure.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), StartTlsError> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Reads up to and including the next `delimiter`; the result ends with it.
    ///
    /// # Errors
    ///
    /// [`StartTlsError::Closed`] if the server closes first, [`StartTlsError::TooLong`] after [`MAX_REPLY`]
    /// bytes without delimiter.
    pub async fn read_until(&mut self, delimiter: u8) -> Result<Vec<u8>, StartTlsError> {
        let mut searched = 0;
        loop {
            if let Some(pos) = self.buffer[searched..].iter().position(|&b| b == delimiter) {
                return Ok(self.buffer.drain(..=searched + pos).collect());
            }
            searched = self.buffer.len();
            if searched >= MAX_REPLY {
                return Err(StartTlsError::TooLong(MAX_REPLY));
            }
            self.fill().await?;
        }
    }

    /// Reads the next line without its line ending (`\n` or `\r\n`); invalid UTF-8 is replaced.
    ///
    /// # Errors
    ///
    /// As [`Conversation::read_until`].
    pub async fn read_line(&mut self) -> Result<String, StartTlsError> {
        let mut line = self.read_until(b'\n').await?;
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Reads exactly `n` bytes (binary protocols: PostgreSQL, LDAP).
    ///
    /// # Errors
    ///
    /// [`StartTlsError::Closed`] if the server closes first, [`StartTlsError::TooLong`] if `n` exceeds
    /// [`MAX_REPLY`].
    pub async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, StartTlsError> {
        if n > MAX_REPLY {
            return Err(StartTlsError::TooLong(MAX_REPLY));
        }
        while self.buffer.len() < n {
            self.fill().await?;
        }
        Ok(self.buffer.drain(..n).collect())
    }

    /// Appends whatever the server sends next to the buffer.
    async fn fill(&mut self) -> Result<(), StartTlsError> {
        let mut chunk = [0; 4096];
        match self.stream.read(&mut chunk).await? {
            0 => Err(StartTlsError::Closed),
            n => {
                self.buffer.extend_from_slice(&chunk[..n]);
                Ok(())
            }
        }
    }

    /// The stream for the TLS handshake.
    fn into_stream(self) -> Result<S, StartTlsError> {
        match self.buffer.len() {
            0 => Ok(self.stream),
            n => Err(StartTlsError::TrailingData(n)),
        }
    }
}

/// Runs `dialog` on `stream` and returns the stream ready for the TLS handshake.
///
/// `dialog` ends after the server's go-ahead reply; anything else already received at that point is an
/// error. The whole dialog is limited by `timeout`.
///
/// # Errors
///
/// The dialog's [`StartTlsError`], [`StartTlsError::Timeout`] or [`StartTlsError::TrailingData`].
pub async fn upgrade<S, D>(stream: S, timeout: Duration, dialog: D) -> Result<S, StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: AsyncFnOnce(&mut Conversation<S>) -> Result<(), StartTlsError>,
{
    let mut conversation = Conversation::new(stream);
    tokio::time::timeout(timeout, dialog(&mut conversation))
        .await
        .map_err(|_| StartTlsError::Timeout(timeout))??;
    conversation.into_stream()
}

/// Scripted fake servers for the protocol dialog tests.
#[cfg(test)]
mod script {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{StartTlsError, upgrade};

    /// One step of a fake server.
    #[derive(Debug, Clone, Copy)]
    pub(super) enum Step {
        /// The server sends these bytes.
        Send(&'static [u8]),
        /// The server waits for this many bytes from the client (compared afterwards, see [`run`]).
        Expect(&'static [u8]),
    }

    /// Runs `dialog` through [`upgrade`] against a server playing `steps`; returns the dialog's result and
    /// whether the client sent exactly the expected bytes (all `Expect` steps concatenated, nothing more).
    pub(super) async fn run<D>(steps: &[Step], dialog: D) -> (Result<(), StartTlsError>, String, String)
    where
        D: AsyncFnOnce(&mut super::Conversation<tokio::io::DuplexStream>) -> Result<(), StartTlsError>,
    {
        let (client, mut server) = duplex(64 * 1024);
        let script = steps.to_vec();
        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            for step in script {
                match step {
                    Step::Send(bytes) => {
                        if server.write_all(bytes).await.is_err() {
                            break;
                        }
                    }
                    Step::Expect(bytes) => {
                        let mut buf = vec![0; bytes.len()];
                        let Ok(n) = read_up_to(&mut server, &mut buf).await else { break };
                        received.extend_from_slice(&buf[..n]);
                        if n < bytes.len() {
                            break;
                        }
                    }
                }
            }
            // Whatever else the client sends until it closes.
            let _ = server.read_to_end(&mut received).await;
            received
        });
        let result = upgrade(client, Duration::from_secs(5), dialog).await.map(drop);
        let received = server.await.expect("server task");
        let expected: Vec<u8> = steps
            .iter()
            .filter_map(|s| match s {
                Step::Expect(b) => Some(*b),
                Step::Send(_) => None,
            })
            .flatten()
            .copied()
            .collect();
        (
            result,
            String::from_utf8_lossy(&received).into_owned(),
            String::from_utf8_lossy(&expected).into_owned(),
        )
    }

    /// Reads until `buf` is full or the client closes; returns the number of bytes read.
    async fn read_up_to(stream: &mut tokio::io::DuplexStream, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match stream.read(&mut buf[filled..]).await? {
                0 => break,
                n => filled += n,
            }
        }
        Ok(filled)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tls_check_model::Host;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, duplex};

    use super::*;
    use crate::tls::{HandshakeOptions, handshake};

    const TIMEOUT: Duration = Duration::from_secs(5);

    /// Client end of a server that writes `bytes` and keeps the connection open (until the client drops).
    fn server_sending(bytes: &'static [u8]) -> DuplexStream {
        let (client, mut server) = duplex(64 * 1024);
        tokio::spawn(async move {
            server.write_all(bytes).await.unwrap();
            // Keep the connection open until the client is done.
            let _ = server.read(&mut [0; 1]).await;
        });
        client
    }

    async fn read_lines(bytes: &'static [u8], n: usize) -> Result<Vec<String>, StartTlsError> {
        let mut lines = Vec::new();
        upgrade(server_sending(bytes), TIMEOUT, async |c| {
            for _ in 0..n {
                lines.push(c.read_line().await?);
            }
            Ok(())
        })
        .await?;
        Ok(lines)
    }

    #[tokio::test]
    async fn lines_are_split_and_line_endings_removed() {
        let lines = read_lines(b"220 ready\r\n250-a\n250 b\r\n\r\n", 4).await.unwrap();
        assert_eq!(lines, ["220 ready", "250-a", "250 b", ""]);
    }

    #[tokio::test]
    async fn invalid_utf8_is_replaced() {
        assert_eq!(read_lines(b"a\xffb\r\n", 1).await.unwrap(), ["a\u{fffd}b"]);
    }

    #[tokio::test]
    async fn unconsumed_data_before_the_handshake_is_rejected() {
        // E.g. a man in the middle appending a reply to the server's go-ahead.
        assert_eq!(
            read_lines(b"220 go ahead\r\n250 injected\r\n", 1).await,
            Err(StartTlsError::TrailingData(14))
        );
    }

    #[tokio::test]
    async fn closing_during_the_dialog_is_an_error() {
        let closing = |bytes: &'static [u8]| {
            let (client, mut server) = duplex(1024);
            tokio::spawn(async move { server.write_all(bytes).await });
            client
        };
        let result = upgrade(closing(b""), TIMEOUT, async |c| c.read_line().await.map(drop)).await;
        assert_eq!(result.unwrap_err(), StartTlsError::Closed);
        let result = upgrade(closing(b"partial"), TIMEOUT, async |c| c.read_line().await.map(drop)).await;
        assert_eq!(result.unwrap_err(), StartTlsError::Closed);
        let result = upgrade(closing(b"\x4e"), TIMEOUT, async |c| c.read_exact(2).await.map(drop)).await;
        assert_eq!(result.unwrap_err(), StartTlsError::Closed);
    }

    #[tokio::test]
    async fn overlong_replies_are_rejected() {
        static LONG: [u8; MAX_REPLY + 1] = [b'x'; MAX_REPLY + 1];
        let result = upgrade(server_sending(&LONG), TIMEOUT, async |c| c.read_line().await.map(drop)).await;
        assert_eq!(result.unwrap_err(), StartTlsError::TooLong(MAX_REPLY));
        let result =
            upgrade(server_sending(b""), TIMEOUT, async |c| c.read_exact(MAX_REPLY + 1).await.map(drop))
                .await;
        assert_eq!(result.unwrap_err(), StartTlsError::TooLong(MAX_REPLY));
    }

    #[tokio::test]
    async fn a_line_of_exactly_the_limit_is_accepted() {
        static LINE: [u8; MAX_REPLY] = {
            let mut line = [b'x'; MAX_REPLY];
            line[MAX_REPLY - 1] = b'\n';
            line
        };
        let lines = read_lines(&LINE, 1).await.unwrap();
        assert_eq!(lines[0].len(), MAX_REPLY - 1);
    }

    #[tokio::test]
    async fn binary_reads_and_delimiters_share_the_buffer() {
        let mut got = (Vec::new(), Vec::new(), Vec::new());
        upgrade(server_sending(b"S<proceed/><x/>"), TIMEOUT, async |c| {
            got = (c.read_exact(1).await?, c.read_until(b'>').await?, c.read_until(b'>').await?);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(got, (b"S".to_vec(), b"<proceed/>".to_vec(), b"<x/>".to_vec()));
    }

    #[tokio::test]
    async fn dialog_errors_are_passed_on() {
        let result = upgrade(server_sending(b"502 no\r\n"), TIMEOUT, async |c| {
            Err(StartTlsError::NotOffered(c.read_line().await?))
        })
        .await;
        assert_eq!(result.unwrap_err(), StartTlsError::NotOffered("502 no".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_dialog_is_limited_by_the_timeout() {
        let timeout = Duration::from_secs(3);
        let result = upgrade(server_sending(b"220 ready\r\n"), timeout, async |c| {
            c.read_line().await?;
            c.read_line().await.map(drop)
        })
        .await;
        assert_eq!(result.unwrap_err(), StartTlsError::Timeout(timeout));
    }

    #[tokio::test]
    async fn sending_to_a_closed_connection_is_an_error() {
        let (client, server) = duplex(1024);
        drop(server);
        let result = upgrade(client, TIMEOUT, async |c| c.send(b"EHLO x\r\n").await).await;
        assert!(
            matches!(result, Err(StartTlsError::Io { kind: io::ErrorKind::BrokenPipe, .. })),
            "{result:?}"
        );
    }

    #[test]
    fn io_errors_are_converted() {
        assert_eq!(StartTlsError::from(io::Error::from(io::ErrorKind::UnexpectedEof)), StartTlsError::Closed);
        assert_eq!(
            StartTlsError::from(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
            StartTlsError::Io { kind: io::ErrorKind::ConnectionReset, message: "reset".to_owned() }
        );
    }

    #[test]
    fn messages() {
        for (error, message) in [
            (StartTlsError::Timeout(Duration::from_secs(2)), "STARTTLS: timed out after 2s"),
            (StartTlsError::Closed, "STARTTLS: connection closed by the server"),
            (
                StartTlsError::Io { kind: io::ErrorKind::ConnectionReset, message: "reset".to_owned() },
                "STARTTLS: reset",
            ),
            (StartTlsError::TooLong(16384), "STARTTLS: server reply longer than 16384 bytes"),
            (
                StartTlsError::NotOffered("502 no".to_owned()),
                "STARTTLS: not offered by the server: \"502 no\"",
            ),
            (StartTlsError::Unexpected("x".to_owned()), "STARTTLS: unexpected server reply: \"x\""),
            (
                StartTlsError::TrailingData(3),
                "STARTTLS: server sent 3 unexpected bytes before the TLS handshake",
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }

    /// End to end: a line-based dialog, then a real TLS handshake on the same connection.
    #[tokio::test]
    async fn the_upgraded_stream_carries_the_tls_handshake() {
        let identity = tls_check_testkit::self_signed(&["mail.example"]);
        let config = tls_check_testkit::server_config(identity, &[&rustls::version::TLS13]);
        let (client, server) = duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            server.write_all(b"220 ready\r\n").await?;
            let mut command = String::new();
            server.read_line(&mut command).await?;
            server.write_all(b"220 go ahead\r\n").await?;
            let tls =
                tokio_rustls::TlsAcceptor::from(Arc::clone(&config)).accept(server.into_inner()).await?;
            std::io::Result::Ok((command, tls.get_ref().1.server_name().map(ToOwned::to_owned)))
        });

        let stream = upgrade(client, TIMEOUT, async |c| {
            c.read_line().await?;
            c.send(b"STARTTLS\r\n").await?;
            match c.read_line().await? {
                reply if reply.starts_with("220") => Ok(()),
                reply => Err(StartTlsError::NotOffered(reply)),
            }
        })
        .await
        .unwrap();
        let options = HandshakeOptions {
            server_name: Host::Name("mail.example".to_owned()),
            send_sni: true,
            alpn: Vec::new(),
            client_identity: None,
            timeout: TIMEOUT,
        };
        let handshaken = handshake(stream, &options).await.unwrap();

        assert_eq!(handshaken.negotiated.version, rustls::ProtocolVersion::TLSv1_3);
        let (command, sni) = server_task.await.unwrap().unwrap();
        assert_eq!((command.as_str(), sni.as_deref()), ("STARTTLS\r\n", Some("mail.example")));
    }

    /// Live: real mail servers, dialog plus TLS handshake.
    mod live {
        use tokio::net::TcpStream;

        use super::*;

        async fn upgraded_version(
            host: &str,
            port: u16,
            dialog: impl AsyncFnOnce(&mut Conversation<TcpStream>) -> Result<(), StartTlsError>,
        ) -> rustls::ProtocolVersion {
            let stream = TcpStream::connect((host, port)).await.unwrap();
            let stream = upgrade(stream, TIMEOUT, dialog).await.unwrap();
            let options = HandshakeOptions {
                server_name: Host::Name(host.to_owned()),
                send_sni: true,
                alpn: Vec::new(),
                client_identity: None,
                timeout: TIMEOUT,
            };
            handshake(stream, &options).await.unwrap().negotiated.version
        }

        #[tokio::test]
        #[ignore = "needs live network"]
        async fn live_smtp() {
            let version = upgraded_version("smtp.gmail.com", 587, async |c| smtp(c, "localhost").await).await;
            assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
        }

        #[tokio::test]
        #[ignore = "needs live network"]
        async fn live_imap() {
            let version = upgraded_version("outlook.office365.com", 143, async |c| imap(c).await).await;
            assert_eq!(version, rustls::ProtocolVersion::TLSv1_3);
        }
    }
}

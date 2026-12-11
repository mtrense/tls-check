//! Ticketbleed (CVE-2016-9244, F5 BIG-IP): whether the server pads a short session ID to 32 bytes from its
//! memory when resuming a session from a ticket (RFC 5077).
//!
//! A complete TLS 1.2 handshake (rustls, the certificate is not verified) obtains a session ticket; the
//! `NewSessionTicket` message is read from the server's bytes on the wire (it precedes the server's
//! `ChangeCipherSpec`, so it is not encrypted). A raw hello then offers that ticket, the session's cipher
//! suite and a 16-byte session ID ([`SESSION_ID`]). A server resuming the session echoes the session ID
//! (RFC 5077 §3.4); a vulnerable one echoes 32 bytes, the 16 sent and 16 from its memory, as `testssl.sh`
//! checks.
//!
//! Non-destructive: the leaked bytes are only compared by length and prefix, never kept or reported.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tls_check_model::registry::ProtocolVersion;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::server_hello::{CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, MAX_RECORD_LEN};
use crate::versions::{Answer, SIGNATURE_SCHEMES, elliptic_curves, exchange, judge, legacy_hello, padded};
use crate::{ClientHello, Connect, Extension, ProbeOptions, ServerResponse, VersionSupport};

/// The session ID the resumption hello carries: 16 bytes, half of what a vulnerable server echoes.
pub const SESSION_ID: [u8; 16] = *b"tls-check ticket";

/// `session_ticket` extension (RFC 5077).
pub const EXT_SESSION_TICKET: u16 = 35;
/// `extended_master_secret` extension (RFC 7627): rustls uses it, and a server must not resume such a
/// session without it.
const EXT_EXTENDED_MASTER_SECRET: u16 = 23;

const HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;

/// How the server echoed the session ID when resuming from its own ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ticketbleed {
    /// It issued no session ticket in a TLS 1.2 handshake, so nothing was resumed.
    NoTicket,
    /// It resumed the session and echoed the session ID as sent.
    NotVulnerable,
    /// It resumed the session and echoed 32 bytes starting with the 16 sent: the rest is its memory.
    Vulnerable,
}

/// Tests the server (supporting TLS 1.2) for Ticketbleed.
///
/// # Errors
///
/// The reason when the TLS 1.2 handshake for the ticket failed (e.g. no cipher suite rustls supports), the
/// server did not resume the session from its ticket, answered the resumption hello with an alert or
/// something unexpected, or could not be reached.
///
/// Connections: 2 (1 without a ticket).
pub async fn probe_ticketbleed<C: Connect>(
    connector: &C,
    options: &ProbeOptions,
) -> Result<Ticketbleed, String> {
    let Some(ticket) = obtain_ticket(connector, options).await? else {
        return Ok(Ticketbleed::NoTicket);
    };
    let hello = resumption_hello(&ticket, options.sni.as_deref());
    let answer = exchange(connector, &hello, options.timeout).await?;
    let server_hello = match answer {
        Answer::Response(ServerResponse::ServerHello(hello))
            if hello.selected_version() == ProtocolVersion::Tls12.id() =>
        {
            hello
        }
        answer => {
            return Err(match judge(ProtocolVersion::Tls12, answer) {
                VersionSupport::NotSupported(rejection) => rejection.to_string(),
                VersionSupport::Failed(reason) => reason,
                VersionSupport::Supported { .. } => "server answered with a HelloRetryRequest".into(),
            });
        }
    };
    let echoed = &server_hello.session_id;
    if echoed[..] == SESSION_ID {
        Ok(Ticketbleed::NotVulnerable)
    } else if echoed.len() == 32 && echoed.starts_with(&SESSION_ID) {
        Ok(Ticketbleed::Vulnerable)
    } else {
        Err("the server did not resume the session from its ticket".into())
    }
}

/// A session ticket and the cipher suite of its session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ticket {
    ticket: Vec<u8>,
    suite: u16,
}

/// A complete TLS 1.2 handshake (rustls, any certificate accepted) recording the server's bytes; the
/// ticket of its `NewSessionTicket`, `None` if it sent none.
async fn obtain_ticket<C: Connect>(connector: &C, options: &ProbeOptions) -> Result<Option<Ticket>, String> {
    let failed = |error: &dyn std::fmt::Display| format!("TLS 1.2 handshake for a session ticket: {error}");
    let config = client_config().map_err(|e| failed(&e))?;
    let server_name = match &options.sni {
        Some(name) => ServerName::try_from(name.clone()).map_err(|e| failed(&e))?,
        // an IP address: rustls sends no server_name for it
        None => ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into()),
    };
    let stream = connector.connect().await.map_err(|e| e.to_string())?;
    let recording = Recording { inner: stream, received: Vec::new() };
    let handshake = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server_name, recording);
    let tls = tokio::time::timeout(options.timeout, handshake)
        .await
        .map_err(|_| failed(&"no answer (timeout)"))?
        .map_err(|e| failed(&e))?;
    let (recording, connection) = tls.into_inner();
    let suite = connection.negotiated_cipher_suite().map(|s| u16::from(s.suite()));
    let Some(suite) = suite else { return Err(failed(&"no cipher suite negotiated")) };
    Ok(new_session_ticket(&recording.received).map(|ticket| Ticket { ticket, suite }))
}

/// rustls with TLS 1.2 only, session tickets requested (rustls' default), and no certificate verification:
/// only the ticket matters.
fn client_config() -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(AcceptAny(Arc::clone(&provider)));
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// The ticket of the first `NewSessionTicket` among the server's plaintext handshake records at the start
/// of `received` (up to its `ChangeCipherSpec`); `None` without one or with an empty ticket.
fn new_session_ticket(received: &[u8]) -> Option<Vec<u8>> {
    let mut handshake = Vec::new();
    let mut rest = received;
    while let Some(header) = rest.get(..5) {
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let fragment = rest.get(5..5 + len).filter(|_| len <= MAX_RECORD_LEN)?;
        match header[0] {
            CONTENT_TYPE_HANDSHAKE => handshake.extend_from_slice(fragment),
            CONTENT_TYPE_ALERT => {}
            _ => break,
        }
        rest = &rest[5 + len..];
    }
    let mut messages = &handshake[..];
    while let &[kind, a, b, c, ref after @ ..] = messages {
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        let body = after.get(..len)?;
        if kind == HANDSHAKE_NEW_SESSION_TICKET {
            // ticket_lifetime_hint (4), ticket<0..2^16-1>
            let &[_, _, _, _, high, low, ref ticket @ ..] = body else { return None };
            let ticket = ticket.get(..usize::from(u16::from_be_bytes([high, low])))?;
            return (!ticket.is_empty()).then(|| ticket.to_vec());
        }
        messages = &after[len..];
    }
    None
}

/// A TLS 1.2 hello resuming `ticket`'s session: only its cipher suite, the ticket, `extended_master_secret`
/// and [`SESSION_ID`].
fn resumption_hello(ticket: &Ticket, sni: Option<&str>) -> ClientHello {
    let mut hello =
        legacy_hello(ProtocolVersion::Tls12, &[ticket.suite], &elliptic_curves(), &SIGNATURE_SCHEMES, sni);
    hello.session_id = SESSION_ID.to_vec();
    hello.extensions.retain(|e| !matches!(e, Extension::Padding(_)));
    hello.extensions.extend([
        Extension::Raw { kind: EXT_SESSION_TICKET, data: ticket.ticket.clone() },
        Extension::Raw { kind: EXT_EXTENDED_MASTER_SECRET, data: Vec::new() },
    ]);
    padded(hello)
}

/// Passes everything through, keeping a copy of the bytes read.
struct Recording<S> {
    inner: S,
    received: Vec<u8>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Recording<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if poll.is_ready() {
            this.received.extend_from_slice(&buf.filled()[before..]);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Recording<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Accepts every certificate and handshake signature: the probe only needs a ticket.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, handshake_message, legacy_server_hello, record, sent_extension, sent_suites,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    /// A rustls server config for `versions`, issuing TLS 1.2 session tickets if `tickets`.
    fn rustls_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
        tickets: bool,
    ) -> Arc<rustls::ServerConfig> {
        let config =
            tls_check_testkit::server_config(tls_check_testkit::self_signed(&["example.com"]), versions);
        let mut config = Arc::unwrap_or_clone(config);
        if tickets {
            config.ticketer = aws_lc_rs::Ticketer::new().unwrap();
        }
        Arc::new(config)
    }

    fn rustls_connector(config: Arc<rustls::ServerConfig>) -> impl Connect {
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    /// The first connection to a rustls server issuing tickets, the rest to `scripted`.
    struct Mixed {
        rustls: Arc<rustls::ServerConfig>,
        scripted: Scripted,
        connections: Mutex<usize>,
    }

    impl Connect for Mixed {
        type Stream = DuplexStream;

        fn connect(&self) -> impl std::future::Future<Output = io::Result<DuplexStream>> + Send {
            let mut connections = self.connections.lock().unwrap();
            *connections += 1;
            let stream = if *connections == 1 {
                tls_check_testkit::serve(Arc::clone(&self.rustls)).0
            } else {
                self.scripted.duplex()
            };
            std::future::ready(Ok(stream))
        }
    }

    fn mixed(reply: Reply) -> Mixed {
        Mixed {
            rustls: rustls_config(&[&rustls::version::TLS12], true),
            scripted: Scripted::new(vec![reply]),
            connections: Mutex::new(0),
        }
    }

    /// A TLS 1.2 `ServerHello` with `session_id`, then `ChangeCipherSpec` (an abbreviated handshake).
    fn resumed(session_id: &[u8]) -> Vec<u8> {
        let hello = legacy_server_hello(0x0303, 0xc02f, 0, &[]);
        // legacy_server_hello sends an empty session_id at offset 5 + 4 + 2 + 32
        let at = 5 + 4 + 2 + 32;
        let body =
            [&hello[5 + 4..at], &[u8::try_from(session_id.len()).unwrap()][..], session_id, &hello[at + 1..]]
                .concat();
        [record(22, &handshake_message(2, &body)), record(20, &[1])].concat()
    }

    // NewSessionTicket parsing.

    fn new_session_ticket_message(ticket: &[u8]) -> Vec<u8> {
        let len = u16::try_from(ticket.len()).unwrap().to_be_bytes();
        handshake_message(4, &[&7200_u32.to_be_bytes()[..], &len, ticket].concat())
    }

    #[test]
    fn ticket_is_read_from_the_plaintext_handshake() {
        let flight = [
            legacy_server_hello(0x0303, 0xc02f, 0, &[]),
            record(22, &handshake_message(14, &[])),
            record(22, &new_session_ticket_message(b"opaque ticket")),
            record(20, &[1]),
            record(22, &[0xee; 40]),
        ]
        .concat();
        assert_eq!(new_session_ticket(&flight), Some(b"opaque ticket".to_vec()));
    }

    #[test]
    fn ticket_split_over_records_and_shared_records() {
        let messages = [handshake_message(14, &[]), new_session_ticket_message(b"opaque ticket")].concat();
        let (first, second) = messages.split_at(9);
        let flight = [record(22, first), record(22, second), record(20, &[1])].concat();
        assert_eq!(new_session_ticket(&flight), Some(b"opaque ticket".to_vec()));
    }

    #[test]
    fn no_ticket_before_the_change_cipher_spec() {
        let encrypted = record(22, &new_session_ticket_message(b"opaque ticket"));
        let flight = [legacy_server_hello(0x0303, 0xc02f, 0, &[]), record(20, &[1]), encrypted].concat();
        assert_eq!(new_session_ticket(&flight), None);
        let empty = [record(22, &new_session_ticket_message(b"")), record(20, &[1])].concat();
        assert_eq!(new_session_ticket(&empty), None);
        assert_eq!(new_session_ticket(&record(22, &[4, 0, 0])), None, "truncated");
        assert_eq!(new_session_ticket(&[]), None);
    }

    // The resumption hello.

    #[test]
    fn resumption_hello_offers_the_ticket_and_the_sessions_suite() {
        let ticket = Ticket { ticket: vec![0xab; 160], suite: 0xc02f };
        let hello = resumption_hello(&ticket, Some("example.com"));
        assert_eq!(hello.version, ProtocolVersion::Tls12.id());
        assert_eq!(hello.session_id, SESSION_ID);
        assert_eq!(hello.cipher_suites, [0xc02f]);
        assert!(hello.extensions.contains(&Extension::ServerName("example.com".into())));
        assert!(
            hello.extensions.contains(&Extension::Raw { kind: EXT_SESSION_TICKET, data: vec![0xab; 160] })
        );
        assert!(
            hello.extensions.contains(&Extension::Raw { kind: EXT_EXTENDED_MASTER_SECRET, data: Vec::new() })
        );
        let len = hello.handshake_message().unwrap().len();
        assert!(!(256..512).contains(&len), "{len}");
    }

    // Obtaining a ticket from rustls.

    #[tokio::test]
    async fn rustls_issues_a_ticket() {
        let connector =
            rustls_connector(rustls_config(&[&rustls::version::TLS13, &rustls::version::TLS12], true));
        let ticket = obtain_ticket(&connector, &options()).await.unwrap().unwrap();
        assert_ne!(ticket.ticket, Vec::<u8>::new());
        assert_eq!(ticket.suite, 0xc02c, "rustls' preferred TLS 1.2 suite for an ECDSA key");
    }

    #[tokio::test]
    async fn rustls_without_a_ticketer_issues_none() {
        let connector = rustls_connector(rustls_config(&[&rustls::version::TLS12], false));
        assert_eq!(obtain_ticket(&connector, &options()).await, Ok(None));
    }

    #[tokio::test]
    async fn without_sni_the_handshake_still_works() {
        let connector = rustls_connector(rustls_config(&[&rustls::version::TLS12], true));
        let options = ProbeOptions { sni: None, ..options() };
        assert!(obtain_ticket(&connector, &options).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_failed_handshake_is_an_error() {
        let connector = rustls_connector(rustls_config(&[&rustls::version::TLS13], true));
        let error = obtain_ticket(&connector, &options()).await.unwrap_err();
        assert!(error.starts_with("TLS 1.2 handshake for a session ticket: "), "{error}");
    }

    // The whole probe.

    #[tokio::test]
    async fn rustls_resumes_and_echoes_the_session_id() {
        let connector =
            rustls_connector(rustls_config(&[&rustls::version::TLS13, &rustls::version::TLS12], true));
        assert_eq!(probe_ticketbleed(&connector, &options()).await, Ok(Ticketbleed::NotVulnerable));
    }

    #[tokio::test]
    async fn rustls_without_tickets_is_not_probed_further() {
        let connector = rustls_connector(rustls_config(&[&rustls::version::TLS12], false));
        assert_eq!(probe_ticketbleed(&connector, &options()).await, Ok(Ticketbleed::NoTicket));
    }

    #[tokio::test]
    async fn echoing_32_bytes_is_vulnerable() {
        let echoed = [&SESSION_ID[..], &[0x5c; 16]].concat();
        let connector = mixed(Reply::Bytes(resumed(&echoed)));
        assert_eq!(probe_ticketbleed(&connector, &options()).await, Ok(Ticketbleed::Vulnerable));
        let hello = connector.scripted.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_suites(&hello), [0xc02c]);
        assert!(sent_extension(&hello, EXT_SESSION_TICKET).is_some_and(|t| !t.is_empty()));
        assert_eq!(&hello[5 + 4 + 2 + 32..5 + 4 + 2 + 32 + 17], [&[16][..], &SESSION_ID].concat());
    }

    #[tokio::test]
    async fn echoing_the_session_id_is_not_vulnerable() {
        let connector = mixed(Reply::Bytes(resumed(&SESSION_ID)));
        assert_eq!(probe_ticketbleed(&connector, &options()).await, Ok(Ticketbleed::NotVulnerable));
    }

    #[tokio::test]
    async fn not_resuming_is_an_error() {
        for session_id in [&[][..], &[0x77; 32]] {
            let connector = mixed(Reply::Bytes(resumed(session_id)));
            assert_eq!(
                probe_ticketbleed(&connector, &options()).await,
                Err("the server did not resume the session from its ticket".into()),
                "{session_id:?}"
            );
        }
    }

    #[tokio::test]
    async fn other_answers_are_errors() {
        let connector = mixed(Reply::Bytes(alert(40)));
        assert_eq!(
            probe_ticketbleed(&connector, &options()).await,
            Err("fatal alert handshake_failure (40)".into())
        );
        let connector = mixed(Reply::Close);
        assert_eq!(
            probe_ticketbleed(&connector, &options()).await,
            Err("connection closed without an answer".into())
        );
    }

    #[tokio::test]
    async fn connect_failure_is_an_error() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert_eq!(probe_ticketbleed(&refuse, &options()).await, Err("connection refused".into()));
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_ticketbleed(&connector, &options).await;
        assert!(matches!(result, Ok(Ticketbleed::NotVulnerable | Ticketbleed::NoTicket)), "{result:?}");
    }
}

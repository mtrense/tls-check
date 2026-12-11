//! Heartbleed (CVE-2014-0160): whether the server answers a heartbeat request (RFC 6520) that claims more
//! payload than it carries.
//!
//! One hello (one per suite chunk until the server answers, as in [`crate::probe_version`]) offers a TLS
//! ≤ 1.2 version with the `heartbeat` extension; the server's flight is read up to `ServerHelloDone`. If
//! the server negotiated the extension, two unencrypted heartbeat requests follow (before the handshake is
//! completed, as the original exploits did): an over-long one with no payload but a `payload_length` of
//! [`OVERLONG_PAYLOAD_LENGTH`], and a well-formed one. A patched server silently drops the first (RFC 6520
//! §4) and answers the second; a vulnerable one answers the first, copying the claimed bytes from its
//! memory.
//!
//! Non-destructive: the claimed length is small, so a vulnerable OpenSSL copies mostly the remains of the
//! probe's own `ClientHello` from its read buffer (it reads records into the same buffer, and the hellos
//! are longer than that); the answer is only checked for its length fields and dropped right away, its
//! content is neither kept nor reported.

use std::future::Future;
use std::time::Duration;

use tls_check_model::registry::ProtocolVersion;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::server_hello::{CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, MAX_RECORD_LEN};
use crate::versions::{Answer, hellos, judge, no_common_suite, padded};
use crate::{
    ClientHello, Connect, Extension, ParseError, ProbeOptions, ServerHello, ServerResponse, VersionSupport,
};

/// `heartbeat` extension (RFC 6520 §2).
pub const EXT_HEARTBEAT: u16 = 15;

/// The `payload_length` the over-long request claims although it carries no payload.
pub const OVERLONG_PAYLOAD_LENGTH: u16 = 64;

/// The payload of the well-formed request.
const PAYLOAD: &[u8] = b"tls-check heartbeat";

/// Padding of the well-formed request (the minimum, RFC 6520 §4).
const PADDING: usize = 16;

const CONTENT_TYPE_HEARTBEAT: u8 = 24;
const HEARTBEAT_REQUEST: u8 = 1;
const HEARTBEAT_RESPONSE: u8 = 2;
/// `HeartbeatMode` `peer_allowed_to_send` (RFC 6520 §2).
const PEER_ALLOWED_TO_SEND: u8 = 1;

/// How the server reacted to the heartbeat requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heartbleed {
    /// It did not negotiate the `heartbeat` extension, so no request was sent.
    NoHeartbeat,
    /// It negotiated the extension but did not answer the over-long request (it answered the well-formed
    /// one, alerted, closed the connection or did not answer).
    NotVulnerable,
    /// It answered the over-long request with the claimed payload length: it reads beyond the request.
    Vulnerable,
}

/// Tests `version` (TLS 1.0 … 1.2, supported by the server) for Heartbleed.
///
/// # Errors
///
/// The reason when the server accepted none of the hellos, answered with another version, another alert,
/// an unexpected heartbeat message or something unexpected, or could not be reached; `SSLv2`, `SSLv3` and
/// TLS 1.3 without connecting (no heartbeat hello for them).
///
/// Connections: 1 (one per suite chunk until answered).
pub async fn probe_heartbleed<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<Heartbleed, String> {
    let mut last = None;
    for hello in heartbleed_hellos(version, options.sni.as_deref()) {
        let bytes = hello.encode().map_err(|e| e.to_string())?;
        let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
        let mut received = Vec::new();
        let answer = timeout(
            options.timeout,
            read_until(&mut stream, &mut received, Some(&bytes), |r| {
                ServerHello::parse_through_hello_done(r)
            }),
        )
        .await;
        if let Answer::Response(ServerResponse::ServerHello(server_hello)) = &answer
            && server_hello.selected_version() == version.id()
        {
            if server_hello.extension(EXT_HEARTBEAT).is_none() {
                return Ok(Heartbleed::NoHeartbeat);
            }
            let requests = requests(server_hello.version);
            let reaction = timeout(
                options.timeout,
                read_until(&mut stream, &mut received, Some(&requests), heartbeat_answer),
            )
            .await;
            return judge_reaction(reaction);
        }
        let support = judge(version, answer);
        if !no_common_suite(&support) {
            return Err(match support {
                VersionSupport::NotSupported(rejection) => rejection.to_string(),
                VersionSupport::Failed(reason) => reason,
                VersionSupport::Supported { .. } => "server answered with a HelloRetryRequest".into(),
            });
        }
        if let VersionSupport::NotSupported(rejection) = support {
            last = Some(rejection);
        }
    }
    Err(match last {
        Some(rejection) => format!("server accepted none of the hellos ({rejection})"),
        None => format!("{version} has no heartbeat hello"),
    })
}

/// The over-long request (no payload, no padding) followed by the well-formed one, as records of
/// `record_version` (the negotiated version).
fn requests(record_version: u16) -> Vec<u8> {
    let overlong = [&[HEARTBEAT_REQUEST][..], &OVERLONG_PAYLOAD_LENGTH.to_be_bytes()].concat();
    let payload_length = u16::try_from(PAYLOAD.len()).unwrap_or(u16::MAX);
    let well_formed =
        [&[HEARTBEAT_REQUEST][..], &payload_length.to_be_bytes(), PAYLOAD, &[0; PADDING]].concat();
    [overlong, well_formed]
        .iter()
        .flat_map(|message| {
            let len = u16::try_from(message.len()).unwrap_or(u16::MAX);
            [&[CONTENT_TYPE_HEARTBEAT][..], &record_version.to_be_bytes(), &len.to_be_bytes(), message]
                .concat()
        })
        .collect()
}

/// The first heartbeat message or alert after the handshake records at the start of `received`.
#[derive(Debug)]
enum Reaction {
    Heartbeat { kind: u8, payload_length: u16, payload: Vec<u8> },
    Alert,
}

/// Skips the handshake records and returns the first heartbeat message or alert; `Ok(None)`: incomplete.
fn heartbeat_answer(received: &[u8]) -> Result<Option<Reaction>, ParseError> {
    let mut rest = received;
    loop {
        let Some(header) = rest.get(..5) else { return Ok(None) };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len > MAX_RECORD_LEN {
            return Err(ParseError::RecordTooLong(len));
        }
        let Some(fragment) = rest.get(5..5 + len) else { return Ok(None) };
        match header[0] {
            CONTENT_TYPE_HANDSHAKE => rest = &rest[5 + len..],
            CONTENT_TYPE_ALERT => return Ok(Some(Reaction::Alert)),
            CONTENT_TYPE_HEARTBEAT => {
                let &[kind, high, low, ref body @ ..] = fragment else {
                    return Err(ParseError::Malformed("heartbeat message"));
                };
                let payload_length = u16::from_be_bytes([high, low]);
                // only the well-formed request's payload is kept (to compare it), never leaked memory
                let payload =
                    body.get(..PAYLOAD.len()).filter(|_| usize::from(payload_length) == PAYLOAD.len());
                return Ok(Some(Reaction::Heartbeat {
                    kind,
                    payload_length,
                    payload: payload.map_or_else(Vec::new, <[u8]>::to_vec),
                }));
            }
            other => return Err(ParseError::UnexpectedContentType(other)),
        }
    }
}

fn judge_reaction(answer: Answer<Reaction>) -> Result<Heartbleed, String> {
    match answer {
        Answer::Response(Reaction::Heartbeat { kind: HEARTBEAT_RESPONSE, payload_length, .. })
            if payload_length == OVERLONG_PAYLOAD_LENGTH =>
        {
            Ok(Heartbleed::Vulnerable)
        }
        Answer::Response(Reaction::Heartbeat { kind: HEARTBEAT_RESPONSE, payload, .. })
            if payload == PAYLOAD =>
        {
            Ok(Heartbleed::NotVulnerable)
        }
        Answer::Response(Reaction::Heartbeat { kind, payload_length, .. }) => {
            Err(format!("unexpected heartbeat message (type {kind}, payload length {payload_length})"))
        }
        Answer::Response(Reaction::Alert) | Answer::Closed | Answer::Timeout => Ok(Heartbleed::NotVulnerable),
        Answer::Malformed(error) => Err(error.to_string()),
    }
}

/// `talk` within `limit`, [`Answer::Timeout`] after it.
async fn timeout<R>(limit: Duration, talk: impl Future<Output = Answer<R>>) -> Answer<R> {
    tokio::time::timeout(limit, talk).await.unwrap_or(Answer::Timeout)
}

/// Sends `bytes` (if any), then reads into `received` until `parse` (called with everything received on
/// the connection so far) finds the answer complete.
async fn read_until<S: AsyncRead + AsyncWrite + Unpin, R>(
    stream: &mut S,
    received: &mut Vec<u8>,
    bytes: Option<&[u8]>,
    parse: impl Fn(&[u8]) -> Result<Option<R>, ParseError>,
) -> Answer<R> {
    if let Some(bytes) = bytes
        && (stream.write_all(bytes).await.is_err() || stream.flush().await.is_err())
    {
        return Answer::Closed;
    }
    let mut buf = [0; 4096];
    loop {
        match parse(received) {
            Ok(Some(response)) => return Answer::Response(response),
            Ok(None) => {}
            Err(error) => return Answer::Malformed(error),
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return Answer::Closed,
            Ok(n) => received.extend_from_slice(&buf[..n]),
        }
    }
}

/// The version probe's hellos for `version` with the `heartbeat` extension (`peer_allowed_to_send`); none
/// for `SSLv2`, `SSLv3` and TLS 1.3.
fn heartbleed_hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    if matches!(version, ProtocolVersion::Ssl2 | ProtocolVersion::Ssl3 | ProtocolVersion::Tls13) {
        return Vec::new();
    }
    hellos(version, sni)
        .into_iter()
        .map(|mut hello| {
            hello.extensions.retain(|e| !matches!(e, Extension::Padding(_)));
            hello.extensions.push(Extension::Raw { kind: EXT_HEARTBEAT, data: vec![PEER_ALLOWED_TO_SEND] });
            padded(hello)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, handshake_message, heartbeat, hello_done_flight, legacy_server_hello, record,
        sent_extension, sent_suites, tls12_certificate,
    };
    use crate::versions::MAX_SUITES_PER_HELLO;

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    async fn probe(server: &Scripted) -> Result<Heartbleed, String> {
        probe_heartbleed(server, ProtocolVersion::Tls12, &options()).await
    }

    /// A TLS 1.2 flight negotiating the heartbeat extension.
    fn flight() -> Vec<u8> {
        hello_done_flight(0x0303, 0xc02f, &[(EXT_HEARTBEAT, &[1])])
    }

    fn overlong_request(record_version: u16) -> Vec<u8> {
        let mut bytes = heartbeat(1, OVERLONG_PAYLOAD_LENGTH, b"", 0);
        bytes[1..3].copy_from_slice(&record_version.to_be_bytes());
        bytes
    }

    fn well_formed_request(record_version: u16) -> Vec<u8> {
        let mut bytes = heartbeat(1, 19, PAYLOAD, PADDING);
        bytes[1..3].copy_from_slice(&record_version.to_be_bytes());
        bytes
    }

    /// What a vulnerable server answers to the over-long request.
    fn leak() -> Vec<u8> {
        heartbeat(2, OVERLONG_PAYLOAD_LENGTH, &[0xab; OVERLONG_PAYLOAD_LENGTH as usize], 16)
    }

    // Hello construction.

    #[test]
    fn hellos_are_the_version_probes_with_the_heartbeat_extension() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            let probes = heartbleed_hellos(version, Some("example.com"));
            let plain = hellos(version, Some("example.com"));
            assert_eq!(probes.len(), plain.len(), "{version}");
            for (hello, plain) in probes.iter().zip(&plain) {
                assert_eq!((hello.version, &hello.cipher_suites), (version.id(), &plain.cipher_suites));
                assert!(hello.cipher_suites.len() <= MAX_SUITES_PER_HELLO);
                let heartbeat = Extension::Raw { kind: EXT_HEARTBEAT, data: vec![1] };
                assert!(hello.extensions.contains(&heartbeat), "{version}");
                let len = hello.handshake_message().unwrap().len();
                assert!(!(256..512).contains(&len), "{version}: {len}");
                assert!(len > usize::from(OVERLONG_PAYLOAD_LENGTH), "longer than the claimed payload");
            }
        }
    }

    #[test]
    fn no_hellos_for_ssl2_ssl3_and_tls13() {
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            assert_eq!(heartbleed_hellos(version, None), [], "{version}");
        }
    }

    // Scripted servers.

    #[tokio::test]
    async fn answering_the_overlong_request_is_vulnerable() {
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(leak())])]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::Vulnerable));
        assert_eq!(server.connections(), 1);
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_extension(&hello, EXT_HEARTBEAT), Some(vec![1]));
        assert_eq!(*server.followups.lock().unwrap(), [overlong_request(0x0303)]);
    }

    #[tokio::test]
    async fn answering_only_the_well_formed_request_is_not_vulnerable() {
        let echo = heartbeat(2, 19, PAYLOAD, 16);
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(flight()),
            Reply::Bytes(Vec::new()),
            Reply::Bytes(echo),
        ])]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::NotVulnerable));
        assert_eq!(
            *server.followups.lock().unwrap(),
            [overlong_request(0x0303), well_formed_request(0x0303)]
        );
    }

    #[tokio::test]
    async fn requests_carry_the_negotiated_version() {
        let flight = hello_done_flight(0x0301, 0xc013, &[(EXT_HEARTBEAT, &[1])]);
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight), Reply::Bytes(leak())])]);
        let result = probe_heartbleed(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(result, Ok(Heartbleed::Vulnerable));
        assert_eq!(*server.followups.lock().unwrap(), [overlong_request(0x0301)]);
    }

    #[tokio::test]
    async fn the_whole_flight_is_read_before_the_requests() {
        // ServerHello in one record, Certificate, ServerKeyExchange and ServerHelloDone split over two
        let hello = legacy_server_hello(0x0303, 0xc02f, 0, &[(EXT_HEARTBEAT, &[1])]);
        let rest = [
            handshake_message(11, &tls12_certificate(&[b"certificate"])),
            handshake_message(12, &[3, 0, 0x1d, 1, 4]),
            handshake_message(14, &[]),
        ]
        .concat();
        let (first, second) = rest.split_at(10);
        let flight = [hello, record(22, first), record(22, second)].concat();
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight), Reply::Bytes(leak())])]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::Vulnerable));
    }

    #[tokio::test]
    async fn without_the_extension_no_request_is_sent() {
        let flight = hello_done_flight(0x0303, 0xc02f, &[(0xff01, &[0])]);
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight), Reply::Bytes(leak())])]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::NoHeartbeat));
        assert_eq!(*server.followups.lock().unwrap(), Vec::<Vec<u8>>::new());
    }

    #[tokio::test]
    async fn alert_or_closing_after_the_requests_is_not_vulnerable() {
        for after in [Reply::Bytes(alert(10)), Reply::Close] {
            let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), after.clone()])]);
            assert_eq!(probe(&server).await, Ok(Heartbleed::NotVulnerable), "{after:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_to_the_requests_is_not_vulnerable() {
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Hang])]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::NotVulnerable));
    }

    #[tokio::test]
    async fn an_unexpected_heartbeat_message_is_an_error() {
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(flight()),
            Reply::Bytes(heartbeat(2, 3, b"abc", 16)),
        ])]);
        assert_eq!(
            probe(&server).await,
            Err("unexpected heartbeat message (type 2, payload length 3)".into())
        );
    }

    #[tokio::test]
    async fn handshake_failure_tries_the_next_suite_chunk() {
        let server = Scripted::new(vec![
            Reply::Bytes(alert(40)),
            Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(leak())]),
        ]);
        assert_eq!(probe(&server).await, Ok(Heartbleed::Vulnerable));
        assert_eq!(server.connections(), 2);
        let offered = server.offered();
        assert_eq!(
            offered[1],
            sent_suites(&heartbleed_hellos(ProtocolVersion::Tls12, None)[1].encode().unwrap())
        );
    }

    #[tokio::test]
    async fn no_hello_accepted_is_an_error() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        assert_eq!(
            probe(&server).await,
            Err("server accepted none of the hellos (fatal alert handshake_failure (40))".into())
        );
        assert_eq!(server.connections(), heartbleed_hellos(ProtocolVersion::Tls12, None).len());
    }

    #[tokio::test]
    async fn other_answers_are_errors() {
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        assert_eq!(probe(&server).await, Err("fatal alert protocol_version (70)".into()));
        let server = Scripted::new(vec![Reply::Bytes(flight())]);
        let result = probe_heartbleed(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result, Err("server answered with TLSv1.2".into()));
        let server = Scripted::new(vec![Reply::Bytes(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())]);
        assert_eq!(probe(&server).await, Err("not a TLS record (content type 72)".into()));
    }

    #[tokio::test(start_paused = true)]
    async fn an_incomplete_flight_times_out() {
        let hello = legacy_server_hello(0x0303, 0xc02f, 0, &[(EXT_HEARTBEAT, &[1])]);
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(hello), Reply::Hang])]);
        assert_eq!(probe(&server).await, Err("no answer (timeout)".into()));
    }

    #[tokio::test]
    async fn ssl2_ssl3_and_tls13_are_not_probed() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            let result = probe_heartbleed(&server, version, &options()).await;
            assert_eq!(result, Err(format!("{version} has no heartbeat hello")));
        }
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn connect_failure_is_an_error() {
        let refuse = || {
            std::future::ready(Err::<tokio::io::DuplexStream, _>(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )))
        };
        let result = probe_heartbleed(&refuse, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, Err("connection refused".into()));
    }

    // rustls: no heartbeat support.

    #[tokio::test]
    async fn rustls_does_not_negotiate_heartbeats() {
        let config = tls_check_testkit::server_config(
            tls_check_testkit::self_signed(&["example.com"]),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        );
        let connector = move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0));
        let result = probe_heartbleed(&connector, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, Ok(Heartbleed::NoHeartbeat));
        let support = crate::probe_version(&connector, ProtocolVersion::Tls12, &options()).await;
        assert!(matches!(support, VersionSupport::Supported { .. }));
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_heartbleed(&connector, ProtocolVersion::Tls12, &options).await;
        assert_eq!(result, Ok(Heartbleed::NoHeartbeat));
    }
}

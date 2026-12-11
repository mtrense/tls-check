//! `SSLv2` detection (DROWN): one `SSLv2`-format `CLIENT-HELLO` offering every cipher spec; an `SSLv2`
//! `SERVER-HELLO` in return proves the server speaks `SSLv2` and lists the specs it shares with us
//! (draft-hickman-netscape-ssl-00). `SSLv2` records differ from TLS records, hence a hello and parser of
//! their own.

use tls_check_model::registry::{ProtocolVersion, Ssl2CipherSpec};

use crate::versions::{Answer, exchange_bytes};
use crate::{Connect, ParseError, ProbeOptions, Rejection, ServerResponse};

const MSG_ERROR: u8 = 0;
const MSG_CLIENT_HELLO: u8 = 1;
const MSG_SERVER_HELLO: u8 = 4;
const CHALLENGE: [u8; 16] = *b"tls-check SSLv2 ";

/// Whether the server speaks `SSLv2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssl2Support {
    /// It answered with an `SSLv2` `SERVER-HELLO`.
    Supported {
        /// The cipher specs it offered (3-byte codes, see [`Ssl2CipherSpec`]); may be empty: servers
        /// affected by CVE-2015-3197 answer without any and still accept a spec.
        cipher_specs: Vec<u32>,
    },
    NotSupported(Rejection),
    /// No connection could be opened: nothing is known.
    Failed(String),
}

/// The server's answer to an `SSLv2` `CLIENT-HELLO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssl2Response {
    /// `SERVER-HELLO`: the version it chose and its cipher specs.
    ServerHello { version: u16, cipher_specs: Vec<u32> },
    /// `ERROR` with its code (e.g. 1 = `NO-CIPHER-ERROR`).
    Error(u16),
    /// A TLS record: a server without `SSLv2` answering with a TLS alert (or, rarely, a TLS `ServerHello`).
    Tls(ServerResponse),
}

/// The `SSLv2` `CLIENT-HELLO` record: version `0x0002`, every [`Ssl2CipherSpec`], no session id, a fixed
/// 16-byte challenge (the handshake is never completed).
pub(crate) fn ssl2_client_hello() -> Vec<u8> {
    let specs: Vec<u8> =
        Ssl2CipherSpec::all().iter().flat_map(|s| s.id.to_be_bytes()[1..].to_vec()).collect();
    let mut message = vec![MSG_CLIENT_HELLO];
    message.extend(ProtocolVersion::Ssl2.id().to_be_bytes());
    message.extend(u16::try_from(specs.len()).expect("few specs").to_be_bytes());
    message.extend(0_u16.to_be_bytes());
    message.extend(u16::try_from(CHALLENGE.len()).expect("16").to_be_bytes());
    message.extend(specs);
    message.extend(CHALLENGE);
    let len = u16::try_from(message.len()).expect("short hello") | 0x8000;
    [&len.to_be_bytes()[..], &message].concat()
}

impl Ssl2Response {
    /// Parses the server's answer from the start of `received` (everything read so far); `Ok(None)` =
    /// incomplete. A first byte that is a TLS content type (20–23) is parsed as TLS.
    ///
    /// # Errors
    ///
    /// The bytes are neither an `SSLv2` `SERVER-HELLO`/`ERROR` nor a TLS answer.
    pub fn parse(received: &[u8]) -> Result<Option<Ssl2Response>, ParseError> {
        let Some(&first) = received.first() else { return Ok(None) };
        if (20..=23).contains(&first) {
            return Ok(ServerResponse::parse(received)?.map(Ssl2Response::Tls));
        }
        // a SERVER-HELLO/ERROR is never padded, so it comes with the 2-byte header (high bit set)
        if first & 0x80 == 0 {
            return Err(ParseError::Ssl2("neither an SSLv2 nor a TLS record"));
        }
        let Some(&second) = received.get(1) else { return Ok(None) };
        let len = usize::from(u16::from_be_bytes([first & 0x7f, second]));
        let Some(message) = received.get(2..2 + len) else { return Ok(None) };
        match message.first() {
            Some(&MSG_SERVER_HELLO) => parse_server_hello(message).map(Some),
            Some(&MSG_ERROR) if message.len() >= 3 => {
                Ok(Some(Ssl2Response::Error(u16::from_be_bytes([message[1], message[2]]))))
            }
            Some(&kind) => Err(ParseError::Ssl2(match kind {
                MSG_ERROR => "truncated ERROR",
                _ => "unexpected message type",
            })),
            None => Err(ParseError::Ssl2("empty record")),
        }
    }
}

fn parse_server_hello(message: &[u8]) -> Result<Ssl2Response, ParseError> {
    let field = |at: usize| {
        message
            .get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .ok_or(ParseError::Ssl2("truncated SERVER-HELLO"))
    };
    let version = field(3)?;
    let certificate_len = usize::from(field(5)?);
    let specs_len = usize::from(field(7)?);
    let connection_id_len = usize::from(field(9)?);
    let specs_at = 11 + certificate_len;
    if message.len() < specs_at + specs_len + connection_id_len {
        return Err(ParseError::Ssl2("truncated SERVER-HELLO"));
    }
    if specs_len % 3 != 0 {
        return Err(ParseError::Ssl2("cipher spec list not a multiple of 3 bytes"));
    }
    let cipher_specs = message[specs_at..specs_at + specs_len]
        .chunks(3)
        .map(|c| u32::from_be_bytes([0, c[0], c[1], c[2]]))
        .collect();
    Ok(Ssl2Response::ServerHello { version, cipher_specs })
}

/// Sends an `SSLv2` `CLIENT-HELLO` offering every [`Ssl2CipherSpec`] over a fresh connection and judges the
/// answer.
pub async fn probe_ssl2<C: Connect>(connector: &C, options: &ProbeOptions) -> Ssl2Support {
    let answer =
        match exchange_bytes(connector, ssl2_client_hello(), options.timeout, Ssl2Response::parse).await {
            Ok(answer) => answer,
            Err(failure) => return Ssl2Support::Failed(failure),
        };
    let rejection = match answer {
        Answer::Response(Ssl2Response::ServerHello { version, cipher_specs }) => {
            if version == ProtocolVersion::Ssl2.id() {
                return Ssl2Support::Supported { cipher_specs };
            }
            Rejection::OtherVersion(version)
        }
        Answer::Response(Ssl2Response::Error(code)) => Rejection::Ssl2Error(code),
        Answer::Response(Ssl2Response::Tls(ServerResponse::Alert(alert))) => Rejection::Alert(alert),
        Answer::Response(Ssl2Response::Tls(
            ServerResponse::ServerHello(hello) | ServerResponse::HelloRetryRequest(hello),
        )) => Rejection::OtherVersion(hello.selected_version()),
        Answer::Closed => Rejection::Closed,
        Answer::Timeout => Rejection::Timeout,
        Answer::Malformed(error) => Rejection::Malformed(error),
    };
    Ssl2Support::NotSupported(rejection)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::Alert;
    use crate::test_support::{
        Reply, Scripted, alert, sent_ssl2_cipher_specs, server_hello, ssl2_client_hello_record, ssl2_error,
        ssl2_record, ssl2_server_hello,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    fn all_specs() -> Vec<u32> {
        Ssl2CipherSpec::all().iter().map(|s| s.id).collect()
    }

    #[test]
    fn hello_offers_every_spec_in_ssl2_format() {
        let hello = ssl2_client_hello();
        assert_eq!(hello[..2], [0x80, u8::try_from(hello.len() - 2).unwrap()]);
        assert_eq!(hello[2..11], [1, 0, 2, 0, 21, 0, 0, 0, 16]);
        assert_eq!(sent_ssl2_cipher_specs(&hello), all_specs());
        assert_eq!(hello.len(), 2 + 9 + 21 + 16);
        // same layout as the testkit's builder apart from the challenge
        let reference = ssl2_client_hello_record(&all_specs());
        assert_eq!(hello[..hello.len() - 16], reference[..reference.len() - 16]);
    }

    #[test]
    fn parses_server_hello_and_error() {
        let hello = ssl2_server_hello(0x0002, &[0x01_0080, 0x07_00c0], b"certificate");
        assert_eq!(
            Ssl2Response::parse(&hello),
            Ok(Some(Ssl2Response::ServerHello { version: 2, cipher_specs: vec![0x01_0080, 0x07_00c0] }))
        );
        assert_eq!(Ssl2Response::parse(&ssl2_error(1)), Ok(Some(Ssl2Response::Error(1))));
    }

    #[test]
    fn incomplete_answers_ask_for_more() {
        let hello = ssl2_server_hello(0x0002, &[0x01_0080], b"certificate");
        for end in 0..hello.len() {
            assert_eq!(Ssl2Response::parse(&hello[..end]), Ok(None), "{end} bytes");
        }
    }

    #[test]
    fn tls_answers_are_parsed_as_tls() {
        assert_eq!(
            Ssl2Response::parse(&alert(70)),
            Ok(Some(Ssl2Response::Tls(ServerResponse::Alert(Alert { level: 2, description: 70 }))))
        );
    }

    #[test]
    fn malformed_answers() {
        assert_eq!(
            Ssl2Response::parse(&ssl2_record(&[9, 1, 2])),
            Err(ParseError::Ssl2("unexpected message type"))
        );
        assert_eq!(Ssl2Response::parse(&ssl2_record(&[0, 1])), Err(ParseError::Ssl2("truncated ERROR")));
        assert_eq!(
            Ssl2Response::parse(&ssl2_record(&[4, 0, 1, 0])),
            Err(ParseError::Ssl2("truncated SERVER-HELLO"))
        );
        // a spec list of 2 bytes
        let mut hello = ssl2_server_hello(0x0002, &[], b"");
        hello[10] = 2;
        hello.splice(13..13, [1, 0]);
        hello[1] += 2;
        assert_eq!(
            Ssl2Response::parse(&hello),
            Err(ParseError::Ssl2("cipher spec list not a multiple of 3 bytes"))
        );
    }

    async fn probe(reply: Reply) -> (Ssl2Support, Scripted) {
        let server = Scripted::new(vec![reply]);
        (probe_ssl2(&server, &options()).await, server)
    }

    #[tokio::test]
    async fn server_hello_means_supported_with_its_specs() {
        let (support, server) =
            probe(Reply::Bytes(ssl2_server_hello(2, &[0x02_0080, 0x01_0080], b"c"))).await;
        assert_eq!(support, Ssl2Support::Supported { cipher_specs: vec![0x02_0080, 0x01_0080] });
        assert_eq!(server.connections(), 1);
        assert_eq!(sent_ssl2_cipher_specs(&server.hellos.lock().unwrap()[0]), all_specs());
    }

    #[tokio::test]
    async fn server_hello_without_specs_is_still_supported() {
        let (support, _) = probe(Reply::Bytes(ssl2_server_hello(2, &[], b"c"))).await;
        assert_eq!(support, Ssl2Support::Supported { cipher_specs: vec![] });
    }

    #[tokio::test]
    async fn rejections() {
        let cases = [
            (Reply::Bytes(ssl2_error(1)), Rejection::Ssl2Error(1)),
            (Reply::Bytes(alert(70)), Rejection::Alert(Alert { level: 2, description: 70 })),
            (Reply::Bytes(server_hello(0x0301, 0x002f)), Rejection::OtherVersion(0x0301)),
            (Reply::Bytes(ssl2_server_hello(0x0300, &[0x01_0080], b"c")), Rejection::OtherVersion(0x0300)),
            (Reply::Close, Rejection::Closed),
            (
                Reply::Bytes(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()),
                Rejection::Malformed(ParseError::Ssl2("neither an SSLv2 nor a TLS record")),
            ),
        ];
        for (reply, rejection) in cases {
            assert_eq!(probe(reply).await.0, Ssl2Support::NotSupported(rejection));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silence_is_a_timeout() {
        assert_eq!(probe(Reply::Hang).await.0, Ssl2Support::NotSupported(Rejection::Timeout));
    }

    #[tokio::test]
    async fn connect_failure_is_failed() {
        let refuse = || async { Err::<tokio::io::DuplexStream, _>(std::io::Error::other("refused")) };
        assert_eq!(probe_ssl2(&refuse, &options()).await, Ssl2Support::Failed("refused".into()));
    }

    #[test]
    fn rejection_display() {
        assert_eq!(Rejection::Ssl2Error(1).to_string(), "SSLv2 error 0x0001 (NO-CIPHER-ERROR)");
        assert_eq!(Rejection::Ssl2Error(9).to_string(), "SSLv2 error 0x0009");
    }
}

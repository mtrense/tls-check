//! SCTs from the `signed_certificate_timestamp` TLS extension (RFC 6962 §3.3.1), which rustls does not
//! request: one hello asking for them, the server's answer read up to its certificate.
//!
//! TLS 1.3 first: the SCTs are a per-certificate extension of the encrypted `Certificate` message (RFC 8446
//! §4.4.2), read with the probe's own key shares (see [`crate::tls13`]; x25519/P-256/P-384 with AES-GCM or
//! `ChaCha20`). If that hello fails (no TLS 1.3, a `HelloRetryRequest` for another group, …), a TLS 1.2 hello
//! follows: the SCTs are then a `ServerHello` extension, the plaintext `Certificate` message gives the leaf.

use tls_check_model::registry::ProtocolVersion;

use crate::server_hello::{CertificateFlight, Reader};
use crate::tls13::{self, KeyShares, Tls13Flight};
use crate::versions::{
    Answer, SIGNATURE_SCHEMES, elliptic_curves, exchange_with, judge, legacy_hello, legacy_suites, padded,
    tls13_hello,
};
use crate::{
    ClientHello, Connect, Extension, MAX_SUITES_PER_HELLO, ParseError, ProbeOptions, ServerResponse,
    VersionSupport,
};

/// `signed_certificate_timestamp` (RFC 6962 §3.3.1).
pub const EXT_SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;
const HANDSHAKE_CERTIFICATE: u8 = 11;

/// What the server sent for the `signed_certificate_timestamp` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionScts {
    /// The negotiated protocol version (`0x0304` or, after the fallback, `0x0303` or lower).
    pub version: u16,
    /// The extension data as sent: a TLS-encoded `SignedCertificateTimestampList` (2-byte length, then the
    /// serialized SCTs), not validated; `None` if the server did not send the extension.
    pub sct_list: Option<Vec<u8>>,
    /// The leaf certificate (DER) of this handshake, which the SCTs are for; `None` if the server sent no
    /// certificate before its key exchange (anonymous and PSK suites).
    pub leaf: Option<Vec<u8>>,
}

/// Requests SCTs in the TLS extension: a TLS 1.3 hello, then a TLS 1.2 hello if the first one fails.
///
/// Connections: 1, 2 for servers without (decryptable) TLS 1.3.
///
/// # Errors
///
/// Why neither hello led to a certificate (`TLS 1.3: …; TLS 1.2: …`): connection failures, alerts,
/// timeouts, malformed answers.
pub async fn fetch_extension_scts<C: Connect>(
    connector: &C,
    options: &ProbeOptions,
) -> Result<ExtensionScts, String> {
    let tls13 = match fetch_tls13(connector, options).await {
        Ok(scts) => return Ok(scts),
        Err(reason) => reason,
    };
    fetch_tls12(connector, options).await.map_err(|tls12| format!("TLS 1.3: {tls13}; TLS 1.2: {tls12}"))
}

/// `hello` with an empty `signed_certificate_timestamp` extension (before the padding, which is redone).
fn requesting_scts(mut hello: ClientHello) -> ClientHello {
    hello.extensions.retain(|extension| !matches!(extension, Extension::Padding(_)));
    hello.extensions.push(Extension::Raw { kind: EXT_SIGNED_CERTIFICATE_TIMESTAMP, data: Vec::new() });
    padded(hello)
}

fn tls13_scts_hello(keys: &KeyShares, sni: Option<&str>) -> ClientHello {
    requesting_scts(tls13_hello(&tls13::SUITES, &tls13::GROUPS, keys.entries(), &SIGNATURE_SCHEMES, sni))
}

fn tls12_scts_hello(sni: Option<&str>) -> ClientHello {
    let suites: Vec<u16> = legacy_suites().into_iter().take(MAX_SUITES_PER_HELLO).collect();
    requesting_scts(legacy_hello(
        ProtocolVersion::Tls12,
        &suites,
        &elliptic_curves(),
        &SIGNATURE_SCHEMES,
        sni,
    ))
}

async fn fetch_tls13<C: Connect>(connector: &C, options: &ProbeOptions) -> Result<ExtensionScts, String> {
    let keys = KeyShares::generate()?;
    let hello = tls13_scts_hello(&keys, options.sni.as_deref());
    let client_hello = hello.handshake_message().map_err(|e| e.to_string())?;
    let parse = |received: &[u8]| tls13::parse(&client_hello, &keys, received);
    let answer = match exchange_with(connector, &hello, options.timeout, parse).await? {
        Answer::Response(Tls13Flight::Handshake { messages, .. }) => {
            let Some(certificate) = messages.iter().find(|m| m.kind == HANDSHAKE_CERTIFICATE) else {
                return Ok(ExtensionScts { version: TLS13, sct_list: None, leaf: None });
            };
            return tls13_leaf(&certificate.body).map_err(|e| e.to_string());
        }
        Answer::Response(Tls13Flight::Plain(ServerResponse::HelloRetryRequest(hello))) => {
            let group = hello.key_share_group().map_or_else(|| "?".to_owned(), |g| format!("{g:#06x}"));
            return Err(format!(
                "server asked for group {group} (HelloRetryRequest); the probe has key shares for x25519, \
                 secp256r1 and secp384r1 only"
            ));
        }
        Answer::Response(Tls13Flight::Plain(response)) => Answer::Response(response),
        Answer::Response(Tls13Flight::Alert(alert)) => Answer::Response(ServerResponse::Alert(alert)),
        Answer::Closed => Answer::Closed,
        Answer::Timeout => Answer::Timeout,
        Answer::Malformed(error) => Answer::Malformed(error),
    };
    Err(failure(ProtocolVersion::Tls13, answer))
}

async fn fetch_tls12<C: Connect>(connector: &C, options: &ProbeOptions) -> Result<ExtensionScts, String> {
    let hello = tls12_scts_hello(options.sni.as_deref());
    let answer = exchange_with(connector, &hello, options.timeout, CertificateFlight::parse).await?;
    let answer = match answer {
        Answer::Response(CertificateFlight {
            response: ServerResponse::ServerHello(hello),
            certificates,
        }) if hello.selected_version() <= ProtocolVersion::Tls12.id() => {
            return Ok(ExtensionScts {
                version: hello.selected_version(),
                sct_list: hello.extension(EXT_SIGNED_CERTIFICATE_TIMESTAMP).map(<[u8]>::to_vec),
                leaf: certificates.into_iter().next(),
            });
        }
        Answer::Response(flight) => Answer::Response(flight.response),
        Answer::Closed => Answer::Closed,
        Answer::Timeout => Answer::Timeout,
        Answer::Malformed(error) => Answer::Malformed(error),
    };
    Err(failure(ProtocolVersion::Tls12, answer))
}

const TLS13: u16 = 0x0304;

/// Why a hello for `version` was not answered with a certificate.
fn failure(version: ProtocolVersion, answer: Answer) -> String {
    match judge(version, answer) {
        VersionSupport::NotSupported(rejection) => rejection.to_string(),
        VersionSupport::Failed(reason) => reason,
        VersionSupport::Supported { .. } => "unexpected answer".to_owned(),
    }
}

/// The leaf (DER) and its `signed_certificate_timestamp` extension data of a TLS 1.3 `Certificate` message
/// body (RFC 8446 §4.4.2); no leaf for an empty certificate list.
fn tls13_leaf(body: &[u8]) -> Result<ExtensionScts, ParseError> {
    let malformed = |_| ParseError::MalformedCertificate;
    let mut message = Reader(body);
    message.u8_prefixed("certificate_request_context").map_err(malformed)?;
    let mut list = Reader(message.u24_prefixed("certificate_list").map_err(malformed)?);
    if !message.is_empty() {
        return Err(ParseError::MalformedCertificate);
    }
    if list.is_empty() {
        return Ok(ExtensionScts { version: TLS13, sct_list: None, leaf: None });
    }
    let der = list.u24_prefixed("cert_data").map_err(malformed)?;
    let mut extensions = Reader(list.u16_prefixed("extensions").map_err(malformed)?);
    if der.is_empty() {
        return Err(ParseError::MalformedCertificate);
    }
    let mut scts = None;
    while !extensions.is_empty() {
        let kind = extensions.u16("extension").map_err(malformed)?;
        let data = extensions.u16_prefixed("extension").map_err(malformed)?;
        if kind == EXT_SIGNED_CERTIFICATE_TIMESTAMP {
            scts = Some(data.to_vec());
        }
    }
    Ok(ExtensionScts { version: TLS13, sct_list: scts, leaf: Some(der.to_vec()) })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, handshake_message, hello_retry, legacy_server_hello, record, sent_extension,
        sent_suites, tls12_certificate, tls13_certificate, tls13_flight,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    const LEAF: &[u8] = b"leaf certificate";
    const LIST: &[u8] = &[0, 4, 0, 2, 0xaa, 0xbb];

    fn is_tls13(hello: &[u8]) -> bool {
        sent_extension(hello, 43).is_some()
    }

    /// A TLS 1.3 server sending `LEAF` (with `scts` as its extension) and an intermediate.
    fn tls13_server(scts: Option<&'static [u8]>) -> Scripted {
        Scripted::responding(move |_, hello| {
            let leaf_extensions: Vec<(u16, &[u8])> = scts.iter().map(|list| (18, *list)).collect();
            let certificate =
                tls13_certificate(&[(LEAF, &leaf_extensions), (b"intermediate", &[(18, &[0, 0][..])])]);
            Reply::Bytes(tls13_flight(
                hello,
                0x1301,
                &[(8, vec![0, 0]), (11, certificate), (15, vec![4, 3, 0, 0])],
            ))
        })
    }

    /// A server without TLS 1.3 answering TLS 1.2 with `extensions` and `LEAF`.
    fn tls12_server(extensions: &'static [(u16, &'static [u8])]) -> Scripted {
        Scripted::responding(move |_, hello| {
            if is_tls13(hello) {
                return Reply::Bytes(alert(70));
            }
            let certificate =
                record(22, &handshake_message(11, &tls12_certificate(&[LEAF, b"intermediate"])));
            Reply::Bytes([legacy_server_hello(0x0303, 0xc02f, 0, extensions), certificate].concat())
        })
    }

    #[test]
    fn hellos_request_scts_before_the_padding() {
        let keys = KeyShares::generate().unwrap();
        for hello in [tls13_scts_hello(&keys, Some("example.com")), tls12_scts_hello(Some("example.com"))] {
            let raw = hello
                .extensions
                .iter()
                .position(|e| matches!(e, Extension::Raw { kind: 18, data } if data.is_empty()));
            let padding = hello.extensions.iter().position(|e| matches!(e, Extension::Padding(_)));
            assert!(raw.is_some(), "{hello:?}");
            assert!(padding.is_none_or(|padding| padding == hello.extensions.len() - 1), "{hello:?}");
            let len = hello.handshake_message().unwrap().len();
            assert!(!(256..512).contains(&len), "{len} bytes");
        }
        let tls12 = tls12_scts_hello(None);
        assert_eq!(tls12.version, 0x0303);
        assert_eq!(tls12.cipher_suites.len(), MAX_SUITES_PER_HELLO);
    }

    #[tokio::test]
    async fn tls13_scts_come_from_the_leaf_entry() {
        let server = tls13_server(Some(LIST));
        let result = fetch_extension_scts(&server, &options()).await.unwrap();
        assert_eq!(
            result,
            ExtensionScts { version: 0x0304, sct_list: Some(LIST.to_vec()), leaf: Some(LEAF.to_vec()) }
        );
        assert_eq!(server.connections(), 1);
        let hello = &server.hellos.lock().unwrap()[0];
        assert_eq!(sent_extension(hello, 18), Some(Vec::new()));
        assert_eq!(&sent_extension(hello, 0).unwrap()[5..], b"example.com");
        assert_eq!(sent_suites(hello), tls13::SUITES);
    }

    #[tokio::test]
    async fn tls13_without_scts() {
        let result = fetch_extension_scts(&tls13_server(None), &options()).await.unwrap();
        assert_eq!(result, ExtensionScts { version: 0x0304, sct_list: None, leaf: Some(LEAF.to_vec()) });
    }

    #[tokio::test]
    async fn tls12_fallback_reads_the_server_hello_extension() {
        let server = tls12_server(&[(0xff01, &[0]), (18, LIST)]);
        let result = fetch_extension_scts(&server, &options()).await.unwrap();
        assert_eq!(
            result,
            ExtensionScts { version: 0x0303, sct_list: Some(LIST.to_vec()), leaf: Some(LEAF.to_vec()) }
        );
        assert_eq!(server.connections(), 2);
        let hellos = server.hellos.lock().unwrap().clone();
        assert!(is_tls13(&hellos[0]) && !is_tls13(&hellos[1]));
        assert_eq!(sent_extension(&hellos[1], 18), Some(Vec::new()));
    }

    #[tokio::test]
    async fn tls12_without_scts_or_certificate() {
        let result = fetch_extension_scts(&tls12_server(&[]), &options()).await.unwrap();
        assert_eq!(result, ExtensionScts { version: 0x0303, sct_list: None, leaf: Some(LEAF.to_vec()) });
        // anonymous suite: ServerKeyExchange right after the ServerHello
        let server = Scripted::responding(|_, hello| {
            if is_tls13(hello) {
                return Reply::Close;
            }
            let done = record(22, &handshake_message(14, &[]));
            Reply::Bytes([legacy_server_hello(0x0303, 0xc018, 0, &[]), done].concat())
        });
        let result = fetch_extension_scts(&server, &options()).await.unwrap();
        assert_eq!(result, ExtensionScts { version: 0x0303, sct_list: None, leaf: None });
    }

    #[tokio::test]
    async fn hello_retry_request_falls_back_to_tls12() {
        let server = Scripted::responding(|_, hello| {
            if is_tls13(hello) {
                return Reply::Bytes(hello_retry(0x1301, 0x11ec));
            }
            Reply::Bytes(alert(40))
        });
        let error = fetch_extension_scts(&server, &options()).await.unwrap_err();
        assert_eq!(
            error,
            "TLS 1.3: server asked for group 0x11ec (HelloRetryRequest); the probe has key shares for x25519, \
             secp256r1 and secp384r1 only; TLS 1.2: fatal alert handshake_failure (40)"
        );
    }

    #[tokio::test]
    async fn failures_name_both_attempts() {
        let error = fetch_extension_scts(&Scripted::new(vec![Reply::Close]), &options()).await.unwrap_err();
        assert!(error.starts_with("TLS 1.3: ") && error.contains("; TLS 1.2: "), "{error}");
        let refused = || std::future::ready(Err::<DuplexStream, _>(io::Error::other("refused")));
        let error = fetch_extension_scts(&refused, &options()).await.unwrap_err();
        assert_eq!(error, "TLS 1.3: refused; TLS 1.2: refused");
    }

    #[tokio::test]
    async fn malformed_certificate_messages_are_errors() {
        let server = Scripted::responding(|_, hello| {
            if is_tls13(hello) {
                return Reply::Bytes(tls13_flight(
                    hello,
                    0x1301,
                    &[(11, vec![0, 0, 0, 9]), (15, vec![4, 3, 0, 0])],
                ));
            }
            let certificate = record(22, &handshake_message(11, &[0, 0, 3, 0, 0, 0]));
            Reply::Bytes([legacy_server_hello(0x0303, 0xc02f, 0, &[]), certificate].concat())
        });
        let error = fetch_extension_scts(&server, &options()).await.unwrap_err();
        assert_eq!(error, "TLS 1.3: malformed Certificate message; TLS 1.2: malformed Certificate message");
    }

    #[test]
    fn tls13_certificate_parsing() {
        assert_eq!(
            tls13_leaf(&tls13_certificate(&[])),
            Ok(ExtensionScts { version: 0x0304, sct_list: None, leaf: None })
        );
        assert_eq!(
            tls13_leaf(&tls13_certificate(&[(LEAF, &[(5, &[1]), (18, LIST)])])),
            Ok(ExtensionScts { version: 0x0304, sct_list: Some(LIST.to_vec()), leaf: Some(LEAF.to_vec()) })
        );
        let good = tls13_certificate(&[(LEAF, &[])]);
        for bad in [&good[..good.len() - 1], &[&good[..], &[0]].concat(), &tls13_certificate(&[(b"", &[])])] {
            assert_eq!(tls13_leaf(bad), Err(ParseError::MalformedCertificate), "{bad:02x?}");
        }
    }

    // rustls servers: they never send SCTs, but their certificate must be found.

    fn connector(
        config: Arc<rustls::ServerConfig>,
    ) -> impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Sync + use<> {
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    #[tokio::test]
    async fn rustls_servers() {
        for (version, id) in [(&rustls::version::TLS13, 0x0304), (&rustls::version::TLS12, 0x0303)] {
            let identity = tls_check_testkit::with_intermediate(&["example.com"]);
            let leaf = identity.chain[0].to_vec();
            let server = connector(tls_check_testkit::server_config(identity, &[version]));
            let result = fetch_extension_scts(&server, &options()).await.unwrap();
            assert_eq!(result, ExtensionScts { version: id, sct_list: None, leaf: Some(leaf) });
        }
    }

    #[test]
    fn future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let server = Scripted::new(vec![Reply::Close]);
        assert_send(fetch_extension_scts(&server, &options()));
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let host = "www.google.com";
        let connector = move || tokio::net::TcpStream::connect((host, 443));
        let options = ProbeOptions { sni: Some(host.into()), timeout: Duration::from_secs(10) };
        let result = fetch_extension_scts(&connector, &options).await.unwrap();
        assert_eq!(result.version, 0x0304);
        assert!(result.leaf.is_some(), "{result:?}");
    }
}

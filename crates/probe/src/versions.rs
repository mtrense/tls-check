//! Protocol version enumeration: one raw `ClientHello` per version (`SSLv3` … TLS 1.3), the server's
//! first answer tells whether it speaks that version.
//!
//! The handshake is never completed: the connection is dropped after the `ServerHello`,
//! `HelloRetryRequest` or alert. Connections come from a [`Connect`] implementation, so the caller decides
//! about TCP, timeouts for connecting and STARTTLS dialogs.

use std::fmt;
use std::future::Future;
use std::io;
use std::time::Duration;

use tls_check_model::registry::{CipherSuite, GroupKind, NamedGroup, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Alert, ClientHello, Extension, KeyShareEntry, ParseError, ServerResponse};

/// Versions [`enumerate`] probes, oldest first (`SSLv2` needs a different hello format and is not probed).
pub const PROBED_VERSIONS: [ProtocolVersion; 5] = [
    ProtocolVersion::Ssl3,
    ProtocolVersion::Tls10,
    ProtocolVersion::Tls11,
    ProtocolVersion::Tls12,
    ProtocolVersion::Tls13,
];

/// At most this many cipher suites per hello: some servers reject longer lists, so the ~330 suites for
/// `SSLv3` … TLS 1.2 are offered in several hellos (common suites first) until one is accepted.
pub const MAX_SUITES_PER_HELLO: usize = 128;

/// Hellos whose handshake message is 256–511 bytes long are padded to 512: some servers (F5) hang on them
/// (RFC 7685 §1, as browsers do).
const PAD_FROM: usize = 256;
const PAD_TO: usize = 512;

const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_INSUFFICIENT_SECURITY: u8 = 71;

/// `x25519` public key: the base point (u = 9), a valid key; never used to complete a key exchange.
const X25519_KEY: [u8; 32] = {
    let mut key = [0; 32];
    key[0] = 9;
    key
};

/// Not random: the handshake is never completed, so a fixed value does no harm.
const CLIENT_RANDOM: [u8; 32] = *b"tls-check raw version probe 0001";

/// Common suites, offered first so that servers that close (instead of alerting) on a list without a
/// common suite still answer the first hello.
const COMMON_SUITES: [u16; 30] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE AEAD
    0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027, 0xc024, 0xc028, // ECDHE CBC
    0x009e, 0x009f, 0xccaa, 0x0033, 0x0039, 0x0067, 0x006b, // DHE
    0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d, // RSA
    0x000a, 0x0005, 0x0004, // 3DES, RC4
];

/// Opens a fresh connection to the server, ready for a `ClientHello` (TCP connected, STARTTLS done).
pub trait Connect {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    fn connect(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

impl<F, Fut, S> Connect for F
where
    F: Fn() -> Fut + Sync,
    Fut: Future<Output = io::Result<S>> + Send,
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    type Stream = S;

    fn connect(&self) -> impl Future<Output = io::Result<S>> + Send {
        self()
    }
}

/// Probe settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOptions {
    /// Sent as `server_name` (not with `SSLv3`, which has no extensions); `None` for IP targets.
    pub sni: Option<String>,
    /// How long to wait for the server's answer after sending a hello (connecting is the connector's job).
    pub timeout: Duration,
}

/// Whether the server speaks a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSupport {
    /// It answered with a `ServerHello` (or, TLS 1.3, a `HelloRetryRequest`) for this version.
    Supported {
        /// The suite it selected from the hello it accepted.
        cipher_suite: u16,
    },
    NotSupported(Rejection),
    /// No connection could be opened (or the hello not be built): nothing is known about the version.
    Failed(String),
}

/// How the server turned down a version (the last hello's answer, when several were sent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    Alert(Alert),
    /// The connection was closed or reset without an answer, as many servers do for unknown versions.
    Closed,
    /// No answer within [`ProbeOptions::timeout`].
    Timeout,
    /// It answered with another version (usually a lower one).
    OtherVersion(u16),
    /// The answer is not a valid TLS `ServerHello` or alert.
    Malformed(ParseError),
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejection::Alert(alert) => alert.fmt(f),
            Rejection::Closed => f.write_str("connection closed without an answer"),
            Rejection::Timeout => f.write_str("no answer (timeout)"),
            Rejection::OtherVersion(id) => match ProtocolVersion::from_id(*id) {
                Some(version) => write!(f, "server answered with {version}"),
                None => write!(f, "server answered with version {id:#06x}"),
            },
            Rejection::Malformed(error) => error.fmt(f),
        }
    }
}

/// Probes every version of [`PROBED_VERSIONS`], one after the other; results oldest first.
pub async fn enumerate<C: Connect>(
    connector: &C,
    options: &ProbeOptions,
) -> Vec<(ProtocolVersion, VersionSupport)> {
    let mut results = Vec::with_capacity(PROBED_VERSIONS.len());
    for version in PROBED_VERSIONS {
        results.push((version, probe_version(connector, version, options).await));
    }
    results
}

/// Probes one version: one hello for TLS 1.3, for older versions one per suite chunk (see
/// [`MAX_SUITES_PER_HELLO`]) until the server accepts one or rejects the version itself.
pub async fn probe_version<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> VersionSupport {
    let mut last = VersionSupport::Failed(format!("{version} cannot be probed"));
    for hello in hellos(version, options.sni.as_deref()) {
        let answer = match exchange(connector, &hello, options.timeout).await {
            Ok(answer) => answer,
            Err(failure) => return VersionSupport::Failed(failure),
        };
        let support = judge(version, answer);
        let next_chunk = matches!(
            &support,
            VersionSupport::NotSupported(
                Rejection::Closed
                    | Rejection::Alert(Alert {
                        description: ALERT_HANDSHAKE_FAILURE | ALERT_INSUFFICIENT_SECURITY,
                        ..
                    })
            )
        );
        last = support;
        if !next_chunk {
            break;
        }
    }
    last
}

/// What came back for one hello.
#[derive(Debug)]
enum Answer {
    Response(ServerResponse),
    Closed,
    Timeout,
    Malformed(ParseError),
}

/// Connects, sends `hello` and reads until the first complete answer; `Err` = could not connect or encode.
async fn exchange<C: Connect>(
    connector: &C,
    hello: &ClientHello,
    timeout: Duration,
) -> Result<Answer, String> {
    let bytes = hello.encode().map_err(|e| e.to_string())?;
    let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
    let talk = async {
        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
            return Answer::Closed;
        }
        let mut received = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match ServerResponse::parse(&received) {
                Ok(Some(response)) => return Answer::Response(response),
                Ok(None) => {}
                Err(error) => return Answer::Malformed(error),
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return Answer::Closed,
                Ok(n) => received.extend_from_slice(&buf[..n]),
            }
        }
    };
    Ok(tokio::time::timeout(timeout, talk).await.unwrap_or(Answer::Timeout))
}

fn judge(version: ProtocolVersion, answer: Answer) -> VersionSupport {
    let hello = match answer {
        Answer::Response(ServerResponse::ServerHello(hello) | ServerResponse::HelloRetryRequest(hello)) => {
            hello
        }
        Answer::Response(ServerResponse::Alert(alert)) => {
            return VersionSupport::NotSupported(Rejection::Alert(alert));
        }
        Answer::Closed => return VersionSupport::NotSupported(Rejection::Closed),
        Answer::Timeout => return VersionSupport::NotSupported(Rejection::Timeout),
        Answer::Malformed(error) => return VersionSupport::NotSupported(Rejection::Malformed(error)),
    };
    let selected = hello.selected_version();
    if selected == version.id() {
        VersionSupport::Supported { cipher_suite: hello.cipher_suite }
    } else {
        VersionSupport::NotSupported(Rejection::OtherVersion(selected))
    }
}

/// The hellos probing `version`, in the order they are tried.
pub(crate) fn hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    match version {
        ProtocolVersion::Ssl2 => Vec::new(),
        ProtocolVersion::Tls13 => vec![tls13_hello(sni)],
        _ => legacy_suites()
            .chunks(MAX_SUITES_PER_HELLO)
            .map(|suites| legacy_hello(version, suites, sni))
            .collect(),
    }
}

/// All registered suites usable before TLS 1.3 (no signalling values), [`COMMON_SUITES`] first, the rest
/// by code point.
pub(crate) fn legacy_suites() -> Vec<u16> {
    let rest = CipherSuite::all()
        .iter()
        .filter(|s| !s.is_tls13() && !s.is_signalling() && !COMMON_SUITES.contains(&s.id))
        .map(|s| s.id);
    COMMON_SUITES.iter().copied().chain(rest).collect()
}

/// Signature schemes offered with TLS 1.2 and 1.3: ECDSA, RSA-PSS, Ed25519/Ed448, RSA `PKCS#1`, legacy SHA-1.
const SIGNATURE_SCHEMES: [u16; 15] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501,
    0x0601, 0x0201,
];

fn elliptic_curves() -> Vec<u16> {
    NamedGroup::all().iter().filter(|g| g.kind == GroupKind::EllipticCurve).map(|g| g.id).collect()
}

fn tls13_hello(sni: Option<&str>) -> ClientHello {
    let tls13_suites = CipherSuite::all().iter().filter(|s| s.is_tls13()).map(|s| s.id).collect();
    // x25519 first (the key share), then the other common groups incl. post-quantum hybrids and FFDHE;
    // a server preferring one of those answers with a `HelloRetryRequest`, which also proves TLS 1.3.
    let groups = vec![0x001d, 0x11ec, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
    let mut extensions = server_name(sni);
    extensions.extend([
        Extension::SupportedGroups(groups),
        Extension::SignatureAlgorithms(SIGNATURE_SCHEMES.to_vec()),
        Extension::SupportedVersions(vec![ProtocolVersion::Tls13.id()]),
        Extension::KeyShare(vec![KeyShareEntry { group: 0x001d, key_exchange: X25519_KEY.to_vec() }]),
    ]);
    padded(ClientHello {
        record_version: ProtocolVersion::Tls10.id(),
        version: ProtocolVersion::Tls12.id(),
        random: CLIENT_RANDOM,
        // middlebox compatibility mode (RFC 8446 §D.4)
        session_id: CLIENT_RANDOM.to_vec(),
        cipher_suites: tls13_suites,
        compression_methods: vec![0],
        extensions,
    })
}

fn legacy_hello(version: ProtocolVersion, suites: &[u16], sni: Option<&str>) -> ClientHello {
    let extensions = if version == ProtocolVersion::Ssl3 {
        Vec::new()
    } else {
        let mut extensions = server_name(sni);
        extensions.extend([
            Extension::SupportedGroups(elliptic_curves()),
            Extension::EcPointFormats(vec![0]),
            Extension::SignatureAlgorithms(SIGNATURE_SCHEMES.to_vec()),
            Extension::RenegotiationInfo(Vec::new()),
        ]);
        extensions
    };
    padded(ClientHello {
        record_version: version.id().min(ProtocolVersion::Tls10.id()),
        version: version.id(),
        random: CLIENT_RANDOM,
        session_id: Vec::new(),
        cipher_suites: suites.to_vec(),
        compression_methods: vec![0],
        extensions,
    })
}

fn server_name(sni: Option<&str>) -> Vec<Extension> {
    sni.map(|name| Extension::ServerName(name.to_owned())).into_iter().collect()
}

/// Adds a `padding` extension when the handshake message would be 256–511 bytes long (hellos without
/// extensions, i.e. `SSLv3`, are left alone).
fn padded(mut hello: ClientHello) -> ClientHello {
    if hello.extensions.is_empty() {
        return hello;
    }
    let len = hello.handshake_message().map_or(0, |m| m.len());
    if (PAD_FROM..PAD_TO).contains(&len) {
        hello.extensions.push(Extension::Padding((PAD_TO - len).saturating_sub(4)));
    }
    hello
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::DuplexStream;

    use super::*;

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    // Hello construction.

    fn extension_kinds(hello: &ClientHello) -> Vec<u16> {
        hello.extensions.iter().map(Extension::kind).collect()
    }

    #[test]
    fn tls13_hello_offers_only_tls13_with_an_x25519_share() {
        let hellos = hellos(ProtocolVersion::Tls13, Some("example.com"));
        let [hello] = hellos.as_slice() else { panic!("one hello expected") };
        assert_eq!((hello.record_version, hello.version), (0x0301, 0x0303));
        assert_eq!(hello.session_id.len(), 32);
        assert!(hello.cipher_suites.contains(&0x1301));
        assert!(hello.cipher_suites.iter().all(|id| CipherSuite::from_id(*id).unwrap().is_tls13()));
        assert!(hello.extensions.contains(&Extension::SupportedVersions(vec![0x0304])));
        assert!(hello.extensions.contains(&Extension::ServerName("example.com".into())));
        assert!(hello.extensions.contains(&Extension::KeyShare(vec![KeyShareEntry {
            group: 0x001d,
            key_exchange: X25519_KEY.to_vec()
        }])));
    }

    #[test]
    fn legacy_hellos_carry_the_version_and_chunk_the_suites() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            let hellos = hellos(version, None);
            assert_eq!(hellos.len(), legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO));
            for hello in &hellos {
                assert_eq!((hello.record_version, hello.version), (0x0301, version.id()));
                assert!(hello.cipher_suites.len() <= MAX_SUITES_PER_HELLO);
                assert!(!extension_kinds(hello).contains(&0), "no SNI without a name");
                assert!(!extension_kinds(hello).contains(&43), "no supported_versions");
                assert!(hello.extensions.contains(&Extension::RenegotiationInfo(Vec::new())));
            }
            let offered: Vec<u16> = hellos.iter().flat_map(|h| h.cipher_suites.clone()).collect();
            assert_eq!(offered, legacy_suites());
        }
    }

    #[test]
    fn ssl3_hellos_have_no_extensions() {
        for hello in hellos(ProtocolVersion::Ssl3, Some("example.com")) {
            assert_eq!((hello.record_version, hello.version), (0x0300, 0x0300));
            assert_eq!(hello.extensions, []);
        }
    }

    #[test]
    fn ssl2_is_not_probed() {
        assert_eq!(hellos(ProtocolVersion::Ssl2, None), []);
        assert!(!PROBED_VERSIONS.contains(&ProtocolVersion::Ssl2));
    }

    #[test]
    fn legacy_suites_are_registered_once_common_ones_first() {
        let suites = legacy_suites();
        assert_eq!(suites[..COMMON_SUITES.len()], COMMON_SUITES);
        let mut sorted = suites.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), suites.len(), "no duplicates");
        for id in &suites {
            let suite = CipherSuite::from_id(*id).unwrap();
            assert!(!suite.is_tls13() && !suite.is_signalling(), "{}", suite.name);
        }
        let expected = CipherSuite::all().iter().filter(|s| !s.is_tls13() && !s.is_signalling()).count();
        assert_eq!(suites.len(), expected);
    }

    #[test]
    fn hellos_between_256_and_511_bytes_are_padded_to_512() {
        let short = |n: usize| ClientHello {
            record_version: 0x0301,
            version: 0x0303,
            random: [0; 32],
            session_id: Vec::new(),
            cipher_suites: vec![0x002f; n],
            compression_methods: vec![0],
            extensions: vec![Extension::RenegotiationInfo(Vec::new())],
        };
        let len = |hello: &ClientHello| hello.handshake_message().unwrap().len();
        for n in [1, 100, 105, 120, 200, 230] {
            let before = len(&short(n));
            let after = len(&padded(short(n)));
            if (256..512).contains(&before) {
                assert!((512..=515).contains(&after), "{n} suites: {before} → {after}");
            } else {
                assert_eq!(after, before, "{n} suites");
            }
        }
        for version in PROBED_VERSIONS.into_iter().filter(|v| *v != ProtocolVersion::Ssl3) {
            for hello in hellos(version, Some("example.com")) {
                assert!(!(256..512).contains(&len(&hello)), "{version}: {}", len(&hello));
            }
        }
    }

    // Probing against rustls servers.

    fn rustls_server(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Sync + use<> {
        let config =
            tls_check_testkit::server_config(tls_check_testkit::self_signed(&["example.com"]), versions);
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    fn supported(results: &[(ProtocolVersion, VersionSupport)]) -> Vec<ProtocolVersion> {
        results
            .iter()
            .filter(|(_, support)| matches!(support, VersionSupport::Supported { .. }))
            .map(|(version, _)| *version)
            .collect()
    }

    #[tokio::test]
    async fn rustls_tls13_and_tls12() {
        let connector = rustls_server(&[&rustls::version::TLS13, &rustls::version::TLS12]);
        let results = enumerate(&connector, &options()).await;
        assert_eq!(results.iter().map(|(v, _)| *v).collect::<Vec<_>>(), PROBED_VERSIONS);
        assert_eq!(supported(&results), [ProtocolVersion::Tls12, ProtocolVersion::Tls13]);
        let VersionSupport::Supported { cipher_suite } = results[4].1 else { panic!() };
        assert!(CipherSuite::from_id(cipher_suite).unwrap().is_tls13());
        let VersionSupport::Supported { cipher_suite } = results[3].1 else { panic!() };
        assert!(COMMON_SUITES.contains(&cipher_suite));
        for (version, support) in &results[..3] {
            assert!(matches!(support, VersionSupport::NotSupported(_)), "{version}: {support:?}");
        }
    }

    #[tokio::test]
    async fn rustls_tls13_only() {
        let connector = rustls_server(&[&rustls::version::TLS13]);
        let results = enumerate(&connector, &options()).await;
        assert_eq!(supported(&results), [ProtocolVersion::Tls13]);
        assert!(matches!(results[3].1, VersionSupport::NotSupported(Rejection::Alert(_))), "{results:?}");
    }

    #[tokio::test]
    async fn rustls_tls12_only() {
        let connector = rustls_server(&[&rustls::version::TLS12]);
        let results = enumerate(&connector, &options()).await;
        assert_eq!(supported(&results), [ProtocolVersion::Tls12]);
        assert!(matches!(results[4].1, VersionSupport::NotSupported(_)), "{results:?}");
    }

    // Probing against scripted servers.

    #[derive(Debug, Clone)]
    enum Reply {
        Bytes(Vec<u8>),
        Close,
        Hang,
    }

    /// Answers connection n with `replies[n]` (the last one repeated) and records the hellos received.
    #[derive(Clone)]
    struct Scripted {
        replies: Vec<Reply>,
        hellos: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Scripted {
        fn new(replies: Vec<Reply>) -> Self {
            Scripted { replies, hellos: Arc::default() }
        }

        fn connections(&self) -> usize {
            self.hellos.lock().unwrap().len()
        }
    }

    impl Connect for Scripted {
        type Stream = DuplexStream;

        fn connect(&self) -> impl Future<Output = io::Result<DuplexStream>> + Send {
            let (client, mut server) = tokio::io::duplex(1 << 16);
            let index = self.hellos.lock().unwrap().len();
            self.hellos.lock().unwrap().push(Vec::new());
            let reply = self.replies[index.min(self.replies.len() - 1)].clone();
            let hellos = Arc::clone(&self.hellos);
            tokio::spawn(async move {
                let mut header = [0; 5];
                server.read_exact(&mut header).await.unwrap();
                let mut body = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                server.read_exact(&mut body).await.unwrap();
                hellos.lock().unwrap()[index] = [&header[..], &body].concat();
                match reply {
                    Reply::Bytes(bytes) => {
                        let _ = server.write_all(&bytes).await;
                    }
                    Reply::Close => {}
                    Reply::Hang => std::future::pending().await,
                }
            });
            std::future::ready(Ok(client))
        }
    }

    fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
        let len = u16::try_from(fragment.len()).unwrap().to_be_bytes();
        [&[content_type, 3, 3][..], &len, fragment].concat()
    }

    fn server_hello(version: u16, suite: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([1; 32]);
        body.push(0); // session_id
        body.extend(suite.to_be_bytes());
        body.push(0); // compression
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        record(22, &[&[2][..], &len[1..], &body].concat())
    }

    fn alert(description: u8) -> Vec<u8> {
        record(21, &[2, description])
    }

    fn sent_suites(hello: &[u8]) -> Vec<u16> {
        // record header 5, handshake header 4, version 2, random 32, session_id (length + bytes)
        let at = 5 + 4 + 2 + 32;
        let at = at + 1 + usize::from(hello[at]);
        let len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
        hello[at + 2..at + 2 + len].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }

    #[tokio::test]
    async fn accepted_version_ends_the_probe() {
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0302, 0xc013))]);
        let support = probe_version(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(support, VersionSupport::Supported { cipher_suite: 0xc013 });
        assert_eq!(server.connections(), 1);
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_suites(&hello), legacy_suites()[..MAX_SUITES_PER_HELLO]);
    }

    #[tokio::test]
    async fn handshake_failure_tries_the_next_suite_chunk() {
        let server = Scripted::new(vec![
            Reply::Bytes(alert(ALERT_HANDSHAKE_FAILURE)),
            Reply::Bytes(alert(ALERT_INSUFFICIENT_SECURITY)),
            Reply::Bytes(server_hello(0x0301, 0x0013)),
        ]);
        let support = probe_version(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(support, VersionSupport::Supported { cipher_suite: 0x0013 });
        let hellos = server.hellos.lock().unwrap().clone();
        let offered: Vec<u16> = hellos.iter().flat_map(|h| sent_suites(h)).collect();
        assert_eq!(offered, legacy_suites()[..offered.len()]);
        assert_eq!(hellos.len(), 3);
    }

    #[tokio::test]
    async fn all_chunks_rejected_reports_the_last_answer() {
        let server = Scripted::new(vec![Reply::Bytes(alert(ALERT_HANDSHAKE_FAILURE))]);
        let support = probe_version(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            support,
            VersionSupport::NotSupported(Rejection::Alert(Alert { level: 2, description: 40 }))
        );
        assert_eq!(server.connections(), hellos(ProtocolVersion::Tls12, None).len());
    }

    #[tokio::test]
    async fn closed_connections_try_every_chunk() {
        let server = Scripted::new(vec![Reply::Close]);
        let support = probe_version(&server, ProtocolVersion::Ssl3, &options()).await;
        assert_eq!(support, VersionSupport::NotSupported(Rejection::Closed));
        assert_eq!(server.connections(), hellos(ProtocolVersion::Ssl3, None).len());
    }

    #[tokio::test]
    async fn protocol_version_alert_is_final() {
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        let support = probe_version(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(
            support,
            VersionSupport::NotSupported(Rejection::Alert(Alert { level: 2, description: 70 }))
        );
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn lower_version_answer_is_not_support() {
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0303, 0xc02f))]);
        let support = probe_version(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(support, VersionSupport::NotSupported(Rejection::OtherVersion(0x0303)));
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn silence_times_out_once() {
        let server = Scripted::new(vec![Reply::Hang]);
        let support = probe_version(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(support, VersionSupport::NotSupported(Rejection::Timeout));
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn non_tls_answer_is_malformed() {
        let server = Scripted::new(vec![Reply::Bytes(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())]);
        let support = probe_version(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            support,
            VersionSupport::NotSupported(Rejection::Malformed(ParseError::UnexpectedContentType(72)))
        );
    }

    #[tokio::test]
    async fn connect_failure_is_failed() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let support = probe_version(&refuse, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(support, VersionSupport::Failed("connection refused".into()));
    }

    // Live hosts (`just test-live`).

    async fn live(host: &'static str, port: u16) -> Vec<(ProtocolVersion, VersionSupport)> {
        let connector = move || tokio::net::TcpStream::connect((host, port));
        let options = ProbeOptions { sni: Some(host.into()), timeout: Duration::from_secs(10) };
        enumerate(&connector, &options).await
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let results = live("www.google.com", 443).await;
        let found = supported(&results);
        assert!(
            found.contains(&ProtocolVersion::Tls13) && found.contains(&ProtocolVersion::Tls12),
            "{results:?}"
        );
        assert!(!found.contains(&ProtocolVersion::Ssl3), "{results:?}");
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_tls10_only_server() {
        let results = live("tls-v1-0.badssl.com", 1010).await;
        assert_eq!(supported(&results), [ProtocolVersion::Tls10], "{results:?}");
    }

    #[test]
    fn rejection_messages() {
        assert_eq!(
            Rejection::Alert(Alert { level: 2, description: 70 }).to_string(),
            "fatal alert protocol_version (70)"
        );
        assert_eq!(Rejection::Closed.to_string(), "connection closed without an answer");
        assert_eq!(Rejection::Timeout.to_string(), "no answer (timeout)");
        assert_eq!(Rejection::OtherVersion(0x0303).to_string(), "server answered with TLSv1.2");
        assert_eq!(Rejection::OtherVersion(0x7f1c).to_string(), "server answered with version 0x7f1c");
        assert_eq!(
            Rejection::Malformed(ParseError::UnexpectedContentType(72)).to_string(),
            "not a TLS record (content type 72)"
        );
    }
}

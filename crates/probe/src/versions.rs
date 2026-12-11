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

use crate::{
    Alert, ClientHello, Extension, KeyShareEntry, ParseError, ServerFlight, ServerHello, ServerResponse,
};

/// Versions [`enumerate`] probes, oldest first (`SSLv2` needs a different hello format, see
/// [`crate::probe_ssl2`]).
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
    /// An `SSLv2` `ERROR` message with this code (answer to the `SSLv2` hello, see [`crate::probe_ssl2`]).
    Ssl2Error(u16),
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
            Rejection::Ssl2Error(code) => {
                write!(f, "SSLv2 error {code:#06x}")?;
                match ssl2_error_name(*code) {
                    Some(name) => write!(f, " ({name})"),
                    None => Ok(()),
                }
            }
        }
    }
}

/// `SSLv2` error codes (draft-hickman-netscape-ssl-00, appendix B).
fn ssl2_error_name(code: u16) -> Option<&'static str> {
    Some(match code {
        1 => "NO-CIPHER-ERROR",
        2 => "NO-CERTIFICATE-ERROR",
        4 => "BAD-CERTIFICATE-ERROR",
        6 => "UNSUPPORTED-CERTIFICATE-TYPE-ERROR",
        _ => return None,
    })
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
        let next_chunk = no_common_suite(&support);
        last = support;
        if !next_chunk {
            break;
        }
    }
    last
}

/// Whether the server turned the hello down for lack of a common suite (`handshake_failure`,
/// `insufficient_security` or closing without an answer), not for the version.
pub(crate) fn no_common_suite(support: &VersionSupport) -> bool {
    matches!(
        support,
        VersionSupport::NotSupported(
            Rejection::Closed
                | Rejection::Alert(Alert {
                    description: ALERT_HANDSHAKE_FAILURE | ALERT_INSUFFICIENT_SECURITY,
                    ..
                })
        )
    )
}

/// What came back for one hello.
#[derive(Debug)]
pub(crate) enum Answer<R = ServerResponse> {
    Response(R),
    Closed,
    Timeout,
    Malformed(ParseError),
}

/// Connects, sends `hello` and reads until the first complete answer; `Err` = could not connect or encode.
pub(crate) async fn exchange<C: Connect>(
    connector: &C,
    hello: &ClientHello,
    timeout: Duration,
) -> Result<Answer, String> {
    exchange_with(connector, hello, timeout, ServerResponse::parse).await
}

/// [`exchange`] reading until `parse` (called with everything received so far) finds the answer complete.
pub(crate) async fn exchange_with<C: Connect, R>(
    connector: &C,
    hello: &ClientHello,
    timeout: Duration,
    parse: impl Fn(&[u8]) -> Result<Option<R>, ParseError>,
) -> Result<Answer<R>, String> {
    let bytes = hello.encode().map_err(|e| e.to_string())?;
    exchange_bytes(connector, bytes, timeout, parse).await
}

/// [`exchange_with`] sending `bytes` as they are (e.g. an `SSLv2` hello).
pub(crate) async fn exchange_bytes<C: Connect, R>(
    connector: &C,
    bytes: Vec<u8>,
    timeout: Duration,
    parse: impl Fn(&[u8]) -> Result<Option<R>, ParseError>,
) -> Result<Answer<R>, String> {
    let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
    let talk = async {
        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
            return Answer::Closed;
        }
        let mut received = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match parse(&received) {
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

/// `talk` within `limit`, [`Answer::Timeout`] after it.
pub(crate) async fn timeout<R>(limit: Duration, talk: impl Future<Output = Answer<R>>) -> Answer<R> {
    tokio::time::timeout(limit, talk).await.unwrap_or(Answer::Timeout)
}

/// Sends `bytes` (if any), then reads into `received` until `parse` (called with everything received on
/// the connection so far) finds the answer complete.
pub(crate) async fn read_until<S: AsyncRead + AsyncWrite + Unpin, R>(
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

/// A connection on which the server answered a hello with a TLS ≤ 1.2 `ServerHello` for the probed
/// version, its flight read up to `ServerHelloDone`.
pub(crate) struct AcceptedFlight<S> {
    pub(crate) stream: S,
    /// Everything received so far (the flight, possibly more).
    pub(crate) received: Vec<u8>,
    pub(crate) server_hello: ServerHello,
}

/// Tries `hellos` (TLS ≤ 1.2 hellos for `version`, one connection each) until the server answers one with
/// a `ServerHello` for `version`, read up to `ServerHelloDone`; a hello without a common cipher suite moves
/// on to the next one.
///
/// # Errors
///
/// The reason when the server accepted none of the hellos, answered with another version, another alert or
/// something unexpected, or could not be reached; `no_hellos` when `hellos` is empty.
pub(crate) async fn accepted_flight<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    hellos: Vec<ClientHello>,
    options: &ProbeOptions,
    no_hellos: impl FnOnce() -> String,
) -> Result<AcceptedFlight<C::Stream>, String> {
    let mut last = None;
    for hello in hellos {
        let bytes = hello.encode().map_err(|e| e.to_string())?;
        let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
        let mut received = Vec::new();
        let answer = timeout(
            options.timeout,
            read_until(&mut stream, &mut received, Some(&bytes), ServerHello::parse_through_hello_done),
        )
        .await;
        if let Answer::Response(ServerResponse::ServerHello(server_hello)) = &answer
            && server_hello.selected_version() == version.id()
        {
            let server_hello = server_hello.clone();
            return Ok(AcceptedFlight { stream, received, server_hello });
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
        None => no_hellos(),
    })
}

pub(crate) fn judge(version: ProtocolVersion, answer: Answer) -> VersionSupport {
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

/// Why a hello failed, from an answer that did not carry the expected choice; `Ok(None)` = no common group
/// (or suite).
pub(crate) fn rejected(version: ProtocolVersion, answer: Answer) -> Result<Option<u16>, String> {
    let support = judge(version, answer);
    if no_common_suite(&support) {
        return Ok(None);
    }
    match support {
        VersionSupport::NotSupported(rejection) => Err(rejection.to_string()),
        VersionSupport::Failed(reason) => Err(reason),
        VersionSupport::Supported { .. } => Err("server answered without the key exchange".into()),
    }
}

/// The `ServerResponse` part of a [`ServerFlight`] answer, for [`rejected`].
pub(crate) fn response_of(answer: Answer<ServerFlight>) -> Answer {
    match answer {
        Answer::Response(flight) => Answer::Response(flight.response),
        Answer::Closed => Answer::Closed,
        Answer::Timeout => Answer::Timeout,
        Answer::Malformed(error) => Answer::Malformed(error),
    }
}

/// The hellos probing `version`, in the order they are tried.
pub(crate) fn hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    match version {
        ProtocolVersion::Ssl2 => Vec::new(),
        ProtocolVersion::Tls13 => {
            vec![tls13_hello(&tls13_suites(), &TLS13_GROUPS, x25519_share(), &SIGNATURE_SCHEMES, sni)]
        }
        _ => {
            let curves = elliptic_curves();
            legacy_suites()
                .chunks(MAX_SUITES_PER_HELLO)
                .map(|suites| legacy_hello(version, suites, &curves, &SIGNATURE_SCHEMES, sni))
                .collect()
        }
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
pub(crate) const SIGNATURE_SCHEMES: [u16; 15] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501,
    0x0601, 0x0201,
];

/// All registered elliptic curves, by code point (incl. the explicit-curve markers `0xff01`/`0xff02`).
pub(crate) fn elliptic_curves() -> Vec<u16> {
    NamedGroup::all().iter().filter(|g| g.kind == GroupKind::EllipticCurve).map(|g| g.id).collect()
}

/// All registered TLS 1.3 suites, by code point.
pub(crate) fn tls13_suites() -> Vec<u16> {
    CipherSuite::all().iter().filter(|s| s.is_tls13()).map(|s| s.id).collect()
}

/// Groups of the version probe's TLS 1.3 hello: x25519 first (the key share), then the other common groups
/// incl. post-quantum hybrids and FFDHE; a server preferring one of those answers with a
/// `HelloRetryRequest`, which also proves TLS 1.3.
pub(crate) const TLS13_GROUPS: [u16; 11] =
    [0x001d, 0x11ec, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];

/// The x25519 key share of [`TLS13_GROUPS`].
pub(crate) fn x25519_share() -> Vec<KeyShareEntry> {
    vec![KeyShareEntry { group: 0x001d, key_exchange: X25519_KEY.to_vec() }]
}

/// A TLS 1.3-only hello offering `suites`, `groups` with `key_shares` (may be empty: the server then
/// answers with a `HelloRetryRequest` naming the group it chose) and `signature_schemes`.
pub(crate) fn tls13_hello(
    suites: &[u16],
    groups: &[u16],
    key_shares: Vec<KeyShareEntry>,
    signature_schemes: &[u16],
    sni: Option<&str>,
) -> ClientHello {
    let mut extensions = server_name(sni);
    extensions.extend([
        Extension::SupportedGroups(groups.to_vec()),
        Extension::SignatureAlgorithms(signature_schemes.to_vec()),
        Extension::SupportedVersions(vec![ProtocolVersion::Tls13.id()]),
        Extension::KeyShare(key_shares),
    ]);
    padded(ClientHello {
        record_version: ProtocolVersion::Tls10.id(),
        version: ProtocolVersion::Tls12.id(),
        random: CLIENT_RANDOM,
        // middlebox compatibility mode (RFC 8446 §D.4)
        session_id: CLIENT_RANDOM.to_vec(),
        cipher_suites: suites.to_vec(),
        compression_methods: vec![0],
        extensions,
    })
}

/// A hello for `version` < TLS 1.3 offering `suites`, the elliptic curves `groups` and
/// `signature_schemes` (`SSLv3`: no extensions, so neither groups nor signature schemes).
pub(crate) fn legacy_hello(
    version: ProtocolVersion,
    suites: &[u16],
    groups: &[u16],
    signature_schemes: &[u16],
    sni: Option<&str>,
) -> ClientHello {
    let extensions = if version == ProtocolVersion::Ssl3 {
        Vec::new()
    } else {
        let mut extensions = server_name(sni);
        extensions.extend([
            Extension::SupportedGroups(groups.to_vec()),
            Extension::EcPointFormats(vec![0]),
            Extension::SignatureAlgorithms(signature_schemes.to_vec()),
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
pub(crate) fn padded(mut hello: ClientHello) -> ClientHello {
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
    use std::sync::Arc;

    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{Reply, Scripted, alert, sent_suites, server_hello};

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
        assert!(hello.extensions.contains(&Extension::KeyShare(x25519_share())));
        assert!(hello.extensions.contains(&Extension::SupportedGroups(TLS13_GROUPS.to_vec())));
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
                assert!(hello.extensions.contains(&Extension::SupportedGroups(elliptic_curves())));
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

    #[tokio::test]
    async fn enumerates_over_tcp() {
        // TLS 1.2 only: other versions get a protocol_version alert, SSLv3 a closed connection
        let server = Scripted::responding(|_, hello| match hello[9..11] {
            [3, 3] if crate::test_support::sent_extension(hello, 43).is_none() => {
                Reply::Bytes(server_hello(0x0303, sent_suites(hello)[0]))
            }
            [3, 0] => Reply::Close,
            _ => Reply::Bytes(alert(70)),
        });
        let port = server.serve_loopback();
        let connector = move || tokio::net::TcpStream::connect(("127.0.0.1", port));
        let results = enumerate(&connector, &options()).await;
        assert_eq!(supported(&results), [ProtocolVersion::Tls12], "{results:?}");
        assert_eq!(results[0].1, VersionSupport::NotSupported(Rejection::Closed));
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

//! rustls handshake with a permissive verifier that captures the presented chain instead of judging it.
//!
//! Certificate validation happens separately (`tls-check-cert`), so expired, self-signed or mismatched
//! certificates still complete the handshake and can be reported.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
pub use rustls::{CipherSuite, NamedGroup, ProtocolVersion};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tls_check_model::{CodePoint, Finding, FindingId, Host, Severity, registry};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::client_auth::{CaptureClientAuth, ClientAuthRequest, ClientIdentity};
use crate::tcp::format_duration;

/// Outcome of verifying the server's handshake signature (`CertificateVerify` in TLS 1.3,
/// `ServerKeyExchange` in TLS 1.2) against the leaf certificate's public key.
#[derive(Debug, Clone, PartialEq)]
pub enum SignatureCheck {
    /// The server sent no handshake signature (TLS 1.2 RSA key exchange).
    NotPresent,
    /// The signature is valid for the leaf's key.
    Verified,
    /// The signature did not verify or uses an algorithm/key rustls does not accept (e.g. RSA < 2048 bit).
    Failed(rustls::Error),
}

/// The handshake could not be completed.
#[derive(Debug, Clone, PartialEq)]
pub enum HandshakeError {
    /// The hostname is not usable as a TLS server name.
    InvalidServerName(String),
    /// The handshake did not finish within the timeout.
    Timeout(Duration),
    /// TLS protocol failure: alert from the server, malformed or unexpected message, …
    Tls(rustls::Error),
    /// Transport failure: connection reset, closed by the server, …
    Io { kind: io::ErrorKind, message: String },
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TLS handshake: ")?;
        match self {
            HandshakeError::InvalidServerName(name) => write!(f, "{name:?} is not a valid server name"),
            HandshakeError::Timeout(timeout) => write!(f, "timed out after {}", format_duration(*timeout)),
            HandshakeError::Tls(error) => write!(f, "{error}"),
            HandshakeError::Io { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<io::Error> for HandshakeError {
    /// tokio-rustls reports TLS failures as `io::Error` wrapping a [`rustls::Error`].
    fn from(error: io::Error) -> Self {
        match error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
            Some(tls) => HandshakeError::Tls(tls.clone()),
            None => HandshakeError::Io { kind: error.kind(), message: error.to_string() },
        }
    }
}

/// Parameters negotiated in a completed handshake.
///
/// Values are kept as wire types (IANA code points) so unknown values survive; the `*_name` methods give
/// display names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    pub version: ProtocolVersion,
    pub cipher_suite: CipherSuite,
    /// Key exchange group; `None` for TLS 1.2 RSA key exchange.
    pub group: Option<NamedGroup>,
    /// Protocol agreed via ALPN; `None` if none was offered or accepted.
    pub alpn: Option<Vec<u8>>,
    /// Stapled OCSP response (raw DER, not parsed or validated); `None` if the server stapled nothing.
    pub ocsp_response: Option<Vec<u8>>,
    /// The server's request for a client certificate; `None` if it requested none.
    pub client_auth: Option<ClientAuthRequest>,
    /// From sending the `ClientHello` to receiving the server's `Finished`.
    pub handshake_time: Duration,
}

impl Negotiated {
    /// IANA registry names (`tls_check_model::registry`), e.g. `TLSv1.3`; unregistered versions as hex code
    /// point.
    pub fn version_name(&self) -> String {
        CodePoint::version(u16::from(self.version)).name
    }

    /// E.g. `TLS_AES_128_GCM_SHA256`; unregistered suites as hex code point.
    pub fn cipher_suite_name(&self) -> String {
        CodePoint::cipher_suite(u16::from(self.cipher_suite)).name
    }

    /// E.g. `X25519MLKEM768`, `secp256r1`, `x25519`; unregistered groups as hex code point.
    pub fn group_name(&self) -> Option<String> {
        self.group.map(|group| CodePoint::group(u16::from(group)).name)
    }

    /// Findings about the negotiated parameters: `kx.no_pq` (`WARN`) unless the key exchange group is
    /// post-quantum (hybrid or pure ML-KEM).
    pub fn findings(&self) -> Vec<Finding> {
        if self.group.is_some_and(is_post_quantum) {
            return Vec::new();
        }
        let kx = self.group_name().unwrap_or_else(|| "RSA key exchange".to_owned());
        let version = self.version_name();
        let advice = if self.version == ProtocolVersion::TLSv1_3 {
            "enable a hybrid post-quantum group such as X25519MLKEM768"
        } else {
            "post-quantum groups require TLS 1.3 and a hybrid group such as X25519MLKEM768"
        };
        vec![
            Finding::new(FindingId::KxNoPq, Severity::Warn, "No post-quantum key exchange")
                .with_detail(format!("Negotiated {kx} over {version}; {advice}")),
        ]
    }

    /// ALPN protocol ID as text if printable ASCII, otherwise hex.
    pub fn alpn_name(&self) -> Option<String> {
        self.alpn.as_deref().map(|id| match std::str::from_utf8(id) {
            Ok(text) if text.bytes().all(|b| b.is_ascii_graphic()) => text.to_owned(),
            _ => hex(id),
        })
    }
}

/// ML-KEM based groups: the hybrids and pure ML-KEM (see `registry::NamedGroup::is_post_quantum`).
fn is_post_quantum(group: NamedGroup) -> bool {
    registry::NamedGroup::from_id(u16::from(group)).is_some_and(registry::NamedGroup::is_post_quantum)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::from("0x"), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Client side settings of a handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeOptions {
    /// Name the client connects to; sent as SNI if it is a DNS name and `send_sni` is set. IP literals are
    /// never sent (RFC 6066). The certificate is not checked against it here (see `tls-check-cert`).
    pub server_name: Host,
    /// `false` for `--no-sni`: send no SNI at all, e.g. to see the server's default certificate.
    pub send_sni: bool,
    /// ALPN protocol IDs to offer, in preference order; empty to send no ALPN extension.
    pub alpn: Vec<Vec<u8>>,
    /// Certificate to authenticate with if the server requests one (`--client-cert`); without, an empty
    /// certificate is sent.
    pub client_identity: Option<ClientIdentity>,
    /// Limit for the whole handshake.
    pub timeout: Duration,
}

impl HandshakeOptions {
    /// The SNI value the `ClientHello` carries, if any.
    pub fn sni(&self) -> Option<&str> {
        match &self.server_name {
            Host::Name(name) if self.send_sni => Some(name),
            _ => None,
        }
    }
}

/// A completed handshake.
pub struct Handshaken<S> {
    pub stream: TlsStream<S>,
    /// Server name sent as SNI; `None` if none was sent.
    pub sni: Option<String>,
    /// Certificates as sent by the server, leaf first; not validated.
    pub chain: Vec<CertificateDer<'static>>,
    pub signature: SignatureCheck,
    pub negotiated: Negotiated,
}

impl<S> fmt::Debug for Handshaken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshaken")
            .field("sni", &self.sni)
            .field("chain_len", &self.chain.len())
            .field("signature", &self.signature)
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

/// Performs a TLS 1.2/1.3 client handshake over `stream`, accepting any certificate.
///
/// SNI as described in [`HandshakeOptions::server_name`].
///
/// # Errors
///
/// [`HandshakeError`] if the handshake fails or takes longer than `options.timeout`.
pub async fn handshake<S>(stream: S, options: &HandshakeOptions) -> Result<Handshaken<S>, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let timeout = options.timeout;
    // rustls needs a server name even without SNI; the permissive verifier ignores it.
    let server_name = match &options.server_name {
        Host::Name(name) => {
            ServerName::try_from(name.clone()).map_err(|_| HandshakeError::InvalidServerName(name.clone()))?
        }
        Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
    };
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(CaptureVerifier::new(&provider));
    let client_auth = Arc::new(CaptureClientAuth::new(options.client_identity.as_ref()));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(HandshakeError::Tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_client_cert_resolver(Arc::clone(&client_auth) as Arc<dyn ResolvesClientCert>);
    // Every check is a fresh, independent handshake.
    config.resumption = Resumption::disabled();
    config.enable_sni = options.send_sni;
    config.alpn_protocols.clone_from(&options.alpn);

    let start = Instant::now();
    let connect = TlsConnector::from(Arc::new(config)).connect(server_name, stream);
    let stream =
        tokio::time::timeout(timeout, connect).await.map_err(|_| HandshakeError::Timeout(timeout))??;
    let handshake_time = start.elapsed();

    let conn = stream.get_ref().1;
    let (Some(version), Some(suite)) = (conn.protocol_version(), conn.negotiated_cipher_suite()) else {
        return Err(HandshakeError::Tls(rustls::Error::HandshakeNotComplete));
    };
    let negotiated = Negotiated {
        version,
        cipher_suite: suite.suite(),
        group: conn.negotiated_key_exchange_group().map(SupportedKxGroup::name),
        alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
        ocsp_response: verifier.ocsp_response(),
        client_auth: client_auth.request(),
        handshake_time,
    };
    let chain = conn.peer_certificates().map_or_default(<[_]>::to_vec);
    Ok(Handshaken {
        stream,
        sni: options.sni().map(str::to_owned),
        chain,
        signature: verifier.signature(),
        negotiated,
    })
}

/// Accepts every certificate and records (instead of enforcing) the handshake signature check.
#[derive(Debug)]
struct CaptureVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    signature: Mutex<SignatureCheck>,
    ocsp_response: Mutex<Option<Vec<u8>>>,
}

impl CaptureVerifier {
    fn new(provider: &CryptoProvider) -> Self {
        CaptureVerifier {
            algorithms: provider.signature_verification_algorithms,
            signature: Mutex::new(SignatureCheck::NotPresent),
            ocsp_response: Mutex::new(None),
        }
    }

    fn ocsp_response(&self) -> Option<Vec<u8>> {
        self.ocsp_response.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn signature(&self) -> SignatureCheck {
        self.signature.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn record(&self, result: Result<HandshakeSignatureValid, rustls::Error>) -> HandshakeSignatureValid {
        let check = match result {
            Ok(_) => SignatureCheck::Verified,
            Err(error) => SignatureCheck::Failed(error),
        };
        *self.signature.lock().unwrap_or_else(PoisonError::into_inner) = check;
        HandshakeSignatureValid::assertion()
    }
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            *self.ocsp_response.lock().unwrap_or_else(PoisonError::into_inner) = Some(ocsp_response.to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(self.record(rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(self.record(rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use tls_check_testkit::{self as testkit, Identity, ProtocolVersion, TLS12, TLS13};

    use crate::client_auth::ClientCertFiles;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn name(n: &str) -> Host {
        Host::Name(n.into())
    }

    fn opts(host: &Host) -> HandshakeOptions {
        HandshakeOptions {
            server_name: host.clone(),
            send_sni: true,
            alpn: Vec::new(),
            client_identity: None,
            timeout: TIMEOUT,
        }
    }

    fn client_identity(identity: &Identity) -> ClientIdentity {
        let files = ClientCertFiles { cert: "client.pem".into(), key: "client.key".into() };
        ClientIdentity::new(identity.chain.clone(), identity.key.clone_key(), &files).unwrap()
    }

    /// Server for `example.com` requesting a client certificate issued by `client_root`.
    fn mtls_server(
        versions: &[&'static rustls::SupportedProtocolVersion],
        client_root: &CertificateDer<'static>,
        mandatory: bool,
    ) -> Arc<rustls::ServerConfig> {
        let identity = testkit::self_signed(&["example.com"]);
        testkit::server_config_with_client_auth(
            identity,
            versions,
            std::slice::from_ref(client_root),
            mandatory,
        )
    }

    #[tokio::test]
    async fn no_client_auth_request_by_default() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, _server) = testkit::serve(config);
        let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
        assert_eq!(done.negotiated.client_auth, None);
    }

    #[tokio::test]
    async fn records_client_auth_request_without_identity() {
        let client_pki = testkit::Pki::new(&["client.example"]);
        for versions in [&[&TLS13], &[&TLS12]] {
            let (client, server) = testkit::serve(mtls_server(versions, &client_pki.root, false));
            let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
            let request = done.negotiated.client_auth.unwrap();
            assert!(!request.sent);
            assert_eq!(request.acceptable_cas.len(), 1);
            // DER `Name`: a SEQUENCE.
            assert_eq!(request.acceptable_cas[0].first(), Some(&0x30));
            assert_eq!(server.await.unwrap().unwrap().client_chain, Vec::<CertificateDer<'static>>::new());
        }
    }

    #[tokio::test]
    async fn sends_client_certificate_when_requested() {
        let client_pki = testkit::Pki::new(&["client.example"]);
        let identity = client_pki.identity(&[&client_pki.leaf, &client_pki.intermediate]);
        for versions in [&[&TLS13], &[&TLS12]] {
            let (client, server) = testkit::serve(mtls_server(versions, &client_pki.root, true));
            let options = HandshakeOptions {
                client_identity: Some(client_identity(&identity)),
                ..opts(&name("example.com"))
            };
            let done = handshake(client, &options).await.unwrap();
            assert!(done.negotiated.client_auth.unwrap().sent);
            assert_eq!(server.await.unwrap().unwrap().client_chain, identity.chain);
        }
    }

    #[tokio::test]
    async fn identity_unused_when_not_requested() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, server) = testkit::serve(config);
        let identity = testkit::self_signed(&["client.example"]);
        let options = HandshakeOptions {
            client_identity: Some(client_identity(&identity)),
            ..opts(&name("example.com"))
        };
        let done = handshake(client, &options).await.unwrap();
        assert_eq!(done.negotiated.client_auth, None);
        assert_eq!(server.await.unwrap().unwrap().client_chain, Vec::<CertificateDer<'static>>::new());
    }

    #[tokio::test]
    async fn mandatory_client_auth_without_identity() {
        let client_pki = testkit::Pki::new(&["client.example"]);
        // TLS 1.2: the server rejects the empty certificate before its `Finished`.
        let (client, _server) = testkit::serve(mtls_server(&[&TLS12], &client_pki.root, true));
        let err = handshake(client, &opts(&name("example.com"))).await.unwrap_err();
        assert!(matches!(err, HandshakeError::Tls(_)), "{err:?}");
        // TLS 1.3: the client's handshake completes before the server judges its (empty) certificate.
        let (client, server) = testkit::serve(mtls_server(&[&TLS13], &client_pki.root, true));
        let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
        assert!(!done.negotiated.client_auth.unwrap().sent);
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn offers_alpn_and_records_the_selected_protocol() {
        for versions in [&[&TLS13], &[&TLS12]] {
            let config = testkit::server_config(testkit::self_signed(&["example.com"]), versions);
            let (client, server) = testkit::serve(testkit::with_alpn(&config, &["http/1.1"]));
            let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let options = HandshakeOptions { alpn: alpn.clone(), ..opts(&name("example.com")) };
            let done = handshake(client, &options).await.unwrap();
            assert_eq!(done.negotiated.alpn_name().as_deref(), Some("http/1.1"));
            assert_eq!(server.await.unwrap().unwrap().offered_alpn, alpn);
        }
    }

    #[tokio::test]
    async fn sends_no_alpn_extension_by_default() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, server) = testkit::serve(testkit::with_alpn(&config, &["h2"]));
        let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
        assert_eq!(done.negotiated.alpn, None);
        assert_eq!(server.await.unwrap().unwrap().offered_alpn, Vec::<Vec<u8>>::new());
    }

    #[tokio::test]
    async fn server_without_a_common_protocol_fails_the_handshake() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, _server) = testkit::serve(testkit::with_alpn(&config, &["h2"]));
        let options = HandshakeOptions { alpn: vec![b"http/1.1".to_vec()], ..opts(&name("example.com")) };
        let error = handshake(client, &options).await.unwrap_err();
        assert!(error.to_string().contains("NoApplicationProtocol"), "{error}");
    }

    async fn run(
        identity: Identity,
        versions: &[&'static rustls::SupportedProtocolVersion],
        host: &Host,
    ) -> (Handshaken<tokio::io::DuplexStream>, testkit::Served) {
        let expected_chain = identity.chain.clone();
        let (client, server) = testkit::serve(testkit::server_config(identity, versions));
        let done = handshake(client, &opts(host)).await.unwrap();
        assert_eq!(done.chain, expected_chain);
        (done, server.await.unwrap().unwrap())
    }

    #[tokio::test]
    async fn accepts_self_signed_and_sends_sni() {
        let (done, served) =
            run(testkit::self_signed(&["example.com"]), &[&TLS13], &name("example.com")).await;
        assert_eq!(served.sni.as_deref(), Some("example.com"));
        assert_eq!(served.version, ProtocolVersion::TLSv1_3);
        assert_eq!(done.signature, SignatureCheck::Verified);
        assert_eq!(done.stream.get_ref().1.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    }

    #[tokio::test]
    async fn accepts_wrong_host_and_expired() {
        run(testkit::self_signed(&["other.example"]), &[&TLS13], &name("example.com")).await;
        run(testkit::expired(&["example.com"]), &[&TLS13], &name("example.com")).await;
    }

    #[tokio::test]
    async fn captures_intermediate_in_order() {
        let (done, _) =
            run(testkit::with_intermediate(&["example.com"]), &[&TLS13], &name("example.com")).await;
        assert_eq!(done.chain.len(), 2);
    }

    #[tokio::test]
    async fn tls12_signature_is_verified() {
        let (done, served) =
            run(testkit::self_signed(&["example.com"]), &[&TLS12], &name("example.com")).await;
        assert_eq!(served.version, ProtocolVersion::TLSv1_2);
        assert_eq!(done.signature, SignatureCheck::Verified);
    }

    #[tokio::test]
    async fn ip_literal_sends_no_sni() {
        let ip = Host::Ip("192.0.2.1".parse().unwrap());
        let (done, served) = run(testkit::self_signed(&["192.0.2.1"]), &[&TLS13], &ip).await;
        assert_eq!(served.sni, None);
        assert_eq!(done.sni, None);
    }

    #[tokio::test]
    async fn records_sent_sni() {
        let (done, _) = run(testkit::self_signed(&["example.com"]), &[&TLS13], &name("example.com")).await;
        assert_eq!(done.sni.as_deref(), Some("example.com"));
    }

    #[tokio::test]
    async fn sni_can_be_disabled() {
        for versions in [&[&TLS13], &[&TLS12]] {
            let config = testkit::server_config(testkit::self_signed(&["example.com"]), versions);
            let (client, server) = testkit::serve(config);
            let options = HandshakeOptions { send_sni: false, ..opts(&name("example.com")) };
            let done = handshake(client, &options).await.unwrap();
            assert_eq!(done.sni, None);
            assert_eq!(server.await.unwrap().unwrap().sni, None);
        }
    }

    #[tokio::test]
    async fn bad_signature_is_recorded_not_fatal() {
        for versions in [&[&TLS13], &[&TLS12]] {
            let (done, _) =
                run(testkit::mismatched_key(&["example.com"]), versions, &name("example.com")).await;
            assert!(matches!(done.signature, SignatureCheck::Failed(_)), "{:?}", done.signature);
        }
    }

    #[tokio::test]
    async fn records_tls13_parameters() {
        let (done, _) = run(testkit::self_signed(&["example.com"]), &[&TLS13], &name("example.com")).await;
        let n = &done.negotiated;
        assert_eq!(n.version, ProtocolVersion::TLSv1_3);
        assert_eq!(n.version_name(), "TLSv1.3");
        assert!(
            n.cipher_suite_name().starts_with("TLS_AES_")
                || n.cipher_suite_name().starts_with("TLS_CHACHA20_")
        );
        assert_eq!(n.group_name().as_deref(), Some("X25519MLKEM768"));
        assert_eq!(n.alpn, None);
        assert_eq!(n.alpn_name(), None);
        assert_eq!(n.ocsp_response, None);
    }

    #[tokio::test]
    async fn records_tls12_parameters() {
        let (done, _) = run(testkit::self_signed(&["example.com"]), &[&TLS12], &name("example.com")).await;
        let n = &done.negotiated;
        assert_eq!(n.version_name(), "TLSv1.2");
        assert!(n.cipher_suite_name().starts_with("TLS_ECDHE_ECDSA_WITH_"), "{}", n.cipher_suite_name());
        // Hybrid post-quantum groups are TLS 1.3 only.
        let group = n.group_name().unwrap();
        assert!(!group.contains("MLKEM"), "{group}");
    }

    #[tokio::test]
    async fn records_stapled_ocsp_response() {
        for versions in [&[&TLS13], &[&TLS12]] {
            let mut identity = testkit::self_signed(&["example.com"]);
            identity.ocsp = Some(b"fake ocsp response".to_vec());
            let (done, _) = run(identity, versions, &name("example.com")).await;
            assert_eq!(done.negotiated.ocsp_response.as_deref(), Some(&b"fake ocsp response"[..]));
        }
    }

    #[tokio::test]
    async fn offers_x25519mlkem768_first() {
        let (_, served) = run(testkit::self_signed(&["example.com"]), &[&TLS13], &name("example.com")).await;
        assert_eq!(
            served.offered_groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{:?}",
            served.offered_groups
        );
    }

    #[tokio::test]
    async fn post_quantum_group_yields_no_finding() {
        let (done, _) = run(testkit::self_signed(&["example.com"]), &[&TLS13], &name("example.com")).await;
        assert_eq!(done.negotiated.findings(), Vec::<Finding>::new());
    }

    #[tokio::test]
    async fn classical_group_warns_no_pq() {
        let config = testkit::server_config_with_groups(
            testkit::self_signed(&["example.com"]),
            &[&TLS13],
            &[NamedGroup::X25519],
        );
        let (client, _server) = testkit::serve(config);
        let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
        assert_eq!(done.negotiated.group, Some(NamedGroup::X25519));
        assert_eq!(
            done.negotiated.findings(),
            [Finding::new(FindingId::KxNoPq, Severity::Warn, "No post-quantum key exchange").with_detail(
                "Negotiated x25519 over TLSv1.3; enable a hybrid post-quantum group such as X25519MLKEM768"
            )]
        );
    }

    #[test]
    fn no_pq_finding_variants() {
        let base = Negotiated {
            version: ProtocolVersion::TLSv1_2,
            cipher_suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
            group: None,
            alpn: None,
            ocsp_response: None,
            client_auth: None,
            handshake_time: Duration::ZERO,
        };
        let [finding] = base.findings().try_into().unwrap();
        assert_eq!(finding.id, "kx.no_pq");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "Negotiated RSA key exchange over TLSv1.2; post-quantum groups require TLS 1.3 \
                 and a hybrid group such as X25519MLKEM768"
            )
        );
        let tls12 = Negotiated { group: Some(NamedGroup::secp256r1), ..base.clone() };
        assert_eq!(
            tls12.findings()[0].detail.as_deref(),
            Some(
                "Negotiated secp256r1 over TLSv1.2; post-quantum groups require TLS 1.3 \
                 and a hybrid group such as X25519MLKEM768"
            )
        );
        for pq in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::Unknown(0x11ed), // SecP384r1MLKEM1024
            NamedGroup::Unknown(0x11ee), // curveSM2MLKEM768
            NamedGroup::Unknown(0x11ef), // MLKEM1024X448
            NamedGroup::MLKEM512,
            NamedGroup::MLKEM768,
            NamedGroup::MLKEM1024,
        ] {
            let n = Negotiated { version: ProtocolVersion::TLSv1_3, group: Some(pq), ..base.clone() };
            assert_eq!(n.findings(), Vec::<Finding>::new(), "{pq:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn measures_handshake_time() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            tokio_rustls::TlsAcceptor::from(config).accept(server).await
        });
        let done = handshake(client, &opts(&name("example.com"))).await.unwrap();
        let time = done.negotiated.handshake_time;
        assert!(time >= Duration::from_millis(300) && time < Duration::from_millis(400), "{time:?}");
    }

    #[test]
    fn names_of_unusual_values() {
        let negotiated = Negotiated {
            version: ProtocolVersion::Unknown(0x7f1c),
            cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            group: None,
            alpn: Some(b"h2".to_vec()),
            ocsp_response: None,
            client_auth: None,
            handshake_time: Duration::ZERO,
        };
        assert_eq!(negotiated.version_name(), "0x7f1c");
        assert_eq!(negotiated.cipher_suite_name(), "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(negotiated.group_name(), None);
        assert_eq!(negotiated.alpn_name().as_deref(), Some("h2"));
        let unknown = Negotiated {
            version: ProtocolVersion::TLSv1_0,
            cipher_suite: CipherSuite::Unknown(0xabcd),
            group: Some(NamedGroup::Unknown(0x1234)),
            alpn: Some(vec![0xff, b'x']),
            ..negotiated
        };
        assert_eq!(unknown.version_name(), "TLSv1.0");
        assert_eq!(unknown.cipher_suite_name(), "0xabcd");
        assert_eq!(unknown.group_name().as_deref(), Some("0x1234"));
        assert_eq!(unknown.alpn_name().as_deref(), Some("0xff78"));
    }

    #[test]
    fn names_come_from_the_iana_registries() {
        let negotiated = Negotiated {
            version: ProtocolVersion::SSLv3,
            // rustls: `TLS13_AES_128_GCM_SHA256`; unnamed by rustls: `TLS_DHE_PSK_WITH_AES_256_GCM_SHA384`.
            cipher_suite: CipherSuite::Unknown(0x00ab),
            // rustls: `X25519`.
            group: Some(NamedGroup::X25519),
            alpn: None,
            ocsp_response: None,
            client_auth: None,
            handshake_time: Duration::ZERO,
        };
        assert_eq!(negotiated.version_name(), "SSLv3");
        assert_eq!(negotiated.cipher_suite_name(), "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384");
        assert_eq!(negotiated.group_name().as_deref(), Some("x25519"));
        let tls13 = Negotiated { cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256, ..negotiated };
        assert_eq!(tls13.cipher_suite_name(), "TLS_AES_128_GCM_SHA256");
    }

    #[tokio::test]
    async fn non_tls_server_is_a_tls_error() {
        let client = testkit::serve_bytes(b"SSH-2.0-OpenSSH_9.9\r\n");
        let err = handshake(client, &opts(&name("example.com"))).await.unwrap_err();
        assert!(matches!(err, HandshakeError::Tls(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake: "), "{err}");
    }

    #[tokio::test]
    async fn closed_connection_is_an_io_error() {
        let client = testkit::serve_bytes(b"");
        let err = handshake(client, &opts(&name("example.com"))).await.unwrap_err();
        let HandshakeError::Io { kind, .. } = err else { panic!("{err:?}") };
        assert_eq!(kind, io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_server_times_out() {
        let (client, _server) = tokio::io::duplex(1024);
        let timeout = Duration::from_millis(1500);
        let err =
            handshake(client, &HandshakeOptions { timeout, ..opts(&name("example.com")) }).await.unwrap_err();
        assert_eq!(err, HandshakeError::Timeout(timeout));
        assert_eq!(err.to_string(), "TLS handshake: timed out after 1500ms");
    }

    #[tokio::test]
    async fn invalid_server_name() {
        let (client, _server) = tokio::io::duplex(1024);
        let err = handshake(client, &opts(&name("bad name"))).await.unwrap_err();
        assert_eq!(err, HandshakeError::InvalidServerName("bad name".into()));
        assert_eq!(err.to_string(), "TLS handshake: \"bad name\" is not a valid server name");
    }

    #[test]
    fn io_error_display() {
        let err =
            HandshakeError::Io { kind: io::ErrorKind::ConnectionReset, message: "reset by peer".into() };
        assert_eq!(err.to_string(), "TLS handshake: reset by peer");
        let err = HandshakeError::Tls(rustls::Error::HandshakeNotComplete);
        assert_eq!(err.to_string(), format!("TLS handshake: {}", rustls::Error::HandshakeNotComplete));
    }
}

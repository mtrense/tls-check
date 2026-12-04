//! rustls handshake with a permissive verifier that captures the presented chain instead of judging it.
//!
//! Certificate validation happens separately (`tls-check-cert`), so expired, self-signed or mismatched
//! certificates still complete the handshake and can be reported.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tls_check_model::Host;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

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

/// A completed handshake.
pub struct Handshaken<S> {
    pub stream: TlsStream<S>,
    /// Certificates as sent by the server, leaf first; not validated.
    pub chain: Vec<CertificateDer<'static>>,
    pub signature: SignatureCheck,
}

impl<S> fmt::Debug for Handshaken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshaken")
            .field("chain_len", &self.chain.len())
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

/// Performs a TLS 1.2/1.3 client handshake over `stream`, accepting any certificate.
///
/// For [`Host::Name`] the name is sent as SNI; IP literals send no SNI (RFC 6066).
///
/// # Errors
///
/// [`HandshakeError`] if the handshake fails or takes longer than `timeout`.
pub async fn handshake<S>(stream: S, host: &Host, timeout: Duration) -> Result<Handshaken<S>, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name = match host {
        Host::Name(name) => {
            ServerName::try_from(name.clone()).map_err(|_| HandshakeError::InvalidServerName(name.clone()))?
        }
        Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
    };
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(CaptureVerifier::new(&provider));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(HandshakeError::Tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    // Every check is a fresh, independent handshake.
    config.resumption = Resumption::disabled();

    let connect = TlsConnector::from(Arc::new(config)).connect(server_name, stream);
    let stream =
        tokio::time::timeout(timeout, connect).await.map_err(|_| HandshakeError::Timeout(timeout))??;
    let chain = stream.get_ref().1.peer_certificates().map_or_default(<[_]>::to_vec);
    Ok(Handshaken { stream, chain, signature: verifier.signature() })
}

/// Accepts every certificate and records (instead of enforcing) the handshake signature check.
#[derive(Debug)]
struct CaptureVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    signature: Mutex<SignatureCheck>,
}

impl CaptureVerifier {
    fn new(provider: &CryptoProvider) -> Self {
        CaptureVerifier {
            algorithms: provider.signature_verification_algorithms,
            signature: Mutex::new(SignatureCheck::NotPresent),
        }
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
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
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

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn name(n: &str) -> Host {
        Host::Name(n.into())
    }

    async fn run(
        identity: Identity,
        versions: &[&'static rustls::SupportedProtocolVersion],
        host: &Host,
    ) -> (Handshaken<tokio::io::DuplexStream>, testkit::Served) {
        let expected_chain = identity.chain.clone();
        let (client, server) = testkit::serve(testkit::server_config(identity, versions));
        let done = handshake(client, host, TIMEOUT).await.unwrap();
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
        let (_, served) = run(testkit::self_signed(&["192.0.2.1"]), &[&TLS13], &ip).await;
        assert_eq!(served.sni, None);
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
    async fn non_tls_server_is_a_tls_error() {
        let client = testkit::serve_bytes(b"SSH-2.0-OpenSSH_9.9\r\n");
        let err = handshake(client, &name("example.com"), TIMEOUT).await.unwrap_err();
        assert!(matches!(err, HandshakeError::Tls(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake: "), "{err}");
    }

    #[tokio::test]
    async fn closed_connection_is_an_io_error() {
        let client = testkit::serve_bytes(b"");
        let err = handshake(client, &name("example.com"), TIMEOUT).await.unwrap_err();
        let HandshakeError::Io { kind, .. } = err else { panic!("{err:?}") };
        assert_eq!(kind, io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_server_times_out() {
        let (client, _server) = tokio::io::duplex(1024);
        let timeout = Duration::from_millis(1500);
        let err = handshake(client, &name("example.com"), timeout).await.unwrap_err();
        assert_eq!(err, HandshakeError::Timeout(timeout));
        assert_eq!(err.to_string(), "TLS handshake: timed out after 1500ms");
    }

    #[tokio::test]
    async fn invalid_server_name() {
        let (client, _server) = tokio::io::duplex(1024);
        let err = handshake(client, &name("bad name"), TIMEOUT).await.unwrap_err();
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

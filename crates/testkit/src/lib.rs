//! Dev-only test fixtures: `rcgen` certificate chains, in-process rustls servers on in-memory streams and raw
//! TLS servers replaying canned answers ([`raw`]).
//!
//! Panics freely: this crate is only used from tests.
#![allow(clippy::missing_panics_doc, clippy::unwrap_used, clippy::expect_used)]

pub mod aia;
pub mod crl;
pub mod ct;
mod http;
pub mod ocsp;
pub mod raw;

use std::fmt;
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub use http::{HttpExchange, HttpListener, http_responder, https_responder};
pub use rustls::version::{TLS12, TLS13};
pub use rustls::{CipherSuite, NamedGroup, ProtocolVersion};

/// Buffer size of the in-memory streams; large enough for any handshake flight.
const BUFFER: usize = 64 * 1024;

/// A certificate chain (as sent by the server, leaf first) and the key the server signs with.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// OCSP response stapled by the server (any bytes; the client does not parse it).
    pub ocsp: Option<Vec<u8>>,
    /// Root of the test PKI that issued the chain (not necessarily sent), for building trust stores;
    /// `None` for self-signed leaves.
    pub root: Option<CertificateDer<'static>>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("chain_len", &self.chain.len()).finish_non_exhaustive()
    }
}

fn pkcs8(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

fn leaf_params(names: &[&str]) -> CertificateParams {
    CertificateParams::new(names.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap()
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

/// Self-signed leaf for `names` (DNS names or IP literals).
pub fn self_signed(names: &[&str]) -> Identity {
    let key = KeyPair::generate().unwrap();
    let cert = leaf_params(names).self_signed(&key).unwrap();
    Identity { chain: vec![cert.der().clone()], key: pkcs8(&key), ocsp: None, root: None }
}

/// Self-signed leaf for `names` with a 2048-bit RSA key (signed with `sha256WithRSAEncryption`).
pub fn self_signed_rsa(names: &[&str]) -> Identity {
    let key = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let cert = leaf_params(names).self_signed(&key).unwrap();
    Identity { chain: vec![cert.der().clone()], key: pkcs8(&key), ocsp: None, root: None }
}

/// Leaf for `names` that expired on 2001-01-01, issued by an intermediate; the chain is
/// `[leaf, intermediate]`.
pub fn expired(names: &[&str]) -> Identity {
    let key = KeyPair::generate().unwrap();
    let mut params = leaf_params(names);
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let ca = Ca::new();
    let leaf = params.signed_by(&key, &ca.intermediate_issuer).unwrap();
    Identity {
        chain: vec![leaf.der().clone(), ca.intermediate],
        key: pkcs8(&key),
        ocsp: None,
        root: Some(ca.root),
    }
}

/// Root and intermediate CA certificates of a test PKI.
struct Ca {
    root: CertificateDer<'static>,
    intermediate: CertificateDer<'static>,
    intermediate_issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        Ca::with_intermediate_params(ca_params("Test Intermediate"))
    }

    fn with_intermediate_params(intermediate_params: CertificateParams) -> Self {
        let root_key = KeyPair::generate().unwrap();
        let root_params = ca_params("Test Root");
        let root = root_params.self_signed(&root_key).unwrap().der().clone();
        let root_issuer = Issuer::new(root_params, root_key);
        let intermediate_key = KeyPair::generate().unwrap();
        let intermediate =
            intermediate_params.signed_by(&intermediate_key, &root_issuer).unwrap().der().clone();
        Ca { root, intermediate, intermediate_issuer: Issuer::new(intermediate_params, intermediate_key) }
    }
}

/// A test PKI: leaf for some names, issued by `CN=Test Intermediate`, issued by the self-signed
/// `CN=Test Root`. [`Pki::identity`] serves any arrangement of its certificates.
pub struct Pki {
    pub root: CertificateDer<'static>,
    pub intermediate: CertificateDer<'static>,
    pub leaf: CertificateDer<'static>,
    leaf_key: KeyPair,
    intermediate_issuer: Issuer<'static, KeyPair>,
}

impl fmt::Debug for Pki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pki").finish_non_exhaustive()
    }
}

impl Pki {
    /// New PKI with a leaf for `names` (DNS names or IP literals).
    pub fn new(names: &[&str]) -> Self {
        Pki::from_ca(Ca::new(), names)
    }

    /// Like [`Pki::new`], but the intermediate expired on 2001-01-01 (the leaf keeps the default validity).
    pub fn expired_intermediate(names: &[&str]) -> Self {
        let mut params = ca_params("Test Intermediate");
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        Pki::from_ca(Ca::with_intermediate_params(params), names)
    }

    /// Like [`Pki::new`], but the leaf names `url` as its OCSP responder (Authority Information Access).
    pub fn with_ocsp_url(names: &[&str], url: &str) -> Self {
        Pki::with_revocation_urls(names, Some(url), &[])
    }

    /// Like [`Pki::new`], but the leaf names `url` as its CRL distribution point.
    pub fn with_crl_url(names: &[&str], url: &str) -> Self {
        Pki::with_revocation_urls(names, None, &[url])
    }

    /// Like [`Pki::new`], but the leaf names `ocsp` as its OCSP responder (Authority Information Access)
    /// and `crls` as the URIs of one CRL distribution point (if any).
    pub fn with_revocation_urls(names: &[&str], ocsp: Option<&str>, crls: &[&str]) -> Self {
        let mut params = leaf_params(names);
        if let Some(url) = ocsp {
            params.custom_extensions.push(aia::extension(&[(aia::ID_AD_OCSP, url)]));
        }
        if !crls.is_empty() {
            params.crl_distribution_points = vec![crl::distribution_point(crls)];
        }
        Pki::from_ca_with_leaf_params(Ca::new(), &params)
    }

    /// Like [`Pki::new`], but the leaf names `leaf_url` as its CA issuers URL (Authority Information
    /// Access), and the intermediate `intermediate_url` if given.
    pub fn with_ca_issuers(names: &[&str], leaf_url: &str, intermediate_url: Option<&str>) -> Self {
        Pki::with_aia(names, &[(aia::ID_AD_CA_ISSUERS, leaf_url)], intermediate_url)
    }

    /// Like [`Pki::with_ca_issuers`] without an intermediate URL, but the leaf also names `ocsp` as its OCSP
    /// responder.
    pub fn with_ca_issuers_and_ocsp(names: &[&str], ca_issuers: &str, ocsp: &str) -> Self {
        Pki::with_aia(names, &[(aia::ID_AD_OCSP, ocsp), (aia::ID_AD_CA_ISSUERS, ca_issuers)], None)
    }

    /// Like [`Pki::new`], but the leaf embeds the TLS-encoded SCT `list` (see [`ct::sct_list`]).
    pub fn with_sct_list(names: &[&str], list: &[u8]) -> Self {
        let mut params = leaf_params(names);
        params.custom_extensions.push(ct::extension(list));
        Pki::from_ca_with_leaf_params(Ca::new(), &params)
    }

    /// Like [`Pki::new`], but the leaf embeds `scts`.
    pub fn with_scts(names: &[&str], scts: &[ct::Sct]) -> Self {
        Pki::with_sct_list(names, &ct::sct_list(scts))
    }

    fn with_aia(names: &[&str], leaf_aia: &[(&[u8], &str)], intermediate_url: Option<&str>) -> Self {
        let mut intermediate = ca_params("Test Intermediate");
        if let Some(url) = intermediate_url {
            intermediate.custom_extensions.push(aia::extension(&[(aia::ID_AD_CA_ISSUERS, url)]));
        }
        let mut leaf = leaf_params(names);
        leaf.custom_extensions.push(aia::extension(leaf_aia));
        Pki::from_ca_with_leaf_params(Ca::with_intermediate_params(intermediate), &leaf)
    }

    fn from_ca(ca: Ca, names: &[&str]) -> Self {
        Pki::from_ca_with_leaf_params(ca, &leaf_params(names))
    }

    fn from_ca_with_leaf_params(ca: Ca, params: &CertificateParams) -> Self {
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&leaf_key, &ca.intermediate_issuer).unwrap().der().clone();
        Pki {
            root: ca.root,
            intermediate: ca.intermediate,
            leaf,
            leaf_key,
            intermediate_issuer: ca.intermediate_issuer,
        }
    }

    /// Serves `chain` (any certificates, in the order given) with the leaf's key.
    pub fn identity(&self, chain: &[&CertificateDer<'static>]) -> Identity {
        Identity {
            chain: chain.iter().map(|&cert| cert.clone()).collect(),
            key: pkcs8(&self.leaf_key),
            ocsp: None,
            root: Some(self.root.clone()),
        }
    }
}

/// Leaf for `names` issued by an intermediate issued by a root; the chain is `[leaf, intermediate]`.
pub fn with_intermediate(names: &[&str]) -> Identity {
    let pki = Pki::new(names);
    pki.identity(&[&pki.leaf, &pki.intermediate])
}

/// Self-signed leaf for `names`, but the server signs the handshake with an unrelated key.
pub fn mismatched_key(names: &[&str]) -> Identity {
    let Identity { chain, .. } = self_signed(names);
    let other = KeyPair::generate().unwrap();
    Identity { chain, key: pkcs8(&other), ocsp: None, root: None }
}

/// Leaf for `names` with a 1024-bit RSA key, issued by an intermediate (chain `[leaf, intermediate]`); the
/// server signs the handshake with an unrelated ECDSA key (aws-lc-rs cannot sign with RSA keys below 2048
/// bits, so the certificate carries a fake public key without a private key).
pub fn small_rsa_key(names: &[&str]) -> Identity {
    let ca = Ca::new();
    let leaf = leaf_params(names).signed_by(&FakeRsa::new(1024), &ca.intermediate_issuer).unwrap();
    let other = KeyPair::generate().unwrap();
    Identity {
        chain: vec![leaf.der().clone(), ca.intermediate],
        key: pkcs8(&other),
        ocsp: None,
        root: Some(ca.root),
    }
}

/// Leaf for `names` whose signature algorithm is `sha1WithRSAEncryption`, issued by an intermediate with an
/// RSA key (chain `[leaf, intermediate]`). rcgen cannot sign with SHA-1, so the intermediate carries a fake
/// 2048-bit RSA key, the leaf is "signed" with dummy bytes and its algorithm identifiers are patched from
/// SHA-256 to SHA-1: the leaf's signature never verifies (as with real SHA-1 certificates, which webpki
/// rejects anyway). The leaf's own key is a real ECDSA key, so the handshake signature verifies.
pub fn sha1_signature(names: &[&str]) -> Identity {
    let root_key = KeyPair::generate().unwrap();
    let root_params = ca_params("Test Root");
    let root = root_params.self_signed(&root_key).unwrap().der().clone();
    let root_issuer = Issuer::new(root_params, root_key);
    let intermediate_params = ca_params("Test Intermediate");
    let intermediate_key = FakeRsa::new(2048);
    let intermediate = intermediate_params.signed_by(&intermediate_key, &root_issuer).unwrap().der().clone();
    let intermediate_issuer = Issuer::new(intermediate_params, intermediate_key);

    let key = KeyPair::generate().unwrap();
    let leaf = leaf_params(names).signed_by(&key, &intermediate_issuer).unwrap();
    let leaf = sha256_to_sha1_with_rsa(leaf.der());
    Identity { chain: vec![leaf, intermediate], key: pkcs8(&key), ocsp: None, root: Some(root) }
}

/// Replaces both `sha256WithRSAEncryption` algorithm identifiers of a certificate (TBS and outer) by
/// `sha1WithRSAEncryption` (same encoded length, so no length fields change).
fn sha256_to_sha1_with_rsa(der: &[u8]) -> CertificateDer<'static> {
    // OID 1.2.840.113549.1.1.11; 1.2.840.113549.1.1.5 differs only in the last byte.
    const SHA256_WITH_RSA: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let mut der = der.to_vec();
    let positions: Vec<usize> = der
        .windows(SHA256_WITH_RSA.len())
        .enumerate()
        .filter(|(_, w)| *w == SHA256_WITH_RSA)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(positions.len(), 2, "expected the TBS and the outer signature algorithm");
    for position in positions {
        der[position + SHA256_WITH_RSA.len() - 1] = 0x05;
    }
    CertificateDer::from(der)
}

/// RSA public key with a modulus of the given size and no private key; "signs" with dummy bytes.
struct FakeRsa {
    der: Vec<u8>,
    bits: usize,
}

impl FakeRsa {
    fn new(bits: usize) -> Self {
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER (leading zero + bits/8 bytes), exponent 65537 }
        let modulus_len = bits / 8 + 1;
        let mut der = vec![0x30];
        der.extend(der_length(modulus_len + der_length(modulus_len).len() + 1 + 5));
        der.push(0x02);
        der.extend(der_length(modulus_len));
        der.push(0x00);
        der.extend(std::iter::repeat_n(0xc0, bits / 8));
        der.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        Self { der, bits }
    }
}

/// DER length octets for `len` (< 65536).
fn der_length(len: usize) -> Vec<u8> {
    match len {
        0..0x80 => vec![u8::try_from(len).unwrap()],
        0x80..0x100 => vec![0x81, u8::try_from(len).unwrap()],
        _ => {
            let len = u16::try_from(len).unwrap();
            let [high, low] = len.to_be_bytes();
            vec![0x82, high, low]
        }
    }
}

impl rcgen::PublicKeyData for FakeRsa {
    fn der_bytes(&self) -> &[u8] {
        &self.der
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

impl rcgen::SigningKey for FakeRsa {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(vec![0x5a; self.bits / 8])
    }
}

/// `der` as a PEM `CERTIFICATE` block.
pub fn pem(der: &[u8]) -> String {
    pem_block("CERTIFICATE", der)
}

/// `identity`'s key as a PEM `PRIVATE KEY` (PKCS#8) block.
pub fn key_pem(identity: &Identity) -> String {
    pem_block("PRIVATE KEY", identity.key.secret_der())
}

/// `der` as a PEM block with `label`.
pub fn pem_block(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = Vec::new();
    for chunk in der.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            encoded.push(if i <= chunk.len() { ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] } else { b'=' });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Writes `content` to a fresh file `name` in a per-process directory under the system temp directory.
pub fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tls-check-testkit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

/// Serves `identity` without checking that key and certificate belong together.
#[derive(Debug)]
struct Unchecked(Arc<CertifiedKey>);

impl ResolvesServerCert for Unchecked {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Server configuration presenting `identity`, restricted to `versions`.
pub fn server_config(
    identity: Identity,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    server_with_provider(identity, versions, aws_lc_rs::default_provider(), None)
}

/// Like [`server_config`], but the server requests a client certificate issued by one of `client_roots`
/// (named as acceptable CAs in its `CertificateRequest`); with `mandatory` it aborts the handshake without
/// one, otherwise it continues anonymously.
pub fn server_config_with_client_auth(
    identity: Identity,
    versions: &[&'static rustls::SupportedProtocolVersion],
    client_roots: &[CertificateDer<'static>],
    mandatory: bool,
) -> Arc<ServerConfig> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for root in client_roots {
        roots.add(root.clone()).unwrap();
    }
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
    let builder = if mandatory { builder } else { builder.allow_unauthenticated() };
    let verifier = builder.build().unwrap();
    server_with_provider(identity, versions, Arc::unwrap_or_clone(provider), Some(verifier))
}

/// Like [`server_config`], but the server only supports the key exchange `groups` (in that order).
pub fn server_config_with_groups(
    identity: Identity,
    versions: &[&'static rustls::SupportedProtocolVersion],
    groups: &[NamedGroup],
) -> Arc<ServerConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups
        .iter()
        .map(|group| {
            *aws_lc_rs::ALL_KX_GROUPS
                .iter()
                .find(|kx| kx.name() == *group)
                .unwrap_or_else(|| panic!("unsupported group {group:?}"))
        })
        .collect();
    server_with_provider(identity, versions, provider, None)
}

/// Like [`server_config`], but the server only supports the cipher `suites` (rustls names, e.g.
/// `TLS13_AES_128_GCM_SHA256`), in that preference order; with `server_order` it chooses by its own order,
/// otherwise by the client's.
pub fn server_config_with_suites(
    identity: Identity,
    versions: &[&'static rustls::SupportedProtocolVersion],
    suites: &[rustls::CipherSuite],
    server_order: bool,
) -> Arc<ServerConfig> {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = suites
        .iter()
        .map(|suite| {
            *aws_lc_rs::ALL_CIPHER_SUITES
                .iter()
                .find(|s| s.suite() == *suite)
                .unwrap_or_else(|| panic!("unsupported suite {suite:?}"))
        })
        .collect();
    let mut config = Arc::unwrap_or_clone(server_with_provider(identity, versions, provider, None));
    config.ignore_client_order = server_order;
    Arc::new(config)
}

fn server_with_provider(
    identity: Identity,
    versions: &[&'static rustls::SupportedProtocolVersion],
    provider: CryptoProvider,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Arc<ServerConfig> {
    let provider = Arc::new(provider);
    let signing_key = provider.key_provider.load_private_key(identity.key).unwrap();
    let mut certified = CertifiedKey::new(identity.chain, signing_key);
    certified.ocsp = identity.ocsp;
    let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).unwrap();
    let builder = match client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(Unchecked(Arc::new(certified))));
    // No TLS 1.3 session tickets: the client never resumes, and writing them after the handshake fails
    // with a broken pipe once the client has dropped the connection, failing `serve`'s task.
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

/// `config` with the server accepting the ALPN `protocols` (in its preference order).
pub fn with_alpn(config: &ServerConfig, protocols: &[&str]) -> Arc<ServerConfig> {
    let mut config = config.clone();
    config.alpn_protocols = protocols.iter().map(|p| p.as_bytes().to_vec()).collect();
    Arc::new(config)
}

/// What the server observed during a successful handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// SNI sent by the client.
    pub sni: Option<String>,
    pub version: ProtocolVersion,
    /// `supported_groups` offered by the client, in its preference order.
    pub offered_groups: Vec<NamedGroup>,
    /// ALPN protocols offered by the client, in its preference order; empty if it sent no ALPN extension.
    pub offered_alpn: Vec<Vec<u8>>,
    /// Certificates the client authenticated with (leaf first); empty if it sent none.
    pub client_chain: Vec<CertificateDer<'static>>,
}

/// Starts a rustls server on an in-memory stream; returns the client end and the server task.
///
/// The server task completes the handshake and then closes the connection.
pub fn serve(config: Arc<ServerConfig>) -> (DuplexStream, JoinHandle<std::io::Result<Served>>) {
    let (client, server) = tokio::io::duplex(BUFFER);
    (client, tokio::spawn(accept(server, config)))
}

/// One plaintext step of a [`script`] or [`serve_after`] server.
#[derive(Debug, Clone, Copy)]
pub enum Step {
    /// The server sends these bytes.
    Send(&'static [u8]),
    /// The server reads as many bytes as given (recorded, not compared; compare with [`expected`]).
    Expect(&'static [u8]),
}

/// What a [`serve_after`] server observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedAfter {
    /// Plaintext the client sent during the `Expect` steps.
    pub received: Vec<u8>,
    pub served: Served,
}

/// Plays `steps` on `server`, appending what the client sends to `received`; returns whether all steps
/// were played (`false` if the client closed or a write failed first).
async fn play(server: &mut DuplexStream, steps: &[Step], received: &mut Vec<u8>) -> bool {
    for step in steps {
        match step {
            Step::Send(bytes) => {
                if server.write_all(bytes).await.is_err() {
                    return false;
                }
            }
            Step::Expect(bytes) => {
                let mut buf = vec![0; bytes.len()];
                let mut filled = 0;
                while filled < buf.len() {
                    match server.read(&mut buf[filled..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => filled += n,
                    }
                }
                received.extend_from_slice(&buf[..filled]);
                if filled < buf.len() {
                    return false;
                }
            }
        }
    }
    true
}

/// A plaintext fake server (e.g. a STARTTLS dialog without the TLS handshake) playing `steps`; returns the
/// client end and the server task.
///
/// The server stops early when the client closes, and after the steps records whatever else the client
/// sends until it closes: the task returns everything received, to compare with [`expected`]`(steps)`
/// (a client that sends more or less than expected shows up in the comparison).
pub fn script(steps: &[Step]) -> (DuplexStream, JoinHandle<Vec<u8>>) {
    let (client, mut server) = tokio::io::duplex(BUFFER);
    let steps = steps.to_vec();
    let task = tokio::spawn(async move {
        let mut received = Vec::new();
        play(&mut server, &steps, &mut received).await;
        let _ = server.read_to_end(&mut received).await;
        received
    });
    (client, task)
}

/// Like [`serve`], but plays the plaintext `steps` (a STARTTLS dialog) before the TLS handshake.
///
/// Compare [`ServedAfter::received`] with [`expected`]`(steps)` to check what the client sent. The task
/// fails with [`std::io::ErrorKind::UnexpectedEof`] if the client closes during the steps.
pub fn serve_after(
    steps: &[Step],
    config: Arc<ServerConfig>,
) -> (DuplexStream, JoinHandle<std::io::Result<ServedAfter>>) {
    let (client, mut server) = tokio::io::duplex(BUFFER);
    let steps = steps.to_vec();
    let task = tokio::spawn(async move {
        let mut received = Vec::new();
        if !play(&mut server, &steps, &mut received).await {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(ServedAfter { received, served: accept(server, config).await? })
    });
    (client, task)
}

/// The bytes of all `Expect` steps, concatenated.
pub fn expected(steps: &[Step]) -> Vec<u8> {
    steps
        .iter()
        .filter_map(|step| match step {
            Step::Expect(bytes) => Some(*bytes),
            Step::Send(_) => None,
        })
        .flatten()
        .copied()
        .collect()
}

async fn accept(server: DuplexStream, config: Arc<ServerConfig>) -> std::io::Result<Served> {
    let start = tokio_rustls::LazyConfigAcceptor::new(Acceptor::default(), server).await?;
    let offered_groups = start.client_hello().named_groups().map_or_default(<[_]>::to_vec);
    let offered_alpn =
        start.client_hello().alpn().map_or_default(|protocols| protocols.map(<[u8]>::to_vec).collect());
    let tls = start.into_stream(config).await?;
    let (_, conn) = tls.get_ref();
    Ok(Served {
        sni: conn.server_name().map(ToString::to_string),
        version: conn.protocol_version().unwrap(),
        offered_groups,
        offered_alpn,
        client_chain: conn.peer_certificates().map_or_default(<[_]>::to_vec),
    })
}

/// Serves one TLS handshake with `config` on a fresh `127.0.0.1` port from a separate thread (with its
/// own runtime, so callers need none); returns the port. The connection is closed after the handshake.
pub fn serve_loopback(config: Arc<ServerConfig>) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            // A failed handshake is the client's verdict to report, not the server's.
            let _ = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await;
        });
    });
    port
}

/// Like [`serve_loopback`], but accepts any number of connections (each handshaken concurrently) for the
/// lifetime of the test process; for runs opening several connections, such as raw probes.
pub fn serve_loopback_many(config: Arc<ServerConfig>) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                // A failed handshake (every raw probe) is the client's business.
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
    });
    port
}

/// Like [`serve_loopback_many`], but after each completed handshake reads an HTTP request head and answers
/// with `response` (then closes the connection); for the HSTS `HEAD /` request.
pub fn serve_loopback_http(config: Arc<ServerConfig>, response: &'static [u8]) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // The real handshake and the raw probes send no request: they close or fail first.
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    let mut request = Vec::new();
                    let mut buf = [0; 1024];
                    while !request.ends_with(b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = tls.write_all(response).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
    });
    port
}

/// A non-TLS server that writes `bytes` and closes the connection; returns the client end.
pub fn serve_bytes(bytes: &'static [u8]) -> DuplexStream {
    let (client, mut server) = tokio::io::duplex(BUFFER);
    tokio::spawn(async move {
        let _ = server.write_all(bytes).await;
    });
    client
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn script_plays_the_steps_and_records_everything_the_client_sends() {
        let steps = [Step::Send(b"220 ready\r\n"), Step::Expect(b"EHLO x\r\n"), Step::Send(b"250 ok\r\n")];
        let (mut client, server) = script(&steps);
        let mut greeting = [0; 11];
        client.read_exact(&mut greeting).await.unwrap();
        client.write_all(b"EHLO x\r\nQUIT\r\n").await.unwrap();
        let mut reply = [0; 8];
        client.read_exact(&mut reply).await.unwrap();
        drop(client);
        assert_eq!((&greeting[..], &reply[..]), (&b"220 ready\r\n"[..], &b"250 ok\r\n"[..]));
        assert_eq!(server.await.unwrap(), b"EHLO x\r\nQUIT\r\n");
    }

    #[tokio::test]
    async fn script_stops_when_the_client_closes_early() {
        let steps = [Step::Send(b"220 ready\r\n"), Step::Expect(b"EHLO x\r\n"), Step::Send(b"250 ok\r\n")];
        let (mut client, server) = script(&steps);
        client.write_all(b"EH").await.unwrap();
        drop(client);
        assert_eq!(server.await.unwrap(), b"EH");
    }

    #[tokio::test]
    async fn serve_after_fails_when_the_client_closes_during_the_dialog() {
        let config = server_config(self_signed(&["example.com"]), &[&TLS13]);
        let (mut client, server) = serve_after(&[Step::Expect(b"EHLO x\r\n")], config);
        client.write_all(b"EH").await.unwrap();
        drop(client);
        assert_eq!(server.await.unwrap().unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
    }
}

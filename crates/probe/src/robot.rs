//! ROBOT (Return Of Bleichenbacher's Oracle Threat, CVE-2017-13099 and others): whether the server's
//! reaction to an RSA-encrypted premaster secret reveals if its `PKCS#1` v1.5 padding was valid — an oracle
//! that lets an attacker decrypt recorded sessions or sign with the server's key.
//!
//! As in the ROBOT authors' `robot-detect`: one hello offering only RSA key transport suites; per test, a
//! connection reads the server's flight up to `ServerHelloDone`, encrypts one of five crafted blocks
//! ([`Variant`]) with the leaf certificate's RSA key and sends it as `ClientKeyExchange` — first followed by
//! `ChangeCipherSpec` and a garbage `Finished` ([`Flow::Full`]), and if all five reactions are equal once
//! more without them ([`Flow::Shortened`]). Differing reactions (alert, closed, reset, timeout) are
//! confirmed by repeating the flow; a server that reacts differently again is an oracle.
//!
//! Non-destructive: no handshake is ever completed; the five connections of a flow run concurrently.

use std::fmt;
use std::io;

use num_bigint::BigUint;
use tls_check_model::registry::{CipherSuite, KeyExchange, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use crate::server_hello::{CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, CertificateFlight, MAX_RECORD_LEN};
use crate::versions::{
    Answer, MAX_SUITES_PER_HELLO, SIGNATURE_SCHEMES, elliptic_curves, judge, legacy_hello, legacy_suites,
    no_common_suite, read_until, timeout,
};
use crate::{Alert, ClientHello, Connect, ParseError, ProbeOptions, ServerResponse, VersionSupport};

/// How the server reacted to the five `ClientKeyExchange` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Robot {
    /// It accepted none of the RSA key transport suites (or no hello at all).
    NoRsaKeyExchange,
    /// It reacted the same way to all of them, in both flows.
    NotVulnerable,
    /// It reacted differently, twice in a row: an oracle. `strong`: it also tells blocks starting with
    /// `00 02` apart from other invalid ones (a weak oracle only tells the fully valid block apart, which
    /// needs far more queries); `shortened`: only without `ChangeCipherSpec`/`Finished`.
    Vulnerable { strong: bool, shortened: bool },
}

/// The crafted blocks, in `robot-detect`'s order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Variant {
    /// `00 02 | padding | 00 | version | 46 bytes`: a valid premaster secret.
    Valid,
    /// `41 17 | …`: invalid first bytes.
    WrongFirstBytes,
    /// `00 02 | padding | 11 | 46 bytes | 00 11`: the `00` separator at the wrong position.
    WrongSeparatorPosition,
    /// `00 02 | padding | 11 | 11 11 | 46 bytes`: no separator.
    NoSeparator,
    /// `00 02 | padding | 00 | 02 02 | 46 bytes`: wrong version in the premaster secret.
    WrongVersion,
}

pub(crate) const VARIANTS: [Variant; 5] = [
    Variant::Valid,
    Variant::WrongFirstBytes,
    Variant::WrongSeparatorPosition,
    Variant::NoSeparator,
    Variant::WrongVersion,
];

/// Whether `ChangeCipherSpec` and `Finished` follow the `ClientKeyExchange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flow {
    Full,
    Shortened,
}

/// The server's reaction to a `ClientKeyExchange` (and `ChangeCipherSpec`/`Finished`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reaction {
    Alert(Alert),
    /// A record of another type (e.g. `ChangeCipherSpec`).
    Record(u8),
    Closed,
    Reset,
    Timeout,
}

impl fmt::Display for Reaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reaction::Alert(alert) => alert.fmt(f),
            Reaction::Record(kind) => write!(f, "record of type {kind}"),
            Reaction::Closed => f.write_str("connection closed"),
            Reaction::Reset => f.write_str("connection reset"),
            Reaction::Timeout => f.write_str("no answer (timeout)"),
        }
    }
}

/// Length of a TLS premaster secret.
const PREMASTER_LEN: usize = 48;
/// The smallest modulus (in bytes) that fits a premaster secret with 8 bytes of padding.
const MIN_MODULUS_LEN: usize = PREMASTER_LEN + 11;
/// The 46 random bytes of the premaster secret (fixed, never used for a real key).
const PREMASTER_RANDOM: [u8; 46] = [0x5a; 46];

const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 16;
/// Length of the garbage `Finished` record (as if encrypted with a CBC suite).
const FINISHED_LEN: u16 = 64;

/// Tests `version` (TLS 1.0 … 1.2, supported by the server) for a Bleichenbacher oracle.
///
/// # Errors
///
/// The reason when the server answered a hello with another version, another alert or something
/// unexpected, chose a suite without RSA key transport, sent a leaf without an RSA key, reacted
/// inconsistently to the same messages, or could not be reached; `SSLv2`, `SSLv3` and TLS 1.3 without
/// connecting (no ROBOT hello for them).
///
/// Connections: 1 per suite chunk until accepted, then 5 per flow (concurrently): 10–20.
pub async fn probe_robot<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<Robot, String> {
    let Some(hello) = accepted_hello(connector, version, options).await? else {
        return Ok(Robot::NoRsaKeyExchange);
    };
    let full = reactions(connector, &hello, version, Flow::Full, options).await?;
    let (shortened, reactions_seen) = if all_equal(&full) {
        let shortened = reactions(connector, &hello, version, Flow::Shortened, options).await?;
        if all_equal(&shortened) {
            return Ok(Robot::NotVulnerable);
        }
        (true, shortened)
    } else {
        (false, full)
    };
    let flow = if shortened { Flow::Shortened } else { Flow::Full };
    let again = reactions(connector, &hello, version, flow, options).await?;
    if again != reactions_seen {
        return Err(format!(
            "inconsistent reactions to the same messages ({} at first, {} the second time)",
            describe(&reactions_seen),
            describe(&again)
        ));
    }
    Ok(Robot::Vulnerable { strong: is_strong(&reactions_seen), shortened })
}

/// The first hello (suite chunk) the server accepts with `version`, the server's leaf checked for an RSA
/// key; `None` when it accepts none.
async fn accepted_hello<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<Option<Vec<u8>>, String> {
    let hellos = robot_hellos(version, options.sni.as_deref());
    if hellos.is_empty() {
        return Err(format!("{version} has no ROBOT hello"));
    }
    for hello in hellos {
        let bytes = hello.encode().map_err(|e| e.to_string())?;
        let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
        let mut received = Vec::new();
        let answer = timeout(
            options.timeout,
            read_until(&mut stream, &mut received, Some(&bytes), CertificateFlight::parse_through_hello_done),
        )
        .await;
        match flight_key(version, answer)? {
            Ok(_) => return Ok(Some(bytes)),
            Err(None) => {}
            Err(Some(reason)) => return Err(reason),
        }
    }
    Ok(None)
}

/// The RSA key of an accepted flight; `Err(None)`: no common suite, `Err(Some(reason))`: another answer.
/// The outer `Err`: an accepted flight without an RSA key transport suite or key.
#[allow(clippy::type_complexity)]
fn flight_key(
    version: ProtocolVersion,
    answer: Answer<CertificateFlight>,
) -> Result<Result<RsaKey, Option<String>>, String> {
    let (response, certificates) = match answer {
        Answer::Response(flight) => (Answer::Response(flight.response), flight.certificates),
        Answer::Closed => (Answer::Closed, Vec::new()),
        Answer::Timeout => (Answer::Timeout, Vec::new()),
        Answer::Malformed(error) => (Answer::Malformed(error), Vec::new()),
    };
    let suite = match &response {
        Answer::Response(ServerResponse::ServerHello(hello)) if hello.selected_version() == version.id() => {
            hello.cipher_suite
        }
        _ => {
            let support = judge(version, response);
            if no_common_suite(&support) {
                return Ok(Err(None));
            }
            return Ok(Err(Some(match support {
                VersionSupport::NotSupported(rejection) => rejection.to_string(),
                VersionSupport::Failed(reason) => reason,
                VersionSupport::Supported { .. } => "server answered with a HelloRetryRequest".into(),
            })));
        }
    };
    if CipherSuite::from_id(suite).is_none_or(|s| s.kx != KeyExchange::Rsa) {
        return Err(format!("server chose {suite:#06x}, not an RSA key transport suite"));
    }
    let leaf = certificates.first().ok_or("server sent no certificate")?;
    rsa_key(leaf).map(Ok)
}

/// The reactions to the five variants in `flow`, each on a connection of its own (concurrently).
async fn reactions<C: Connect>(
    connector: &C,
    hello: &[u8],
    version: ProtocolVersion,
    flow: Flow,
    options: &ProbeOptions,
) -> Result<[Reaction; 5], String> {
    // boxed: five connections with their read buffers make a large future
    let test = |variant| Box::pin(react(connector, hello, version, variant, flow, options));
    let (valid, first_bytes, separator_position, no_separator, wrong_version) = tokio::join!(
        test(VARIANTS[0]),
        test(VARIANTS[1]),
        test(VARIANTS[2]),
        test(VARIANTS[3]),
        test(VARIANTS[4])
    );
    Ok([valid?, first_bytes?, separator_position?, no_separator?, wrong_version?])
}

/// One connection: `hello`, the flight, then `variant` in `flow`; the server's reaction.
async fn react<C: Connect>(
    connector: &C,
    hello: &[u8],
    version: ProtocolVersion,
    variant: Variant,
    flow: Flow,
    options: &ProbeOptions,
) -> Result<Reaction, String> {
    let mut stream = connector.connect().await.map_err(|e| e.to_string())?;
    let mut received = Vec::new();
    let answer = timeout(
        options.timeout,
        read_until(&mut stream, &mut received, Some(hello), CertificateFlight::parse_through_hello_done),
    )
    .await;
    let record_version = match &answer {
        Answer::Response(CertificateFlight { response: ServerResponse::ServerHello(hello), .. }) => {
            hello.version
        }
        _ => version.id(),
    };
    let key = match flight_key(version, answer)? {
        Ok(key) => key,
        Err(reason) => {
            return Err(format!(
                "server no longer accepts the hello ({})",
                reason.as_deref().unwrap_or("no common cipher suite")
            ));
        }
    };
    let ciphertext = key.encrypt(&plaintext(variant, key.len, version.id()));
    let messages = messages(record_version, &ciphertext, flow);
    let reaction = tokio::time::timeout(options.timeout, async {
        if let Err(error) = write(&mut stream, &messages).await {
            return Ok(closed(&error));
        }
        read_reaction(&mut stream, received).await
    })
    .await;
    reaction.unwrap_or(Ok(Reaction::Timeout)).map_err(|e| e.to_string())
}

async fn write<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// Reads until the first record after the handshake records already in `received`.
pub(crate) async fn read_reaction<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut received: Vec<u8>,
) -> Result<Reaction, ParseError> {
    let mut buf = [0; 4096];
    loop {
        if let Some(reaction) = first_reaction(&received)? {
            return Ok(reaction);
        }
        match stream.read(&mut buf).await {
            Ok(0) => return Ok(Reaction::Closed),
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(error) => return Ok(closed(&error)),
        }
    }
}

/// [`Reaction::Reset`] for a reset connection, [`Reaction::Closed`] otherwise.
pub(crate) fn closed(error: &io::Error) -> Reaction {
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => Reaction::Reset,
        _ => Reaction::Closed,
    }
}

/// The first record after the handshake records at the start of `received`; `Ok(None)`: incomplete.
fn first_reaction(received: &[u8]) -> Result<Option<Reaction>, ParseError> {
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
            CONTENT_TYPE_ALERT => {
                let &[level, description] = fragment else { return Err(ParseError::Malformed("alert")) };
                return Ok(Some(Reaction::Alert(Alert { level, description })));
            }
            other => return Ok(Some(Reaction::Record(other))),
        }
    }
}

fn all_equal(reactions: &[Reaction; 5]) -> bool {
    reactions.iter().all(|r| *r == reactions[0])
}

/// `robot-detect`'s rule: a weak oracle reacts the same to all blocks that do not start with `00 02` or
/// lack a well-placed separator — only the (nearly) valid ones stand out.
fn is_strong(reactions: &[Reaction; 5]) -> bool {
    !(reactions[1] == reactions[2] && reactions[2] == reactions[3])
}

fn describe(reactions: &[Reaction; 5]) -> String {
    reactions.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// The hellos offering `version` with the RSA key transport suites (no export suites, whose key exchange
/// uses a temporary key), in chunks; none for `SSLv2`, `SSLv3` and TLS 1.3.
pub(crate) fn robot_hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    if matches!(version, ProtocolVersion::Ssl2 | ProtocolVersion::Ssl3 | ProtocolVersion::Tls13) {
        return Vec::new();
    }
    let curves = elliptic_curves();
    rsa_suites()
        .chunks(MAX_SUITES_PER_HELLO)
        .map(|suites| legacy_hello(version, suites, &curves, &SIGNATURE_SCHEMES, sni))
        .collect()
}

/// The RSA key transport suites, in the version probe's order.
fn rsa_suites() -> Vec<u16> {
    legacy_suites()
        .into_iter()
        .filter(|id| CipherSuite::from_id(*id).is_some_and(|s| s.kx == KeyExchange::Rsa && !s.export))
        .collect()
}

/// An RSA public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RsaKey {
    modulus: BigUint,
    exponent: BigUint,
    /// Length of the modulus in bytes.
    pub(crate) len: usize,
}

impl RsaKey {
    /// `block^e mod n` (textbook RSA), `len` bytes big-endian.
    pub(crate) fn encrypt(&self, block: &[u8]) -> Vec<u8> {
        let value = BigUint::from_bytes_be(block).modpow(&self.exponent, &self.modulus).to_bytes_be();
        let mut out = vec![0; self.len.saturating_sub(value.len())];
        out.extend(value);
        out
    }
}

/// The RSA key of a DER certificate.
pub(crate) fn rsa_key(certificate: &[u8]) -> Result<RsaKey, String> {
    let (_, parsed) = X509Certificate::from_der(certificate)
        .map_err(|e| format!("cannot parse the leaf certificate: {e}"))?;
    let Ok(PublicKey::RSA(key)) = parsed.public_key().parsed() else {
        return Err("the leaf certificate has no RSA key".into());
    };
    let modulus = BigUint::from_bytes_be(key.modulus);
    let len = usize::try_from(modulus.bits().div_ceil(8)).unwrap_or(usize::MAX);
    if len < MIN_MODULUS_LEN {
        return Err(format!("the leaf certificate's RSA key is too small ({} bits)", modulus.bits()));
    }
    Ok(RsaKey { modulus, exponent: BigUint::from_bytes_be(key.exponent), len })
}

/// The `len`-byte block of `variant`, `version` being the hello's `client_version`.
pub(crate) fn plaintext(variant: Variant, len: usize, version: u16) -> Vec<u8> {
    let padding: Vec<u8> =
        (0..len - PREMASTER_LEN - 3).map(|i| u8::try_from(i % 255).unwrap_or(0) + 1).collect();
    let version = version.to_be_bytes();
    let parts: [&[u8]; 5] = match variant {
        Variant::Valid => [&[0, 2], &padding, &[0], &version, &PREMASTER_RANDOM],
        Variant::WrongFirstBytes => [&[0x41, 0x17], &padding, &[0], &version, &PREMASTER_RANDOM],
        Variant::WrongSeparatorPosition => [&[0, 2], &padding, &[0x11], &PREMASTER_RANDOM, &[0, 0x11]],
        Variant::NoSeparator => [&[0, 2], &padding, &[0x11], &[0x11, 0x11], &PREMASTER_RANDOM],
        Variant::WrongVersion => [&[0, 2], &padding, &[0], &[2, 2], &PREMASTER_RANDOM],
    };
    parts.concat()
}

/// `ClientKeyExchange` with `ciphertext`, plus `ChangeCipherSpec` and a garbage `Finished` in
/// [`Flow::Full`], as records of `record_version`.
pub(crate) fn messages(record_version: u16, ciphertext: &[u8], flow: Flow) -> Vec<u8> {
    let record = |kind: u8, fragment: &[u8]| {
        let len = u16::try_from(fragment.len()).unwrap_or(u16::MAX);
        [&[kind][..], &record_version.to_be_bytes(), &len.to_be_bytes(), fragment].concat()
    };
    let encrypted_len = u16::try_from(ciphertext.len()).unwrap_or(u16::MAX);
    let body = [&encrypted_len.to_be_bytes()[..], ciphertext].concat();
    let body_len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
    let message = [&[HANDSHAKE_CLIENT_KEY_EXCHANGE][..], &body_len[1..], &body].concat();
    let mut bytes = record(CONTENT_TYPE_HANDSHAKE, &message);
    if flow == Flow::Full {
        bytes.extend(record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, &[1]));
        bytes.extend(record(CONTENT_TYPE_HANDSHAKE, &[0xaa; FINISHED_LEN as usize]));
    }
    bytes
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use tls_check_testkit::Identity;
    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, handshake_message, legacy_server_hello, record, sent_suites,
        tls12_certificate,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    /// RSA key generation is slow: one identity for all tests.
    fn identity() -> &'static Identity {
        static IDENTITY: OnceLock<Identity> = OnceLock::new();
        IDENTITY.get_or_init(|| tls_check_testkit::self_signed_rsa(&["example.com"]))
    }

    fn leaf() -> Vec<u8> {
        identity().chain[0].to_vec()
    }

    /// `ServerHello` for `version`/`suite`, `Certificate` with `certificates`, `ServerHelloDone`.
    fn flight(version: u16, suite: u16, certificates: &[&[u8]]) -> Vec<u8> {
        let mut messages = Vec::new();
        if !certificates.is_empty() {
            messages.extend(handshake_message(11, &tls12_certificate(certificates)));
        }
        messages.extend(handshake_message(14, &[]));
        [legacy_server_hello(version, suite, 0, &[]), record(22, &messages)].concat()
    }

    fn rsa_flight() -> Vec<u8> {
        flight(0x0303, 0x002f, &[&leaf()])
    }

    type Behaviour = dyn Fn(Variant, Flow) -> Reply + Send + Sync;

    /// A server answering every hello with [`rsa_flight`] and the `ClientKeyExchange` as `behaviour` decides
    /// for the variant it decrypts to (recognized by re-encrypting the probe's blocks) and the flow.
    #[derive(Clone)]
    struct Oracle {
        behaviour: Arc<Behaviour>,
        connections: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<(Variant, Flow)>>>,
    }

    impl Oracle {
        fn new(behaviour: impl Fn(Variant, Flow) -> Reply + Send + Sync + 'static) -> Self {
            Oracle { behaviour: Arc::new(behaviour), connections: Arc::default(), seen: Arc::default() }
        }

        /// Reacts to `Valid` and `WrongVersion` with `valid`, to the others with `invalid` (both flows).
        fn by_validity(valid: Reply, invalid: Reply) -> Self {
            Oracle::new(move |variant, _| match variant {
                Variant::Valid | Variant::WrongVersion => valid.clone(),
                _ => invalid.clone(),
            })
        }

        fn seen(&self, flow: Flow) -> usize {
            self.seen.lock().unwrap().iter().filter(|(_, f)| *f == flow).count()
        }

        async fn serve(self, mut stream: DuplexStream) {
            if read_record(&mut stream).await.is_none() || stream.write_all(&rsa_flight()).await.is_err() {
                return;
            }
            let Some(key_exchange) = read_record(&mut stream).await else { return };
            let key = rsa_key(&leaf()).unwrap();
            let ciphertext = &key_exchange[11..];
            let variant = *VARIANTS
                .iter()
                .find(|v| key.encrypt(&plaintext(**v, key.len, 0x0303)) == ciphertext)
                .expect("one of the probe's blocks");
            let more = tokio::time::timeout(Duration::from_millis(50), read_record(&mut stream)).await;
            let flow = if matches!(more, Ok(Some(_))) { Flow::Full } else { Flow::Shortened };
            if flow == Flow::Full {
                read_record(&mut stream).await;
            }
            self.seen.lock().unwrap().push((variant, flow));
            match (self.behaviour)(variant, flow) {
                Reply::Bytes(bytes) => {
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                }
                Reply::Hang => {
                    let mut rest = Vec::new();
                    let _ = stream.read_to_end(&mut rest).await;
                    std::future::pending::<()>().await;
                }
                Reply::Close | Reply::Dialog(_) => {}
            }
        }
    }

    impl Connect for Oracle {
        type Stream = DuplexStream;

        fn connect(&self) -> impl std::future::Future<Output = io::Result<DuplexStream>> + Send {
            self.connections.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(self.clone().serve(server));
            std::future::ready(Ok(client))
        }
    }

    async fn read_record(stream: &mut DuplexStream) -> Option<Vec<u8>> {
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.ok()?;
        let mut fragment = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        stream.read_exact(&mut fragment).await.ok()?;
        Some([&header[..], &fragment].concat())
    }

    async fn probe<C: Connect>(connector: &C) -> Result<Robot, String> {
        probe_robot(connector, ProtocolVersion::Tls12, &options()).await
    }

    fn fatal(description: u8) -> Reaction {
        Reaction::Alert(Alert { level: 2, description })
    }

    // Blocks, encryption, messages.

    #[test]
    fn blocks_follow_robot_detect() {
        let len = 256;
        let blocks: Vec<_> = VARIANTS.iter().map(|v| plaintext(*v, len, 0x0303)).collect();
        for block in &blocks {
            assert_eq!(block.len(), len);
            assert!(!block[2..len - 51].contains(&0), "non-zero padding");
        }
        let pad = len - 51;
        assert_eq!(blocks[0][..2], [0, 2]);
        assert_eq!(blocks[0][2 + pad..2 + pad + 3], [0, 3, 3]);
        assert_eq!(blocks[0][len - 46..], PREMASTER_RANDOM);
        assert_eq!(blocks[1][..2], [0x41, 0x17]);
        assert_eq!(blocks[1][2..], blocks[0][2..]);
        assert_eq!(blocks[2][2 + pad], 0x11);
        assert_eq!(blocks[2][len - 2..], [0, 0x11]);
        assert_eq!(
            blocks[2][2..].iter().position(|b| *b == 0),
            Some(len - 4),
            "the only separator, near the end"
        );
        assert_eq!(blocks[3][2 + pad..2 + pad + 3], [0x11, 0x11, 0x11]);
        assert!(!blocks[3][2..].contains(&0), "no separator");
        assert_eq!(blocks[4][2 + pad..2 + pad + 3], [0, 2, 2]);
        assert_eq!(plaintext(Variant::Valid, 128, 0x0301)[128 - 49..128 - 46], [0, 3, 1]);
    }

    #[test]
    fn encrypted_blocks_decrypt_with_the_private_key() {
        use aws_lc_rs::rsa::{Pkcs1PrivateDecryptingKey, PrivateDecryptingKey};
        let private = PrivateDecryptingKey::from_pkcs8(identity().key.secret_der()).unwrap();
        let private = Pkcs1PrivateDecryptingKey::new(private).unwrap();
        let key = rsa_key(&leaf()).unwrap();
        assert_eq!((key.len, key.exponent.clone()), (256, BigUint::from(65_537_u32)));
        let mut out = vec![0; 256];
        for (variant, version) in [(Variant::Valid, [3, 3]), (Variant::WrongVersion, [2, 2])] {
            let ciphertext = key.encrypt(&plaintext(variant, key.len, 0x0303));
            assert_eq!(ciphertext.len(), 256);
            let premaster = private.decrypt(&ciphertext, &mut out).unwrap();
            assert_eq!(premaster, [&version[..], &PREMASTER_RANDOM].concat(), "{variant:?}");
        }
    }

    #[test]
    fn short_ciphertexts_are_left_padded() {
        let key = RsaKey { modulus: BigUint::from(0xffff_fff1_u32), exponent: BigUint::from(3_u32), len: 4 };
        assert_eq!(key.encrypt(&[0, 0, 0, 2]), [0, 0, 0, 8]);
    }

    #[test]
    fn rsa_key_errors() {
        let ecdsa = tls_check_testkit::self_signed(&["example.com"]).chain[0].to_vec();
        assert_eq!(rsa_key(&ecdsa), Err("the leaf certificate has no RSA key".into()));
        assert!(rsa_key(b"certificate").unwrap_err().starts_with("cannot parse the leaf certificate"));
        let small = tls_check_testkit::small_rsa_key(&["example.com"]).chain[0].to_vec();
        assert!(rsa_key(&small).is_ok(), "1024 bits are enough for a block");
    }

    #[test]
    fn key_exchange_records() {
        let ciphertext = [7; 256];
        let shortened = messages(0x0301, &ciphertext, Flow::Shortened);
        assert_eq!(shortened[..11], [22, 3, 1, 1, 6, 16, 0, 1, 2, 1, 0]);
        assert_eq!(shortened[11..], ciphertext);
        let full = messages(0x0303, &ciphertext, Flow::Full);
        assert_eq!(full.len(), shortened.len() + 6 + 5 + 64);
        assert_eq!(full[1..3], [3, 3]);
        assert_eq!(full[shortened.len()..shortened.len() + 6], [20, 3, 3, 0, 1, 1]);
        assert_eq!(full[shortened.len() + 6..shortened.len() + 11], [22, 3, 3, 0, 64]);
    }

    #[test]
    fn hellos_offer_rsa_key_transport_only() {
        let hellos = robot_hellos(ProtocolVersion::Tls12, Some("example.com"));
        let suites: Vec<u16> = hellos.iter().flat_map(|h| h.cipher_suites.clone()).collect();
        assert_eq!(suites[..6], [0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d], "common ones first");
        assert!(suites.contains(&0x0001) && !suites.contains(&0x0003), "no export suites");
        for id in &suites {
            let suite = CipherSuite::from_id(*id).unwrap();
            assert!(suite.kx == KeyExchange::Rsa && !suite.export, "{}", suite.name);
        }
        assert!(hellos.iter().all(|h| h.cipher_suites.len() <= MAX_SUITES_PER_HELLO));
        assert!(hellos.iter().all(|h| h.version == 0x0303));
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            assert_eq!(robot_hellos(version, None), [], "{version}");
        }
    }

    // Reactions.

    #[test]
    fn first_record_after_the_flight() {
        let flight = rsa_flight();
        assert_eq!(first_reaction(&flight), Ok(None));
        assert_eq!(first_reaction(&[&flight[..], &alert(20)].concat()), Ok(Some(fatal(20))));
        let ccs = record(20, &[1]);
        assert_eq!(first_reaction(&[&flight[..], &ccs].concat()), Ok(Some(Reaction::Record(20))));
        assert_eq!(first_reaction(&[&flight[..], &alert(20)[..6]].concat()), Ok(None));
        assert_eq!(first_reaction(&record(21, &[2])), Err(ParseError::Malformed("alert")));
        assert_eq!(first_reaction(&[21, 3, 3, 0xff, 0xff]), Err(ParseError::RecordTooLong(0xffff)));
    }

    #[test]
    fn reset_is_told_apart_from_closed() {
        assert_eq!(closed(&io::ErrorKind::ConnectionReset.into()), Reaction::Reset);
        assert_eq!(closed(&io::ErrorKind::ConnectionAborted.into()), Reaction::Reset);
        assert_eq!(closed(&io::ErrorKind::BrokenPipe.into()), Reaction::Closed);
    }

    #[test]
    fn weak_oracles_only_tell_valid_blocks_apart() {
        let (a, b) = (fatal(20), fatal(40));
        assert!(!is_strong(&[a, b, b, b, a]));
        assert!(is_strong(&[a, b, a, b, a]));
        assert!(is_strong(&[a, a, b, b, a]));
        assert_eq!(
            describe(&[a, Reaction::Closed, Reaction::Reset, Reaction::Timeout, Reaction::Record(20)]),
            "fatal alert bad_record_mac (20), connection closed, connection reset, no answer (timeout), \
             record of type 20"
        );
    }

    // Oracle servers.

    #[tokio::test]
    async fn same_reaction_to_all_blocks_is_not_vulnerable() {
        let server = Oracle::new(|_, _| Reply::Bytes(alert(20)));
        assert_eq!(probe(&server).await, Ok(Robot::NotVulnerable));
        assert_eq!(server.connections.load(Ordering::SeqCst), 11, "hello, then 5 per flow");
        assert_eq!((server.seen(Flow::Full), server.seen(Flow::Shortened)), (5, 5));
    }

    #[tokio::test]
    async fn different_alerts_are_a_weak_oracle() {
        let server = Oracle::by_validity(Reply::Bytes(alert(20)), Reply::Bytes(alert(40)));
        assert_eq!(probe(&server).await, Ok(Robot::Vulnerable { strong: false, shortened: false }));
        assert_eq!((server.seen(Flow::Full), server.seen(Flow::Shortened)), (10, 0), "confirmed once");
    }

    #[tokio::test]
    async fn telling_apart_00_02_blocks_is_a_strong_oracle() {
        let server = Oracle::new(|variant, _| match variant {
            Variant::WrongFirstBytes => Reply::Bytes(alert(51)),
            _ => Reply::Close,
        });
        assert_eq!(probe(&server).await, Ok(Robot::Vulnerable { strong: true, shortened: false }));
    }

    #[tokio::test]
    async fn an_oracle_in_the_shortened_flow() {
        let server = Oracle::new(|variant, flow| match (flow, variant) {
            (Flow::Full, _) => Reply::Bytes(alert(20)),
            (Flow::Shortened, Variant::Valid | Variant::WrongVersion) => Reply::Hang,
            (Flow::Shortened, _) => Reply::Bytes(alert(40)),
        });
        let options = ProbeOptions { timeout: Duration::from_millis(500), ..options() };
        let result = probe_robot(&server, ProtocolVersion::Tls12, &options).await;
        assert_eq!(result, Ok(Robot::Vulnerable { strong: false, shortened: true }));
        assert_eq!((server.seen(Flow::Full), server.seen(Flow::Shortened)), (5, 10));
    }

    #[tokio::test]
    async fn inconsistent_reactions_are_an_error() {
        let calls = Arc::new(AtomicUsize::new(0));
        let server = Oracle::new(move |variant, _| {
            let first_round = calls.fetch_add(1, Ordering::SeqCst) < 5;
            match (variant, first_round) {
                (Variant::Valid, true) => Reply::Bytes(alert(20)),
                _ => Reply::Bytes(alert(40)),
            }
        });
        assert_eq!(
            probe(&server).await,
            Err("inconsistent reactions to the same messages (fatal alert bad_record_mac (20), fatal alert \
                 handshake_failure (40), fatal alert handshake_failure (40), fatal alert handshake_failure \
                 (40), fatal alert handshake_failure (40) at first, fatal alert handshake_failure (40), fatal \
                 alert handshake_failure (40), fatal alert handshake_failure (40), fatal alert \
                 handshake_failure (40), fatal alert handshake_failure (40) the second time)"
                .into())
        );
    }

    // Scripted servers: hello answers.

    #[tokio::test]
    async fn no_rsa_suite_accepted_is_no_rsa_key_exchange() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        assert_eq!(probe(&server).await, Ok(Robot::NoRsaKeyExchange));
        let hellos = robot_hellos(ProtocolVersion::Tls12, None);
        assert_eq!((hellos.len(), server.connections()), (1, 1), "all RSA suites fit in one hello");
        assert_eq!(server.offered()[0], sent_suites(&hellos[0].encode().unwrap()));
    }

    #[tokio::test]
    async fn hello_errors() {
        let cases = [
            (alert(70), "fatal alert protocol_version (70)".to_owned()),
            (flight(0x0302, 0x002f, &[&leaf()]), "server answered with TLSv1.1".to_owned()),
            (
                flight(0x0303, 0xc02f, &[&leaf()]),
                "server chose 0xc02f, not an RSA key transport suite".into(),
            ),
            (flight(0x0303, 0x002f, &[]), "server sent no certificate".into()),
            (
                flight(0x0303, 0x002f, &[&tls_check_testkit::self_signed(&["example.com"]).chain[0]]),
                "the leaf certificate has no RSA key".into(),
            ),
            (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), "not a TLS record (content type 72)".into()),
        ];
        for (answer, error) in cases {
            let server = Scripted::new(vec![Reply::Bytes(answer)]);
            assert_eq!(probe(&server).await, Err(error.clone()), "{error}");
            assert_eq!(server.connections(), 1, "{error}");
        }
    }

    #[tokio::test]
    async fn a_later_rejection_is_an_error() {
        let server = Scripted::new(vec![Reply::Bytes(rsa_flight()), Reply::Bytes(alert(40))]);
        assert_eq!(
            probe(&server).await,
            Err("server no longer accepts the hello (no common cipher suite)".into())
        );
        let server = Scripted::new(vec![Reply::Bytes(rsa_flight()), Reply::Bytes(alert(70))]);
        assert_eq!(
            probe(&server).await,
            Err("server no longer accepts the hello (fatal alert protocol_version (70))".into())
        );
    }

    #[tokio::test]
    async fn a_closed_connection_after_the_flight_is_a_reaction() {
        // Scripted closes right after the flight: the same reaction for all, in both flows
        let server = Scripted::new(vec![Reply::Bytes(rsa_flight())]);
        assert_eq!(probe(&server).await, Ok(Robot::NotVulnerable));
        assert_eq!(server.connections(), 11);
    }

    #[tokio::test]
    async fn ssl2_ssl3_and_tls13_are_not_probed() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            let result = probe_robot(&server, version, &options()).await;
            assert_eq!(result, Err(format!("{version} has no ROBOT hello")));
        }
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn connect_failure_is_an_error() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        assert_eq!(probe(&refuse).await, Err("connection refused".into()));
    }

    // rustls: no RSA key transport.

    #[tokio::test]
    async fn rustls_has_no_rsa_key_exchange() {
        let config = tls_check_testkit::server_config(
            tls_check_testkit::self_signed_rsa(&["example.com"]),
            &[&rustls::version::TLS12],
        );
        let connector = move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0));
        assert_eq!(probe(&connector).await, Ok(Robot::NoRsaKeyExchange));
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_robot(&connector, ProtocolVersion::Tls12, &options).await;
        assert!(matches!(result, Ok(Robot::NotVulnerable | Robot::NoRsaKeyExchange)), "{result:?}");
    }
}

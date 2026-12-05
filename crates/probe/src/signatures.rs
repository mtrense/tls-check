//! Signature scheme enumeration per protocol version (TLS 1.2 and 1.3), with server preference detection.
//!
//! The candidate schemes are offered in `signature_algorithms`; the scheme the server signs its handshake
//! with is removed and the rest offered again (see [`crate::removal`]) until the server gives up. TLS 1.2:
//! ECDHE/DHE suites only, the scheme is read from the `ServerKeyExchange`. TLS 1.3: the scheme of the
//! `CertificateVerify`, which is encrypted — the probe sends real key shares and decrypts the server's
//! handshake records (see [`crate::tls13`]), so the TLS 1.3 hello offers only the groups and suites it can
//! decrypt (x25519/P-256/P-384, AES-GCM/ChaCha20). Before TLS 1.2 there is no negotiation (MD5+SHA-1 for
//! RSA, SHA-1 for ECDSA/DSA, fixed by the protocol).

use tls_check_model::registry::{Authentication, CipherSuite, KeyExchange, ProtocolVersion, SignatureScheme};

use crate::removal::{self, Offer};
use crate::tls13::{self, KeyShares, Tls13Flight};
use crate::versions::{
    Answer, elliptic_curves, exchange_with, legacy_hello, legacy_suites, rejected, response_of, tls13_hello,
};
use crate::{
    Connect, MAX_SUITES_PER_HELLO, Preference, ProbeOptions, ServerFlight, ServerKeyExchange, ServerResponse,
};

/// Offered first (so a server choosing by the client's order picks a common one), the other registered
/// schemes and TLS 1.2 hash/signature pairs follow by code point: ECDSA P-256/384/521, RSA-PSS (RSAE),
/// RSA `PKCS#1`, Ed25519/Ed448, RSA-PSS (PSS), SHA-1.
const COMMON_SCHEMES: [u16; 16] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a,
    0x080b, 0x0201, 0x0203,
];

/// The signature schemes a server signs its handshake with for one protocol version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEnumeration {
    /// The accepted schemes (`signature_algorithms` code points, see `SignatureScheme`), in the server's
    /// preference order with [`Preference::Server`], otherwise in the order they were found (the probe's
    /// offering order). A server with several certificates (e.g. RSA and ECDSA) lists the schemes of all.
    pub schemes: Vec<u16>,
    /// `None` with fewer than two schemes or when the enumeration stopped early.
    pub preference: Option<Preference>,
    /// Why the enumeration stopped early or found nothing (connection failure, timeout, unexpected answer, a
    /// server accepting none of the probe's hellos): `schemes` may then be incomplete.
    pub incomplete: Option<String>,
}

/// Enumerates the signature schemes the server uses with `version` (which it should support, see
/// [`crate::probe_version`]); only TLS 1.2 and 1.3 negotiate them.
///
/// Connections: accepted schemes + 1, + 2 for the preference with two or more schemes.
pub async fn enumerate_signature_schemes<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> SignatureEnumeration {
    let mut result = SignatureEnumeration { schemes: Vec::new(), preference: None, incomplete: None };
    if version < ProtocolVersion::Tls12 {
        result.incomplete = Some(format!("{version} does not negotiate signature schemes"));
        return result;
    }
    let probe = Probe { connector, version, options };
    match removal::discover(&probe, &candidates()).await {
        Ok(schemes) if schemes.is_empty() => result.incomplete = Some(none_accepted(version)),
        Ok(schemes) => result.schemes = schemes,
        Err((schemes, reason)) => {
            result.schemes = schemes;
            result.incomplete = Some(reason);
        }
    }
    if result.incomplete.is_none() && result.schemes.len() >= 2 {
        match removal::preference(&probe, &result.schemes).await {
            Ok(preference) => result.preference = Some(preference),
            Err(reason) => result.incomplete = Some(reason),
        }
    }
    result
}

/// All schemes of the registry, [`COMMON_SCHEMES`] first.
fn candidates() -> Vec<u16> {
    let rest = SignatureScheme::all().iter().map(|s| s.id).filter(|id| !COMMON_SCHEMES.contains(id));
    COMMON_SCHEMES.iter().copied().chain(rest).collect()
}

/// The first [`MAX_SUITES_PER_HELLO`] signed ECDHE/DHE suites before TLS 1.3, common ones first.
fn signed_suites() -> Vec<u16> {
    legacy_suites()
        .into_iter()
        .filter(|id| {
            CipherSuite::from_id(*id).is_some_and(|suite| {
                matches!(suite.kx, KeyExchange::Ecdhe | KeyExchange::Dhe)
                    && suite.auth != Authentication::Anonymous
            })
        })
        .take(MAX_SUITES_PER_HELLO)
        .collect()
}

fn none_accepted(version: ProtocolVersion) -> String {
    let needs = if version == ProtocolVersion::Tls13 {
        "x25519, secp256r1 or secp384r1 with an AES-GCM or ChaCha20 suite"
    } else {
        "an ECDHE or DHE suite"
    };
    format!("server accepted none of the probe's hellos (they need {needs})")
}

/// `scheme`'s name and code point, for messages.
fn describe(scheme: u16) -> String {
    SignatureScheme::from_id(scheme)
        .map_or_else(|| format!("{scheme:#06x}"), |s| format!("{} ({scheme:#06x})", s.name))
}

struct Probe<'a, C> {
    connector: &'a C,
    version: ProtocolVersion,
    options: &'a ProbeOptions,
}

impl<C: Connect> Offer for Probe<'_, C> {
    const WHAT: &'static str = "signature schemes";

    async fn offer(&self, schemes: &[u16]) -> Result<Option<u16>, String> {
        let chosen = if self.version == ProtocolVersion::Tls13 {
            self.offer_tls13(schemes).await?
        } else {
            self.offer_tls12(schemes).await?
        };
        match chosen {
            Some(scheme) if !schemes.contains(&scheme) => {
                Err(format!("server signed with {}, which was not offered", describe(scheme)))
            }
            chosen => Ok(chosen),
        }
    }
}

impl<C: Connect> Probe<'_, C> {
    fn sni(&self) -> Option<&str> {
        self.options.sni.as_deref()
    }

    /// TLS 1.2 with signed ECDHE/DHE suites: the algorithm of the `ServerKeyExchange` signature.
    async fn offer_tls12(&self, schemes: &[u16]) -> Result<Option<u16>, String> {
        let hello = legacy_hello(self.version, &signed_suites(), &elliptic_curves(), schemes, self.sni());
        let answer = exchange_with(self.connector, &hello, self.options.timeout, ServerFlight::parse).await?;
        let Answer::Response(flight) = &answer else { return rejected(self.version, response_of(answer)) };
        let ServerResponse::ServerHello(hello) = &flight.response else {
            return rejected(self.version, response_of(answer));
        };
        if hello.selected_version() != self.version.id() {
            return rejected(self.version, response_of(answer));
        }
        match (&flight.key_exchange, flight.signature_scheme) {
            (_, Some(scheme)) => Ok(Some(scheme)),
            (Some(ServerKeyExchange::ExplicitCurve(_)), None) => {
                Err("server uses explicit curve parameters, its signature is not read".into())
            }
            _ => Err(format!(
                "server selected {:#06x} without a signed ECDHE/DHE key exchange",
                hello.cipher_suite
            )),
        }
    }

    /// TLS 1.3 with the probe's own key shares: the scheme of the decrypted `CertificateVerify`.
    async fn offer_tls13(&self, schemes: &[u16]) -> Result<Option<u16>, String> {
        let keys = KeyShares::generate()?;
        let hello = tls13_hello(&tls13::SUITES, &tls13::GROUPS, keys.entries(), schemes, self.sni());
        let client_hello = hello.handshake_message().map_err(|e| e.to_string())?;
        let parse = |received: &[u8]| tls13::parse(&client_hello, &keys, received);
        let answer = exchange_with(self.connector, &hello, self.options.timeout, parse).await?;
        let answer = match answer {
            Answer::Response(flight @ Tls13Flight::Handshake { .. }) => {
                return flight
                    .certificate_verify_scheme()
                    .map(Some)
                    .ok_or_else(|| "server sent no CertificateVerify".to_owned());
            }
            Answer::Response(Tls13Flight::Plain(ServerResponse::HelloRetryRequest(hello))) => {
                let group = hello.key_share_group().map_or_else(|| "?".to_owned(), |g| format!("{g:#06x}"));
                return Err(format!(
                    "server asked for group {group} (HelloRetryRequest); the probe has key shares for \
                     x25519, secp256r1 and secp384r1 only"
                ));
            }
            Answer::Response(Tls13Flight::Plain(response)) => Answer::Response(response),
            Answer::Response(Tls13Flight::Alert(alert)) => Answer::Response(ServerResponse::Alert(alert)),
            Answer::Closed => Answer::Closed,
            Answer::Timeout => Answer::Timeout,
            Answer::Malformed(error) => Answer::Malformed(error),
        };
        rejected(self.version, answer)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, hello_retry, key_exchange_flight, record, sent_extension,
        sent_signature_schemes, sent_suites, server_hello, signed_ecdhe_params,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    fn choose(accepted: &[u16], offered: &[u16], server_order: bool) -> Option<u16> {
        if server_order {
            accepted.iter().copied().find(|scheme| offered.contains(scheme))
        } else {
            offered.iter().copied().find(|scheme| accepted.contains(scheme))
        }
    }

    /// A TLS 1.2 server signing with one of `accepted` (by its own order or the client's), ECDHE x25519.
    fn tls12_server(accepted: &[u16], server_order: bool) -> Scripted {
        let accepted = accepted.to_vec();
        Scripted::responding(move |_, hello| {
            match choose(&accepted, &sent_signature_schemes(hello), server_order) {
                Some(scheme) => {
                    Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &signed_ecdhe_params(0x001d, scheme)))
                }
                None => Reply::Bytes(alert(40)),
            }
        })
    }

    fn found(schemes: &[u16], preference: Option<Preference>) -> SignatureEnumeration {
        SignatureEnumeration { schemes: schemes.to_vec(), preference, incomplete: None }
    }

    #[test]
    fn candidates_are_all_schemes_common_first() {
        let candidates = candidates();
        assert_eq!(candidates[..16], COMMON_SCHEMES);
        assert_eq!(candidates.len(), SignatureScheme::all().len());
        let mut sorted = candidates[16..].to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, candidates[16..], "the rest by code point");
        assert!(COMMON_SCHEMES.iter().all(|id| SignatureScheme::from_id(*id).is_some()));
    }

    #[test]
    fn tls12_offers_signed_ecdhe_and_dhe_suites() {
        let suites = signed_suites();
        assert!(suites.len() <= MAX_SUITES_PER_HELLO);
        assert!(suites.contains(&0xc02b) && suites.contains(&0xc02f) && suites.contains(&0x009e));
        for id in &suites {
            let suite = CipherSuite::from_id(*id).unwrap();
            assert!(matches!(suite.kx, KeyExchange::Ecdhe | KeyExchange::Dhe), "{}", suite.name);
            assert_ne!(suite.auth, Authentication::Anonymous, "{}", suite.name);
        }
    }

    #[tokio::test]
    async fn tls12_server_order() {
        let server = tls12_server(&[0x0806, 0x0401, 0x0804], true);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, found(&[0x0806, 0x0401, 0x0804], Some(Preference::Server)));
        // 3 accepted + 1 rejected + 2 for the preference
        assert_eq!(server.connections(), 6);
        let hellos = server.hellos.lock().unwrap().clone();
        assert_eq!(sent_signature_schemes(&hellos[0]), candidates());
        assert_eq!(sent_suites(&hellos[0]), signed_suites());
        assert_eq!(&sent_extension(&hellos[0], 0).unwrap()[5..], b"example.com");
        assert_eq!(hellos[0][9..11], [3, 3], "TLS 1.2 hello");
    }

    #[tokio::test]
    async fn tls12_client_order() {
        let server = tls12_server(&[0x0806, 0x0401, 0x0804], false);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, found(&[0x0804, 0x0401, 0x0806], Some(Preference::Client)));
    }

    #[tokio::test]
    async fn tls12_single_scheme() {
        let server = tls12_server(&[0x0403], true);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, found(&[0x0403], None));
        assert_eq!(server.connections(), 2);
    }

    #[tokio::test]
    async fn unoffered_scheme_stops() {
        // keeps signing with SHA-1 after it was removed
        let server = Scripted::new(vec![Reply::Bytes(key_exchange_flight(
            0x0303,
            0xc02f,
            &signed_ecdhe_params(0x001d, 0x0201),
        ))]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.schemes, [0x0201]);
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server signed with rsa_pkcs1_sha1 (0x0201), which was not offered")
        );
    }

    #[tokio::test]
    async fn tls12_answers_without_a_signature() {
        // RSA key transport although only ECDHE/DHE suites were offered
        let rsa = [server_hello(0x0303, 0x002f), record(22, &[14, 0, 0, 0])].concat();
        let result = enumerate_signature_schemes(
            &Scripted::new(vec![Reply::Bytes(rsa)]),
            ProtocolVersion::Tls12,
            &options(),
        )
        .await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server selected 0x002f without a signed ECDHE/DHE key exchange")
        );
        let explicit = key_exchange_flight(0x0303, 0xc02f, &[1, 0, 0]);
        let result = enumerate_signature_schemes(
            &Scripted::new(vec![Reply::Bytes(explicit)]),
            ProtocolVersion::Tls12,
            &options(),
        )
        .await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server uses explicit curve parameters, its signature is not read")
        );
        let tls11 = key_exchange_flight(0x0302, 0xc02f, &signed_ecdhe_params(0x001d, 0x0403));
        let result = enumerate_signature_schemes(
            &Scripted::new(vec![Reply::Bytes(tls11)]),
            ProtocolVersion::Tls12,
            &options(),
        )
        .await;
        assert_eq!(result.incomplete.as_deref(), Some("server answered with TLSv1.1"));
    }

    #[tokio::test]
    async fn nothing_accepted_is_incomplete() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            SignatureEnumeration {
                schemes: vec![],
                preference: None,
                incomplete: Some(
                    "server accepted none of the probe's hellos (they need an ECDHE or DHE suite)".into()
                ),
            }
        );
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some(
                "server accepted none of the probe's hellos (they need x25519, secp256r1 or secp384r1 with an \
                 AES-GCM or ChaCha20 suite)"
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_keeps_the_schemes_found_so_far() {
        let flight = key_exchange_flight(0x0303, 0xc02f, &signed_ecdhe_params(0x001d, 0x0403));
        let server = Scripted::new(vec![Reply::Bytes(flight), Reply::Hang]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.schemes, [0x0403]);
        assert_eq!(result.incomplete.as_deref(), Some("no answer (timeout)"));
    }

    #[tokio::test]
    async fn failure_during_the_preference_check_keeps_the_schemes() {
        let first = key_exchange_flight(0x0303, 0xc02f, &signed_ecdhe_params(0x001d, 0x0403));
        let second = key_exchange_flight(0x0303, 0xc02f, &signed_ecdhe_params(0x001d, 0x0503));
        let server = Scripted::new(vec![
            Reply::Bytes(first),
            Reply::Bytes(second),
            Reply::Bytes(alert(40)),
            Reply::Bytes(alert(40)),
        ]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.schemes, [0x0403, 0x0503]);
        assert_eq!(result.preference, None);
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server rejected the signature schemes it had accepted before")
        );
    }

    #[tokio::test]
    async fn versions_before_tls12_do_not_negotiate() {
        let server = Scripted::new(vec![Reply::Close]);
        for version in
            [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls10, ProtocolVersion::Tls11]
        {
            let result = enumerate_signature_schemes(&server, version, &options()).await;
            assert_eq!(result.incomplete, Some(format!("{version} does not negotiate signature schemes")));
        }
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn connect_failure_is_incomplete() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let result = enumerate_signature_schemes(&refuse, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("connection refused"));
    }

    #[tokio::test]
    async fn tls13_hello_retry_request_stops() {
        let server = Scripted::new(vec![Reply::Bytes(hello_retry(0x1301, 0x11ec))]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some(
                "server asked for group 0x11ec (HelloRetryRequest); the probe has key shares for x25519, \
                 secp256r1 and secp384r1 only"
            )
        );
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_suites(&hello), tls13::SUITES);
        assert_eq!(sent_signature_schemes(&hello), candidates());
    }

    #[tokio::test]
    async fn tls13_other_version_stops() {
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0303, 0xc02f))]);
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("server answered with TLSv1.2"));
    }

    #[test]
    fn enumeration_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let server = Scripted::new(vec![Reply::Close]);
        let options = options();
        assert_send(enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options));
    }

    // rustls servers: self-signed ECDSA P-256 or RSA 2048 leaf.

    fn connector(
        config: Arc<rustls::ServerConfig>,
    ) -> impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Sync + use<> {
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    fn rsa(versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ServerConfig> {
        tls_check_testkit::server_config(tls_check_testkit::self_signed_rsa(&["example.com"]), versions)
    }

    fn ecdsa(versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ServerConfig> {
        tls_check_testkit::server_config(tls_check_testkit::self_signed(&["example.com"]), versions)
    }

    #[tokio::test]
    async fn rustls_tls13_ecdsa() {
        let server = connector(ecdsa(&[&rustls::version::TLS13]));
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result, found(&[0x0403], None));
    }

    #[tokio::test]
    async fn rustls_tls13_rsa() {
        let server = connector(rsa(&[&rustls::version::TLS13]));
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
        // rustls signs with RSA-PSS in its own order (SHA-512 first), never PKCS#1 with TLS 1.3
        assert_eq!(result, found(&[0x0806, 0x0805, 0x0804], Some(Preference::Server)));
    }

    #[tokio::test]
    async fn rustls_tls12_rsa() {
        let server = connector(rsa(&[&rustls::version::TLS12]));
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            found(&[0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401], Some(Preference::Server))
        );
    }

    #[tokio::test]
    async fn rustls_tls12_ecdsa() {
        let server = connector(ecdsa(&[&rustls::version::TLS12]));
        let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, found(&[0x0403], None));
    }

    #[tokio::test]
    async fn rustls_tls13_every_suite_and_group_decrypts() {
        let identity = || tls_check_testkit::self_signed(&["example.com"]);
        let tls13 = [&rustls::version::TLS13];
        let mut configs = Vec::new();
        for suite in [
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            configs.push(tls_check_testkit::server_config_with_suites(identity(), &tls13, &[suite], false));
        }
        for group in [rustls::NamedGroup::secp256r1, rustls::NamedGroup::secp384r1] {
            configs.push(tls_check_testkit::server_config_with_groups(identity(), &tls13, &[group]));
        }
        for config in configs {
            let server = connector(config);
            let result = enumerate_signature_schemes(&server, ProtocolVersion::Tls13, &options()).await;
            assert_eq!(result, found(&[0x0403], None));
        }
    }

    #[tokio::test]
    async fn rustls_tls13_post_quantum_only_is_incomplete() {
        let config = tls_check_testkit::server_config_with_groups(
            tls_check_testkit::self_signed(&["example.com"]),
            &[&rustls::version::TLS13],
            &[rustls::NamedGroup::X25519MLKEM768],
        );
        let result =
            enumerate_signature_schemes(&connector(config), ProtocolVersion::Tls13, &options()).await;
        assert!(result.schemes.is_empty(), "{result:?}");
        assert!(result.incomplete.is_some(), "{result:?}");
    }

    // Live hosts (`just test-live`).

    async fn live(host: &'static str, version: ProtocolVersion) -> SignatureEnumeration {
        let connector = move || tokio::net::TcpStream::connect((host, 443));
        let options = ProbeOptions { sni: Some(host.into()), timeout: Duration::from_secs(10) };
        enumerate_signature_schemes(&connector, version, &options).await
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
            let result = live("www.google.com", version).await;
            assert!(result.schemes.contains(&0x0403), "{version}: {result:?}");
            assert!(result.incomplete.is_none(), "{version}: {result:?}");
        }
    }
}

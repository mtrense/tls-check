//! Supported groups enumeration per protocol version, server preference detection and the DH parameter
//! size.
//!
//! TLS 1.3: the candidate groups are offered with an empty `key_share`, so the server names the group it
//! chooses in a `HelloRetryRequest` (unbiased by a key share already sent); the chosen group is removed and
//! the rest offered again (see [`crate::removal`]). TLS ≤ 1.2: the curves are offered with ECDHE suites
//! only, the chosen curve is read from the `ServerKeyExchange`; one more hello with DHE suites only reads the
//! size of the server's DH prime (its own parameters: the hello offers no `ffdhe*` groups, like legacy
//! clients).

use tls_check_model::registry::{CipherSuite, GroupKind, KeyExchange, NamedGroup, ProtocolVersion};

use crate::removal::{self, Offer};
use crate::versions::{
    Answer, exchange, exchange_with, judge, legacy_hello, legacy_suites, no_common_suite, tls13_hello,
    tls13_suites,
};
use crate::{
    Connect, MAX_SUITES_PER_HELLO, Preference, ProbeOptions, ServerFlight, ServerKeyExchange, ServerResponse,
    VersionSupport,
};

/// Offered first (so a server choosing by the client's order picks a common one), the other candidates
/// follow by code point: `X25519MLKEM768`, x25519, P-256, P-384, P-521, x448, `ffdhe2048`–`ffdhe8192`.
const COMMON_GROUPS: [u16; 11] =
    [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];

/// `arbitrary_explicit_prime_curves`/`arbitrary_explicit_char2_curves`: markers, not groups.
const EXPLICIT_CURVES: [u16; 2] = [0xff01, 0xff02];

/// The groups a server accepts with one protocol version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEnumeration {
    /// The accepted groups — TLS 1.3: key exchange groups (elliptic curves, `ffdhe*`, ML-KEM and hybrids);
    /// TLS ≤ 1.2: the ECDHE curves — in the server's preference order with [`Preference::Server`],
    /// otherwise in the order they were found (the probe's offering order). Empty for `SSLv3`, which has no
    /// extensions to offer curves in.
    pub groups: Vec<u16>,
    /// `None` with fewer than two groups or when the enumeration stopped early.
    pub preference: Option<Preference>,
    /// TLS ≤ 1.2: size in bits of the DH prime the server uses with DHE suites; `None` when it accepts no DHE
    /// suite (and for TLS 1.3, whose finite-field groups are in `groups`).
    pub dh_bits: Option<u32>,
    /// Why the enumeration stopped early (connection failure, timeout, unexpected answer): `groups` or
    /// `dh_bits` may then be incomplete.
    pub incomplete: Option<String>,
}

/// Enumerates the groups the server accepts with `version` (which it should support, see
/// [`crate::probe_version`]); `SSLv2` cannot be probed.
///
/// Connections: accepted groups + 1, + 2 for the preference with two or more groups, + 1 for the DH prime
/// before TLS 1.3.
pub async fn enumerate_groups<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> GroupEnumeration {
    let mut result =
        GroupEnumeration { groups: Vec::new(), preference: None, dh_bits: None, incomplete: None };
    if version == ProtocolVersion::Ssl2 {
        result.incomplete = Some(format!("{version} cannot be probed"));
        return result;
    }
    let probe = Probe { connector, version, options };
    if version != ProtocolVersion::Ssl3 {
        match removal::discover(&probe, &candidates(version)).await {
            Ok(groups) => result.groups = groups,
            Err((groups, reason)) => {
                result.groups = groups;
                result.incomplete = Some(reason);
            }
        }
        if result.incomplete.is_none() && result.groups.len() >= 2 {
            match removal::preference(&probe, &result.groups).await {
                Ok(preference) => result.preference = Some(preference),
                Err(reason) => result.incomplete = Some(reason),
            }
        }
    }
    if version != ProtocolVersion::Tls13 {
        match probe.dh_bits().await {
            Ok(bits) => result.dh_bits = bits,
            Err(reason) => {
                result.incomplete.get_or_insert(format!("DHE parameters: {reason}"));
            }
        }
    }
    result
}

/// The groups offered with `version`, [`COMMON_GROUPS`] first: TLS 1.3 all registered groups, before only
/// the elliptic curves; never the explicit-curve markers.
fn candidates(version: ProtocolVersion) -> Vec<u16> {
    let usable = |group: &NamedGroup| {
        !EXPLICIT_CURVES.contains(&group.id)
            && (version == ProtocolVersion::Tls13 || group.kind == GroupKind::EllipticCurve)
    };
    let common = COMMON_GROUPS.iter().filter(|id| NamedGroup::from_id(**id).is_some_and(usable)).copied();
    let rest = NamedGroup::all().iter().filter(|g| usable(g) && !COMMON_GROUPS.contains(&g.id)).map(|g| g.id);
    common.chain(rest).collect()
}

/// The first [`MAX_SUITES_PER_HELLO`] suites before TLS 1.3 with key exchange `kx`, common ones first.
fn suites_with(kx: KeyExchange) -> Vec<u16> {
    legacy_suites()
        .into_iter()
        .filter(|id| CipherSuite::from_id(*id).is_some_and(|suite| suite.kx == kx))
        .take(MAX_SUITES_PER_HELLO)
        .collect()
}

/// `groups`' name and code point, for messages.
fn describe(group: u16) -> String {
    NamedGroup::from_id(group)
        .map_or_else(|| format!("{group:#06x}"), |g| format!("{} ({group:#06x})", g.name))
}

/// Why a hello failed, from an answer that did not carry the expected choice; `Ok(None)` = no common group
/// (or suite).
fn rejected(version: ProtocolVersion, answer: Answer) -> Result<Option<u16>, String> {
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

/// The `ServerResponse` part of a flight, for [`rejected`].
fn response_of(answer: Answer<ServerFlight>) -> Answer {
    match answer {
        Answer::Response(flight) => Answer::Response(flight.response),
        Answer::Closed => Answer::Closed,
        Answer::Timeout => Answer::Timeout,
        Answer::Malformed(error) => Answer::Malformed(error),
    }
}

struct Probe<'a, C> {
    connector: &'a C,
    version: ProtocolVersion,
    options: &'a ProbeOptions,
}

impl<C: Connect> Offer for Probe<'_, C> {
    const WHAT: &'static str = "groups";

    async fn offer(&self, groups: &[u16]) -> Result<Option<u16>, String> {
        let chosen = if self.version == ProtocolVersion::Tls13 {
            self.offer_tls13(groups).await?
        } else {
            self.offer_ecdhe(groups).await?
        };
        match chosen {
            Some(group) if !groups.contains(&group) => {
                Err(format!("server selected {}, which was not offered", describe(group)))
            }
            chosen => Ok(chosen),
        }
    }
}

impl<C: Connect> Probe<'_, C> {
    fn sni(&self) -> Option<&str> {
        self.options.sni.as_deref()
    }

    /// TLS 1.3 without a key share: the group of the `HelloRetryRequest` (or `ServerHello`).
    async fn offer_tls13(&self, groups: &[u16]) -> Result<Option<u16>, String> {
        let hello = tls13_hello(&tls13_suites(), groups, Vec::new(), self.sni());
        match exchange(self.connector, &hello, self.options.timeout).await? {
            Answer::Response(
                ServerResponse::ServerHello(hello) | ServerResponse::HelloRetryRequest(hello),
            ) if hello.selected_version() == self.version.id() => hello
                .key_share_group()
                .map(Some)
                .ok_or_else(|| "server answered without a key_share".to_owned()),
            answer => rejected(self.version, answer),
        }
    }

    /// TLS ≤ 1.2 with ECDHE suites only: the curve of the `ServerKeyExchange`.
    async fn offer_ecdhe(&self, groups: &[u16]) -> Result<Option<u16>, String> {
        let hello = legacy_hello(self.version, &suites_with(KeyExchange::Ecdhe), groups, self.sni());
        let answer = exchange_with(self.connector, &hello, self.options.timeout, ServerFlight::parse).await?;
        let Answer::Response(flight) = &answer else { return rejected(self.version, response_of(answer)) };
        let ServerResponse::ServerHello(hello) = &flight.response else {
            return rejected(self.version, response_of(answer));
        };
        if hello.selected_version() != self.version.id() {
            return rejected(self.version, response_of(answer));
        }
        match flight.key_exchange {
            Some(ServerKeyExchange::NamedCurve(group)) => Ok(Some(group)),
            Some(ServerKeyExchange::ExplicitCurve(_)) => {
                Err("server uses explicit curve parameters instead of a named curve".into())
            }
            _ => Err(format!("server selected {:#06x} without an ECDHE key exchange", hello.cipher_suite)),
        }
    }

    /// TLS ≤ 1.2 with DHE suites only: the size of the server's DH prime, `None` without a common suite.
    async fn dh_bits(&self) -> Result<Option<u32>, String> {
        let curves = candidates(self.version);
        let hello = legacy_hello(self.version, &suites_with(KeyExchange::Dhe), &curves, self.sni());
        let answer = exchange_with(self.connector, &hello, self.options.timeout, ServerFlight::parse).await?;
        if let Answer::Response(ServerFlight {
            response: ServerResponse::ServerHello(hello),
            key_exchange: Some(kx @ ServerKeyExchange::FiniteField { .. }),
        }) = &answer
            && hello.selected_version() == self.version.id()
        {
            return Ok(kx.prime_bits());
        }
        if let Answer::Response(ServerFlight { response: ServerResponse::ServerHello(hello), .. }) = &answer
            && hello.selected_version() == self.version.id()
        {
            return Err(format!("server selected {:#06x} without a DHE key exchange", hello.cipher_suite));
        }
        rejected(self.version, response_of(answer)).map(|_| None)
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
        Reply, Scripted, alert, dhe_params, ecdhe_params, hello_retry, key_exchange_flight, record,
        sent_extension, sent_groups, sent_suites, server_hello, tls13_server_hello,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    /// Chooses among the offered groups: by `accepted`'s order with `server_order`, else by the offer's.
    fn choose(accepted: &[u16], offered: &[u16], server_order: bool) -> Option<u16> {
        if server_order {
            accepted.iter().find(|id| offered.contains(id)).copied()
        } else {
            offered.iter().find(|id| accepted.contains(id)).copied()
        }
    }

    /// A TLS 1.3 server answering with a `HelloRetryRequest` for its group, `handshake_failure` without one.
    fn tls13_server(accepted: &[u16], server_order: bool) -> Scripted {
        let accepted = accepted.to_vec();
        Scripted::responding(move |_, hello| match choose(&accepted, &sent_groups(hello), server_order) {
            Some(group) => Reply::Bytes(hello_retry(0x1301, group)),
            None => Reply::Bytes(alert(40)),
        })
    }

    /// A TLS ≤ 1.2 server with the ECDHE curves `curves` (by its order) and, if `dh_bits`, DHE.
    fn legacy_server(version: ProtocolVersion, curves: &[u16], dh_bits: Option<usize>) -> Scripted {
        let curves = curves.to_vec();
        Scripted::responding(move |_, hello| {
            let suites = sent_suites(hello);
            let kx = CipherSuite::from_id(suites[0]).unwrap().kx;
            match (kx, choose(&curves, &sent_groups(hello), true), dh_bits) {
                (KeyExchange::Ecdhe, Some(group), _) => {
                    Reply::Bytes(key_exchange_flight(version.id(), 0xc02f, &ecdhe_params(group)))
                }
                (KeyExchange::Dhe, _, Some(bits)) => {
                    Reply::Bytes(key_exchange_flight(version.id(), 0x0033, &dhe_params(bits)))
                }
                _ => Reply::Bytes(alert(40)),
            }
        })
    }

    fn kx_of(hello: &[u8]) -> Vec<KeyExchange> {
        let mut kx: Vec<_> =
            sent_suites(hello).iter().map(|id| CipherSuite::from_id(*id).unwrap().kx).collect();
        kx.dedup();
        kx
    }

    // Candidates.

    #[test]
    fn tls13_candidates_are_all_groups_common_first() {
        let groups = candidates(ProtocolVersion::Tls13);
        assert_eq!(groups[..COMMON_GROUPS.len()], COMMON_GROUPS);
        assert_eq!(groups.len(), NamedGroup::all().len() - EXPLICIT_CURVES.len());
        for id in [0x0001, 0x0200, 0x11eb, 0x6399] {
            assert!(groups.contains(&id), "{id:#06x}");
        }
    }

    #[test]
    fn legacy_candidates_are_the_named_curves() {
        let groups = candidates(ProtocolVersion::Tls12);
        assert_eq!(groups[..5], [0x001d, 0x0017, 0x0018, 0x0019, 0x001e]);
        assert!(groups.contains(&0x0001) && groups.contains(&0x001a));
        for id in groups {
            assert_eq!(NamedGroup::from_id(id).unwrap().kind, GroupKind::EllipticCurve);
            assert!(!EXPLICIT_CURVES.contains(&id));
        }
    }

    #[test]
    fn suites_by_key_exchange() {
        let ecdhe = suites_with(KeyExchange::Ecdhe);
        assert_eq!(ecdhe[..2], [0xc02b, 0xc02f]);
        let dhe = suites_with(KeyExchange::Dhe);
        assert_eq!(dhe[..2], [0x009e, 0x009f]);
        assert!(dhe.contains(&0x0034), "DH_anon too");
        assert!(ecdhe.len() <= MAX_SUITES_PER_HELLO && dhe.len() <= MAX_SUITES_PER_HELLO);
    }

    // Scripted TLS 1.3 servers.

    #[tokio::test]
    async fn tls13_server_order() {
        let server = tls13_server(&[0x0018, 0x001d, 0x11ec], true);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(
            result,
            GroupEnumeration {
                groups: vec![0x0018, 0x001d, 0x11ec],
                preference: Some(Preference::Server),
                dh_bits: None,
                incomplete: None
            }
        );
        // 3 found + 1 rejected + 2 preference
        assert_eq!(server.connections(), 6);
        for hello in server.hellos.lock().unwrap().iter() {
            assert_eq!(sent_extension(hello, 51), Some(vec![0, 0]), "empty key_share");
            assert_eq!(sent_extension(hello, 43), Some(vec![2, 3, 4]), "TLS 1.3 only");
            assert!(sent_suites(hello).iter().all(|id| CipherSuite::from_id(*id).unwrap().is_tls13()));
        }
    }

    #[tokio::test]
    async fn tls13_client_order() {
        let server = tls13_server(&[0x0100, 0x0018, 0x001d, 0x11ec], false);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x11ec, 0x001d, 0x0018, 0x0100]);
        assert_eq!(result.preference, Some(Preference::Client));
        assert_eq!(result.incomplete, None);
    }

    #[tokio::test]
    async fn tls13_single_group() {
        let server = tls13_server(&[0x0101], true);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x0101]);
        assert_eq!((result.preference, result.incomplete), (None, None));
        assert_eq!(server.connections(), 2);
    }

    #[tokio::test]
    async fn tls13_server_hello_with_key_share_counts_too() {
        let server =
            Scripted::new(vec![Reply::Bytes(tls13_server_hello(0x1301, 0x001d)), Reply::Bytes(alert(40))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x001d]);
        assert_eq!(result.incomplete, None);
    }

    #[tokio::test]
    async fn tls13_unoffered_group_stops() {
        let server = Scripted::new(vec![
            Reply::Bytes(hello_retry(0x1301, 0x001d)),
            Reply::Bytes(hello_retry(0x1301, 0x001d)),
        ]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x001d]);
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server selected x25519 (0x001d), which was not offered")
        );
        assert_eq!(result.preference, None);
    }

    #[tokio::test]
    async fn tls13_answer_without_key_share_stops() {
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0304, 0x1301))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert!(result.groups.is_empty(), "{result:?}");
        assert_eq!(result.incomplete.as_deref(), Some("server answered without a key_share"));
    }

    #[tokio::test]
    async fn tls13_other_version_stops() {
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0303, 0xc02f))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("server answered with TLSv1.2"));
    }

    #[tokio::test]
    async fn tls13_failure_during_the_preference_check_keeps_the_groups() {
        let server = Scripted::responding(|index, _| match index {
            0 => Reply::Bytes(hello_retry(0x1301, 0x001d)),
            1 => Reply::Bytes(hello_retry(0x1301, 0x0017)),
            2 => Reply::Bytes(alert(40)),
            _ => Reply::Bytes(alert(80)),
        });
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x001d, 0x0017]);
        assert_eq!(result.preference, None);
        assert_eq!(result.incomplete.as_deref(), Some("fatal alert internal_error (80)"));
    }

    #[tokio::test]
    async fn tls13_server_rejecting_known_groups_is_incomplete() {
        let server = Scripted::responding(|index, _| match index {
            0 => Reply::Bytes(hello_retry(0x1301, 0x001d)),
            1 => Reply::Bytes(hello_retry(0x1301, 0x0017)),
            _ => Reply::Bytes(alert(40)),
        });
        let result = enumerate_groups(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.groups, [0x001d, 0x0017]);
        assert_eq!(result.incomplete.as_deref(), Some("server rejected the groups it had accepted before"));
    }

    // Scripted TLS ≤ 1.2 servers.

    #[tokio::test]
    async fn tls12_curves_and_dh_prime() {
        let server = legacy_server(ProtocolVersion::Tls12, &[0x0018, 0x001d], Some(2048));
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            GroupEnumeration {
                groups: vec![0x0018, 0x001d],
                preference: Some(Preference::Server),
                dh_bits: Some(2048),
                incomplete: None
            }
        );
        let hellos = server.hellos.lock().unwrap().clone();
        assert_eq!(hellos.len(), 2 + 1 + 2 + 1);
        for hello in &hellos[..5] {
            assert_eq!(kx_of(hello), [KeyExchange::Ecdhe]);
            assert_eq!(sent_extension(hello, 43), None, "no supported_versions");
            assert_eq!(hello[9..11], [3, 3], "TLS 1.2 hello");
        }
        let dh_hello = &hellos[5];
        assert_eq!(kx_of(dh_hello), [KeyExchange::Dhe]);
        assert_eq!(sent_groups(dh_hello), candidates(ProtocolVersion::Tls12), "no ffdhe groups offered");
    }

    #[tokio::test]
    async fn tls10_without_dhe() {
        let server = legacy_server(ProtocolVersion::Tls10, &[0x0017], None);
        let result = enumerate_groups(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(result.groups, [0x0017]);
        assert_eq!((result.dh_bits, result.incomplete), (None, None));
    }

    #[tokio::test]
    async fn tls12_dhe_only() {
        let server = legacy_server(ProtocolVersion::Tls12, &[], Some(1024));
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert!(result.groups.is_empty(), "{result:?}");
        assert_eq!((result.dh_bits, result.incomplete), (Some(1024), None));
    }

    #[tokio::test]
    async fn ssl3_reads_the_dh_prime_only() {
        let server = legacy_server(ProtocolVersion::Ssl3, &[0x0017], Some(512));
        let result = enumerate_groups(&server, ProtocolVersion::Ssl3, &options()).await;
        assert!(result.groups.is_empty(), "{result:?}");
        assert_eq!((result.dh_bits, result.incomplete), (Some(512), None));
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn explicit_curve_stops() {
        let server = Scripted::responding(|_, hello| match kx_of(hello)[0] {
            KeyExchange::Ecdhe => Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &[1, 0, 0])),
            _ => Reply::Bytes(alert(40)),
        });
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert!(result.groups.is_empty(), "{result:?}");
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server uses explicit curve parameters instead of a named curve")
        );
    }

    #[tokio::test]
    async fn unoffered_curve_stops() {
        let server = Scripted::new(vec![
            Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &ecdhe_params(0x0017))),
            Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &ecdhe_params(0x0017))),
            Reply::Bytes(alert(40)),
        ]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.groups, [0x0017]);
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server selected secp256r1 (0x0017), which was not offered")
        );
        assert_eq!(result.dh_bits, None);
    }

    #[tokio::test]
    async fn non_ecdhe_answer_stops() {
        // RSA key transport: ServerHello, ServerHelloDone
        let flight = [server_hello(0x0303, 0x002f), record(22, &[14, 0, 0, 0])].concat();
        let server = Scripted::new(vec![Reply::Bytes(flight), Reply::Bytes(alert(40))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server selected 0x002f without an ECDHE key exchange")
        );
    }

    #[tokio::test]
    async fn non_dhe_answer_to_the_dh_hello() {
        let server = Scripted::responding(|_, hello| match kx_of(hello)[0] {
            KeyExchange::Dhe => Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &ecdhe_params(0x0017))),
            _ => Reply::Bytes(alert(40)),
        });
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result.incomplete.as_deref(),
            Some("DHE parameters: server selected 0xc02f without a DHE key exchange")
        );
    }

    #[tokio::test]
    async fn other_version_and_alerts() {
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("fatal alert protocol_version (70)"));
        assert_eq!(server.connections(), 2, "the DH hello is still sent");
        let server =
            Scripted::new(vec![Reply::Bytes(key_exchange_flight(0x0303, 0xc02f, &ecdhe_params(0x17)))]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("server answered with TLSv1.2"));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_is_incomplete() {
        let server = Scripted::new(vec![Reply::Hang]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("no answer (timeout)"));
    }

    #[tokio::test]
    async fn closed_without_answer_means_none() {
        let server = Scripted::new(vec![Reply::Close]);
        let result = enumerate_groups(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            GroupEnumeration { groups: vec![], preference: None, dh_bits: None, incomplete: None }
        );
    }

    #[tokio::test]
    async fn connect_failure_is_incomplete() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let result = enumerate_groups(&refuse, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("connection refused"));
    }

    #[tokio::test]
    async fn ssl2_cannot_be_probed() {
        let server = Scripted::new(vec![Reply::Close]);
        let result = enumerate_groups(&server, ProtocolVersion::Ssl2, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("SSLv2 cannot be probed"));
        assert_eq!(server.connections(), 0);
    }

    // rustls servers (self-signed ECDSA P-256 leaf; rustls has no DHE).

    fn rustls_server(
        versions: &[&'static rustls::SupportedProtocolVersion],
        groups: &[rustls::NamedGroup],
    ) -> impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Sync + use<> {
        let config = tls_check_testkit::server_config_with_groups(
            tls_check_testkit::self_signed(&["example.com"]),
            versions,
            groups,
        );
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    const GROUPS: [rustls::NamedGroup; 3] =
        [rustls::NamedGroup::secp384r1, rustls::NamedGroup::X25519MLKEM768, rustls::NamedGroup::X25519];

    #[tokio::test]
    async fn rustls_tls13() {
        let connector = rustls_server(&[&rustls::version::TLS13], &GROUPS);
        let result = enumerate_groups(&connector, ProtocolVersion::Tls13, &options()).await;
        // rustls chooses by the client's order
        assert_eq!(
            result,
            GroupEnumeration {
                groups: vec![0x11ec, 0x001d, 0x0018],
                preference: Some(Preference::Client),
                dh_bits: None,
                incomplete: None
            }
        );
    }

    #[tokio::test]
    async fn rustls_tls12() {
        let connector = rustls_server(&[&rustls::version::TLS12], &GROUPS);
        let result = enumerate_groups(&connector, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.incomplete, None);
        let mut groups = result.groups.clone();
        groups.sort_unstable();
        assert_eq!(groups, [0x0018, 0x001d], "no hybrid with TLS 1.2: {result:?}");
        assert_eq!(result.dh_bits, None);
    }

    // Live hosts (`just test-live`).

    async fn live(host: &'static str, port: u16, version: ProtocolVersion) -> GroupEnumeration {
        let connector = move || tokio::net::TcpStream::connect((host, port));
        let options = ProbeOptions { sni: Some(host.into()), timeout: Duration::from_secs(10) };
        enumerate_groups(&connector, version, &options).await
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let tls13 = live("www.google.com", 443, ProtocolVersion::Tls13).await;
        assert!(tls13.groups.contains(&0x11ec) && tls13.groups.contains(&0x001d), "{tls13:?}");
        assert!(tls13.incomplete.is_none(), "{tls13:?}");
        let tls12 = live("www.google.com", 443, ProtocolVersion::Tls12).await;
        assert!(tls12.groups.contains(&0x001d) && tls12.incomplete.is_none(), "{tls12:?}");
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_dh_server() {
        let result = live("dh2048.badssl.com", 443, ProtocolVersion::Tls12).await;
        assert_eq!(result.dh_bits, Some(2048), "{result:?}");
    }
}

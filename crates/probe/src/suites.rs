//! Cipher suite enumeration per protocol version and server preference detection.
//!
//! Discovery: the candidate suites (all registered ones for the version) are offered in chunks of
//! [`MAX_SUITES_PER_HELLO`]; each accepted suite is removed from the chunk and the rest offered again until
//! the server finds no common suite. Preference: the accepted suites are offered once as found and once
//! reversed — the same choice both times means the server decides by its own order.

use tls_check_model::registry::{CipherSuite, ProtocolVersion};

use crate::versions::{
    exchange, judge, legacy_hello, legacy_suites, no_common_suite, tls13_hello, tls13_suites,
};
use crate::{Connect, MAX_SUITES_PER_HELLO, ProbeOptions, VersionSupport};

/// The suites a server accepts with one protocol version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteEnumeration {
    /// The accepted suites: in the server's preference order with [`Preference::Server`], otherwise in the
    /// order they were found (the probe's offering order).
    pub suites: Vec<u16>,
    /// `None` with fewer than two suites or when the enumeration stopped early.
    pub preference: Option<Preference>,
    /// Why the enumeration stopped early (connection failure, timeout, unexpected answer): `suites` may then
    /// be incomplete.
    pub incomplete: Option<String>,
}

/// Whose order decides the suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preference {
    /// The server's: it chose the same suite from both orders.
    Server,
    /// The client's: it chose the first offered suite both times.
    Client,
    /// Neither consistently, e.g. a server with equal-preference groups (`BoringSSL`) choosing by the
    /// client's order within a group.
    Mixed,
}

/// Enumerates the suites the server accepts with `version` (which it should support, see
/// [`crate::probe_version`]); `SSLv2` cannot be probed.
pub async fn enumerate_suites<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> SuiteEnumeration {
    let candidates = match version {
        ProtocolVersion::Ssl2 => return stopped(Vec::new(), format!("{version} cannot be probed")),
        ProtocolVersion::Tls13 => tls13_suites(),
        _ => legacy_suites(),
    };
    let probe = Probe { connector, version, options };
    // per chunk the suites found, in the order the server chose them
    let mut chunks = Vec::new();
    for chunk in candidates.chunks(MAX_SUITES_PER_HELLO) {
        let mut remaining = chunk.to_vec();
        let mut accepted = Vec::new();
        while !remaining.is_empty() {
            match probe.offer(&remaining).await {
                Ok(Some(id)) => {
                    remaining.retain(|offered| *offered != id);
                    accepted.push(id);
                }
                Ok(None) => break,
                Err(reason) => {
                    chunks.push(accepted);
                    return stopped(chunks.concat(), reason);
                }
            }
        }
        if !accepted.is_empty() {
            chunks.push(accepted);
        }
    }
    let suites = chunks.concat();
    if suites.len() < 2 {
        return SuiteEnumeration { suites, preference: None, incomplete: None };
    }
    let reversed: Vec<u16> = suites.iter().rev().copied().collect();
    let choices = match probe.offer(&suites).await {
        Ok(first) => probe.offer(&reversed).await.map(|second| (first, second)),
        Err(reason) => Err(reason),
    };
    let (first, second) = match choices {
        Ok((Some(first), Some(second))) => (first, second),
        Ok(_) => return stopped(suites, "server rejected the suites it had accepted before".into()),
        Err(reason) => return stopped(suites, reason),
    };
    if first == second {
        // within a chunk the discovery order is the server's; across chunks it has to be established anew
        if chunks.len() == 1 {
            return SuiteEnumeration { suites, preference: Some(Preference::Server), incomplete: None };
        }
        return match probe.order(&suites).await {
            Ok(ordered) => {
                SuiteEnumeration { suites: ordered, preference: Some(Preference::Server), incomplete: None }
            }
            Err(reason) => stopped(suites, reason),
        };
    }
    let preference =
        if first == suites[0] && second == reversed[0] { Preference::Client } else { Preference::Mixed };
    SuiteEnumeration { suites, preference: Some(preference), incomplete: None }
}

fn stopped(suites: Vec<u16>, reason: String) -> SuiteEnumeration {
    SuiteEnumeration { suites, preference: None, incomplete: Some(reason) }
}

struct Probe<'a, C> {
    connector: &'a C,
    version: ProtocolVersion,
    options: &'a ProbeOptions,
}

impl<C: Connect> Probe<'_, C> {
    /// Offers `suites`: `Ok(Some(id))` = accepted `id`, `Ok(None)` = no common suite, `Err` = anything else
    /// (incl. a suite that was not offered).
    async fn offer(&self, suites: &[u16]) -> Result<Option<u16>, String> {
        let sni = self.options.sni.as_deref();
        let hello = match self.version {
            ProtocolVersion::Tls13 => tls13_hello(suites, sni),
            version => legacy_hello(version, suites, sni),
        };
        let support = judge(self.version, exchange(self.connector, &hello, self.options.timeout).await?);
        if no_common_suite(&support) {
            return Ok(None);
        }
        match support {
            VersionSupport::Supported { cipher_suite } if suites.contains(&cipher_suite) => {
                Ok(Some(cipher_suite))
            }
            VersionSupport::Supported { cipher_suite } => Err(format!(
                "server selected {}, which was not offered",
                CipherSuite::from_id(cipher_suite).map_or_else(
                    || format!("{cipher_suite:#06x}"),
                    |s| format!("{} ({cipher_suite:#06x})", s.name)
                )
            )),
            VersionSupport::NotSupported(rejection) => Err(rejection.to_string()),
            VersionSupport::Failed(reason) => Err(reason),
        }
    }

    /// The server's preference order of `suites` (all accepted): offered again and again without the chosen.
    async fn order(&self, suites: &[u16]) -> Result<Vec<u16>, String> {
        let mut remaining = suites.to_vec();
        let mut ordered = Vec::with_capacity(suites.len());
        while remaining.len() > 1 {
            let Some(id) = self.offer(&remaining).await? else {
                return Err("server rejected the suites it had accepted before".into());
            };
            remaining.retain(|offered| *offered != id);
            ordered.push(id);
        }
        ordered.extend(remaining);
        Ok(ordered)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::DuplexStream;

    use super::*;
    use crate::test_support::{Reply, Scripted, alert, sent_suites, server_hello};

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    /// A server accepting `accepted` (its preference order) with `version`, choosing by its own order with
    /// `server_order`, otherwise by the client's; `handshake_failure` without a common suite.
    fn server(version: ProtocolVersion, accepted: &[u16], server_order: bool) -> Scripted {
        let accepted = accepted.to_vec();
        Scripted::responding(move |_, hello| {
            let offered = sent_suites(hello);
            let chosen = if server_order {
                accepted.iter().find(|id| offered.contains(id))
            } else {
                offered.iter().find(|id| accepted.contains(id))
            };
            match chosen {
                Some(id) => Reply::Bytes(server_hello(version.id(), *id)),
                None => Reply::Bytes(alert(40)),
            }
        })
    }

    fn found(suites: &[u16]) -> SuiteEnumeration {
        SuiteEnumeration { suites: suites.to_vec(), preference: None, incomplete: None }
    }

    // Scripted servers.

    #[tokio::test]
    async fn client_order_server_lists_suites_in_offering_order() {
        // offering order: COMMON_SUITES first (0xc02f before 0xc013 before 0x002f), then by code point
        let server = server(ProtocolVersion::Tls12, &[0x002f, 0xc013, 0xc02f, 0x0016], false);
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            SuiteEnumeration {
                suites: vec![0xc02f, 0xc013, 0x002f, 0x0016],
                preference: Some(Preference::Client),
                incomplete: None
            }
        );
    }

    #[tokio::test]
    async fn server_order_server_lists_suites_in_its_order() {
        let order = [0x0016, 0x002f, 0xc02f, 0xc013];
        let server = server(ProtocolVersion::Tls12, &order, true);
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, order);
        assert_eq!(result.preference, Some(Preference::Server));
        assert_eq!(result.incomplete, None);
    }

    #[tokio::test]
    async fn suites_spanning_chunks_are_found_and_ordered() {
        let candidates = legacy_suites();
        assert!(candidates.len() > 2 * MAX_SUITES_PER_HELLO, "three chunks expected");
        // one suite from each chunk, the server preferring the last chunk's
        let order =
            [candidates[2 * MAX_SUITES_PER_HELLO + 1], candidates[MAX_SUITES_PER_HELLO + 3], candidates[5]];
        let server = server(ProtocolVersion::Tls11, &order, true);
        let result = enumerate_suites(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result.suites, order);
        assert_eq!(result.preference, Some(Preference::Server));
        for offered in server.offered() {
            assert!(offered.len() <= MAX_SUITES_PER_HELLO);
        }
    }

    #[tokio::test]
    async fn single_chunk_server_order_needs_no_reordering() {
        let order = [0x0035, 0xc030, 0x009c];
        let server = server(ProtocolVersion::Tls12, &order, true);
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, order);
        // discovery: 3 accepted + 1 rejected in the first chunk, 1 rejected per further chunk; preference: 2
        let chunks = legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO);
        assert_eq!(server.connections(), 3 + chunks + 2);
    }

    #[tokio::test]
    async fn equal_preference_group_is_mixed() {
        // server: {0xc02b, 0xc02f} equally preferred (client order decides), then 0x002f
        let server = Scripted::responding(|_, hello| {
            let offered = sent_suites(hello);
            let chosen = offered
                .iter()
                .find(|id| [0xc02b, 0xc02f].contains(*id))
                .or_else(|| offered.iter().find(|id| **id == 0x002f));
            match chosen {
                Some(id) => Reply::Bytes(server_hello(0x0303, *id)),
                None => Reply::Bytes(alert(40)),
            }
        });
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, [0xc02b, 0xc02f, 0x002f]);
        assert_eq!(result.preference, Some(Preference::Mixed));
    }

    #[tokio::test]
    async fn single_suite_has_no_preference() {
        let server = server(ProtocolVersion::Tls10, &[0x000a], true);
        let result = enumerate_suites(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(result, found(&[0x000a]));
    }

    #[tokio::test]
    async fn no_common_suite_finds_nothing() {
        for reply in [Reply::Bytes(alert(40)), Reply::Bytes(alert(71)), Reply::Close] {
            let server = Scripted::new(vec![reply]);
            let result = enumerate_suites(&server, ProtocolVersion::Ssl3, &options()).await;
            assert_eq!(result, found(&[]));
            assert_eq!(server.connections(), legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO));
        }
    }

    #[tokio::test]
    async fn ssl3_hellos_carry_ssl3() {
        let server = server(ProtocolVersion::Ssl3, &[0x0005, 0x000a], false);
        let result = enumerate_suites(&server, ProtocolVersion::Ssl3, &options()).await;
        assert_eq!(result.suites, [0x000a, 0x0005]);
        assert_eq!(result.preference, Some(Preference::Client));
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(hello[9..11], [3, 0]);
    }

    #[tokio::test]
    async fn tls13_offers_only_tls13_suites() {
        let server = server(ProtocolVersion::Tls13, &[0x1303, 0x1301], true);
        let result = enumerate_suites(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.suites, [0x1303, 0x1301]);
        assert_eq!(result.preference, Some(Preference::Server));
        for offered in server.offered() {
            assert!(offered.iter().all(|id| CipherSuite::from_id(*id).unwrap().is_tls13()));
        }
    }

    #[tokio::test]
    async fn unoffered_suite_stops_the_enumeration() {
        // a broken server always answering with the same suite, offered or not
        let server = Scripted::new(vec![Reply::Bytes(server_hello(0x0303, 0xc02f))]);
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, [0xc02f]);
        assert_eq!(result.preference, None);
        assert_eq!(
            result.incomplete.as_deref(),
            Some("server selected TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f), which was not offered")
        );
        assert_eq!(server.connections(), 2);
    }

    #[tokio::test]
    async fn other_version_stops_the_enumeration() {
        let server = Scripted::new(vec![
            Reply::Bytes(server_hello(0x0303, 0xc02f)),
            Reply::Bytes(server_hello(0x0302, 0xc013)),
        ]);
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, [0xc02f]);
        assert_eq!(result.incomplete.as_deref(), Some("server answered with TLSv1.1"));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_keeps_the_suites_found_so_far() {
        let server = Scripted::responding(|index, _| match index {
            0 => Reply::Bytes(server_hello(0x0303, 0xc02f)),
            1 => Reply::Bytes(server_hello(0x0303, 0xc013)),
            _ => Reply::Hang,
        });
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, [0xc02f, 0xc013]);
        assert_eq!(result.preference, None);
        assert_eq!(result.incomplete.as_deref(), Some("no answer (timeout)"));
    }

    #[tokio::test]
    async fn failure_during_the_preference_check_keeps_the_suites() {
        let accepted = [0xc02f, 0xc013];
        let server = Scripted::responding(move |index, hello| {
            if index >= 2 + legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO) {
                return Reply::Bytes(alert(80));
            }
            match sent_suites(hello).into_iter().find(|id| accepted.contains(id)) {
                Some(id) => Reply::Bytes(server_hello(0x0303, id)),
                None => Reply::Bytes(alert(40)),
            }
        });
        let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, accepted);
        assert_eq!(result.preference, None);
        assert_eq!(result.incomplete.as_deref(), Some("fatal alert internal_error (80)"));
    }

    #[tokio::test]
    async fn inconsistent_server_stops_the_enumeration() {
        let chunks = legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO);
        let accepted = [legacy_suites()[0], legacy_suites()[MAX_SUITES_PER_HELLO]];
        // `fail_at`: from this connection on, the server finds no common suite anymore
        // during the preference check, during the reordering
        for fail_at in [2 + chunks, 2 + chunks + 2] {
            let server = Scripted::responding(move |index, hello| {
                // server order: the second chunk's suite first, so reordering is needed
                let chosen = accepted.iter().rev().find(|id| sent_suites(hello).contains(id));
                match chosen {
                    Some(id) if index < fail_at => Reply::Bytes(server_hello(0x0303, *id)),
                    _ => Reply::Bytes(alert(40)),
                }
            });
            let result = enumerate_suites(&server, ProtocolVersion::Tls12, &options()).await;
            assert_eq!(result.suites, accepted, "{fail_at}");
            assert_eq!(result.preference, None);
            assert_eq!(
                result.incomplete.as_deref(),
                Some("server rejected the suites it had accepted before"),
                "{fail_at}"
            );
        }
    }

    #[tokio::test]
    async fn connect_failure_is_incomplete() {
        let refuse =
            || std::future::ready(Err::<DuplexStream, _>(io::Error::from(io::ErrorKind::ConnectionRefused)));
        let result = enumerate_suites(&refuse, ProtocolVersion::Tls12, &options()).await;
        assert!(result.suites.is_empty(), "{result:?}");
        assert_eq!(result.incomplete.as_deref(), Some("connection refused"));
    }

    #[tokio::test]
    async fn ssl2_cannot_be_probed() {
        let server = Scripted::new(vec![Reply::Close]);
        let result = enumerate_suites(&server, ProtocolVersion::Ssl2, &options()).await;
        assert_eq!(result.incomplete.as_deref(), Some("SSLv2 cannot be probed"));
        assert_eq!(server.connections(), 0);
    }

    // rustls servers (self-signed ECDSA P-256 leaf: ECDHE_ECDSA suites only with TLS 1.2).

    fn rustls_server(
        versions: &[&'static rustls::SupportedProtocolVersion],
        suites: &[rustls::CipherSuite],
        server_order: bool,
    ) -> impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Sync + use<> {
        let config = tls_check_testkit::server_config_with_suites(
            tls_check_testkit::self_signed(&["example.com"]),
            versions,
            suites,
            server_order,
        );
        move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0))
    }

    const TLS12_SUITES: [rustls::CipherSuite; 3] = [
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ];
    const TLS13_SUITES: [rustls::CipherSuite; 3] = [
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    ];

    #[tokio::test]
    async fn rustls_tls12_server_order() {
        let connector = rustls_server(&[&rustls::version::TLS12], &TLS12_SUITES, true);
        let result = enumerate_suites(&connector, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.suites, [0xcca9, 0xc02c, 0xc02b]);
        assert_eq!(result.preference, Some(Preference::Server));
        assert_eq!(result.incomplete, None);
    }

    #[tokio::test]
    async fn rustls_tls12_client_order() {
        let connector = rustls_server(&[&rustls::version::TLS12], &TLS12_SUITES, false);
        let result = enumerate_suites(&connector, ProtocolVersion::Tls12, &options()).await;
        // COMMON_SUITES order
        assert_eq!(result.suites, [0xc02b, 0xc02c, 0xcca9]);
        assert_eq!(result.preference, Some(Preference::Client));
    }

    #[tokio::test]
    async fn rustls_tls13_server_order() {
        let connector = rustls_server(&[&rustls::version::TLS13], &TLS13_SUITES, true);
        let result = enumerate_suites(&connector, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.suites, [0x1303, 0x1302, 0x1301]);
        assert_eq!(result.preference, Some(Preference::Server));
        assert_eq!(result.incomplete, None);
    }

    #[tokio::test]
    async fn rustls_tls13_client_order() {
        let connector = rustls_server(&[&rustls::version::TLS13], &TLS13_SUITES, false);
        let result = enumerate_suites(&connector, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result.suites, [0x1301, 0x1302, 0x1303]);
        assert_eq!(result.preference, Some(Preference::Client));
    }

    #[tokio::test]
    async fn rustls_without_the_version_finds_nothing() {
        let connector = rustls_server(&[&rustls::version::TLS13], &TLS13_SUITES, true);
        let result = enumerate_suites(&connector, ProtocolVersion::Tls12, &options()).await;
        assert!(result.suites.is_empty(), "{result:?}");
        assert!(result.incomplete.is_some(), "protocol_version alert: {result:?}");
    }

    // Live hosts (`just test-live`).

    async fn live(host: &'static str, port: u16, version: ProtocolVersion) -> SuiteEnumeration {
        let connector = move || tokio::net::TcpStream::connect((host, port));
        let options = ProbeOptions { sni: Some(host.into()), timeout: Duration::from_secs(10) };
        enumerate_suites(&connector, version, &options).await
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let tls13 = live("www.google.com", 443, ProtocolVersion::Tls13).await;
        assert!(tls13.suites.contains(&0x1301) && tls13.incomplete.is_none(), "{tls13:?}");
        let tls12 = live("www.google.com", 443, ProtocolVersion::Tls12).await;
        assert!(tls12.suites.len() >= 2 && tls12.incomplete.is_none(), "{tls12:?}");
        assert!(tls12.preference.is_some(), "{tls12:?}");
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_3des_server() {
        let result = live("3des.badssl.com", 443, ProtocolVersion::Tls12).await;
        assert!(result.suites.contains(&0x000a), "{result:?}");
    }
}

//! `TLS_FALLBACK_SCSV` (RFC 7507): downgrade protection for clients that retry with a lower version.
//!
//! One hello (one per suite chunk until the server answers, as in [`crate::probe_version`]) offers a
//! version below the server's highest one together with the `TLS_FALLBACK_SCSV` signalling suite. A server
//! supporting it aborts with an `inappropriate_fallback` alert; one that does not answers with a
//! `ServerHello` for the offered version. That `ServerHello`'s random may still carry the TLS 1.3 downgrade
//! sentinel (RFC 8446 §4.1.3), which protects clients that support TLS 1.3 anyway.

use tls_check_model::registry::ProtocolVersion;

use crate::versions::{
    Answer, MAX_SUITES_PER_HELLO, SIGNATURE_SCHEMES, elliptic_curves, exchange, judge, legacy_hello,
    legacy_suites, no_common_suite,
};
use crate::{ClientHello, Connect, ProbeOptions, ServerHello, ServerResponse, VersionSupport};

/// `TLS_FALLBACK_SCSV` (RFC 7507 §6).
pub const FALLBACK_SCSV: u16 = 0x5600;

/// `inappropriate_fallback` alert (RFC 7507 §2).
const ALERT_INAPPROPRIATE_FALLBACK: u8 = 86;

/// The last 8 bytes of a TLS 1.3 server's random when it negotiates TLS 1.2 (`DOWNGRD\x01`) or TLS 1.1 and
/// below (`DOWNGRD\x00`), RFC 8446 §4.1.3.
const DOWNGRADE_SENTINELS: [[u8; 8]; 2] = [*b"DOWNGRD\x01", *b"DOWNGRD\x00"];

/// How the server answered a fallback hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackScsv {
    /// It aborted with `inappropriate_fallback`: downgrade protection works.
    Supported,
    /// It accepted the lower version despite the signal.
    NotSupported {
        /// Its `ServerHello` random ends with a TLS 1.3 downgrade sentinel (RFC 8446 §4.1.3), so clients
        /// supporting TLS 1.3 still detect the downgrade.
        downgrade_sentinel: bool,
    },
}

/// Offers `version` (supported by the server, but below its highest version) with `TLS_FALLBACK_SCSV`.
///
/// # Errors
///
/// The reason when the server accepted none of the hellos, answered with another version, another alert or
/// something unexpected, or could not be reached; TLS 1.3 and `SSLv2` without connecting (no fallback hello
/// exists for them).
///
/// Connections: 1 (one per suite chunk until answered).
pub async fn probe_fallback_scsv<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<FallbackScsv, String> {
    let mut last = None;
    for hello in fallback_hellos(version, options.sni.as_deref()) {
        let answer = exchange(connector, &hello, options.timeout).await?;
        match &answer {
            Answer::Response(ServerResponse::Alert(alert))
                if alert.description == ALERT_INAPPROPRIATE_FALLBACK =>
            {
                return Ok(FallbackScsv::Supported);
            }
            Answer::Response(ServerResponse::ServerHello(hello))
                if hello.selected_version() == version.id() =>
            {
                return Ok(FallbackScsv::NotSupported { downgrade_sentinel: has_downgrade_sentinel(hello) });
            }
            _ => {}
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
        None => format!("{version} has no fallback hello"),
    })
}

fn has_downgrade_sentinel(hello: &ServerHello) -> bool {
    DOWNGRADE_SENTINELS.iter().any(|sentinel| hello.random[24..] == *sentinel)
}

/// The version probe's hellos for `version` with `TLS_FALLBACK_SCSV` as the last suite of every chunk (one
/// suite less per chunk, so a hello stays within [`MAX_SUITES_PER_HELLO`]); none for TLS 1.3 and `SSLv2`.
fn fallback_hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    if matches!(version, ProtocolVersion::Tls13 | ProtocolVersion::Ssl2) {
        return Vec::new();
    }
    let curves = elliptic_curves();
    legacy_suites()
        .chunks(MAX_SUITES_PER_HELLO - 1)
        .map(|chunk| {
            let suites: Vec<u16> = chunk.iter().copied().chain([FALLBACK_SCSV]).collect();
            legacy_hello(version, &suites, &curves, &SIGNATURE_SCHEMES, sni)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::test_support::{Reply, Scripted, alert, legacy_server_hello, sent_suites};

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    async fn probe(server: &Scripted) -> Result<FallbackScsv, String> {
        probe_fallback_scsv(server, ProtocolVersion::Tls12, &options()).await
    }

    /// A TLS 1.2 `ServerHello` whose random ends with `tail`.
    fn server_hello_ending_with(tail: [u8; 8]) -> Vec<u8> {
        let mut bytes = legacy_server_hello(0x0303, 0xc02f, 0, &[]);
        // record header (5), handshake header (4), version (2), random (32)
        bytes[35..43].copy_from_slice(&tail);
        bytes
    }

    // Hello construction.

    #[test]
    fn hellos_end_with_the_scsv_and_stay_within_the_suite_limit() {
        for version in
            [ProtocolVersion::Ssl3, ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12]
        {
            let hellos = fallback_hellos(version, Some("example.com"));
            assert_eq!(hellos.len(), legacy_suites().len().div_ceil(MAX_SUITES_PER_HELLO - 1));
            for hello in &hellos {
                assert_eq!(hello.version, version.id());
                assert_eq!(hello.cipher_suites.last(), Some(&FALLBACK_SCSV));
                assert!(hello.cipher_suites.len() <= MAX_SUITES_PER_HELLO);
            }
            let offered: Vec<u16> =
                hellos.iter().flat_map(|h| h.cipher_suites.clone()).filter(|&s| s != FALLBACK_SCSV).collect();
            assert_eq!(offered, legacy_suites(), "{version}");
        }
    }

    #[test]
    fn no_hello_is_between_256_and_511_bytes() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            for hello in fallback_hellos(version, Some("example.com")) {
                let len = hello.handshake_message().unwrap().len();
                assert!(!(256..512).contains(&len), "{version}: {len}");
            }
        }
    }

    // Scripted servers.

    #[tokio::test]
    async fn inappropriate_fallback_is_supported() {
        let server = Scripted::new(vec![Reply::Bytes(alert(86))]);
        assert_eq!(probe(&server).await, Ok(FallbackScsv::Supported));
        assert_eq!(server.connections(), 1);
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_suites(&hello).last(), Some(&FALLBACK_SCSV));
    }

    #[tokio::test]
    async fn accepted_fallback_is_not_supported() {
        let server = Scripted::new(vec![Reply::Bytes(legacy_server_hello(0x0303, 0xc02f, 0, &[]))]);
        assert_eq!(probe(&server).await, Ok(FallbackScsv::NotSupported { downgrade_sentinel: false }));
    }

    #[tokio::test]
    async fn downgrade_sentinels_are_recognized() {
        for tail in [*b"DOWNGRD\x01", *b"DOWNGRD\x00"] {
            let server = Scripted::new(vec![Reply::Bytes(server_hello_ending_with(tail))]);
            assert_eq!(probe(&server).await, Ok(FallbackScsv::NotSupported { downgrade_sentinel: true }));
        }
        let server = Scripted::new(vec![Reply::Bytes(server_hello_ending_with(*b"DOWNGRD\x02"))]);
        assert_eq!(probe(&server).await, Ok(FallbackScsv::NotSupported { downgrade_sentinel: false }));
    }

    #[tokio::test]
    async fn handshake_failure_tries_the_next_suite_chunk() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40)), Reply::Bytes(alert(86))]);
        assert_eq!(probe(&server).await, Ok(FallbackScsv::Supported));
        assert_eq!(server.connections(), 2);
    }

    #[tokio::test]
    async fn no_hello_accepted_is_an_error() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        assert_eq!(
            probe(&server).await,
            Err("server accepted none of the hellos (fatal alert handshake_failure (40))".into())
        );
        assert_eq!(server.connections(), fallback_hellos(ProtocolVersion::Tls12, None).len());
    }

    #[tokio::test]
    async fn other_answers_are_errors() {
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        assert_eq!(probe(&server).await, Err("fatal alert protocol_version (70)".into()));
        let server = Scripted::new(vec![Reply::Bytes(legacy_server_hello(0x0303, 0xc02f, 0, &[]))]);
        let result = probe_fallback_scsv(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result, Err("server answered with TLSv1.2".into()));
    }

    #[tokio::test]
    async fn tls13_and_ssl2_are_not_probed() {
        let server = Scripted::new(vec![Reply::Bytes(alert(86))]);
        for version in [ProtocolVersion::Tls13, ProtocolVersion::Ssl2] {
            let result = probe_fallback_scsv(&server, version, &options()).await;
            assert_eq!(result, Err(format!("{version} has no fallback hello")));
        }
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn connect_failure_is_an_error() {
        let refuse = || {
            std::future::ready(Err::<tokio::io::DuplexStream, _>(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )))
        };
        let result = probe_fallback_scsv(&refuse, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, Err("connection refused".into()));
    }

    // rustls: no `TLS_FALLBACK_SCSV`, but the TLS 1.3 downgrade sentinel when it also speaks TLS 1.3.

    #[tokio::test]
    async fn rustls_sets_the_downgrade_sentinel_only_with_tls13_enabled() {
        for (versions, sentinel) in [
            (&[&rustls::version::TLS13, &rustls::version::TLS12][..], true),
            (&[&rustls::version::TLS12][..], false),
        ] {
            let config =
                tls_check_testkit::server_config(tls_check_testkit::self_signed(&["example.com"]), versions);
            let connector = move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0));
            let result = probe_fallback_scsv(&connector, ProtocolVersion::Tls12, &options()).await;
            assert_eq!(result, Ok(FallbackScsv::NotSupported { downgrade_sentinel: sentinel }));
        }
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_fallback_scsv(&connector, ProtocolVersion::Tls12, &options).await;
        assert_eq!(result, Ok(FallbackScsv::Supported));
    }
}

//! Secure renegotiation (RFC 5746) and TLS compression detection for one protocol version (`SSLv3` … TLS 1.2).
//!
//! One hello (one per suite chunk until the server accepts one, as in [`crate::probe_version`]) offers
//! `DEFLATE` before `null` compression and signals secure renegotiation: the empty `renegotiation_info`
//! extension, with `SSLv3` (no extensions) the `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` suite. The `ServerHello`
//! tells both: a server supporting secure renegotiation answers with an empty `renegotiation_info`, a
//! server compressing (CRIME) selects `DEFLATE`. Whether the server allows client-initiated renegotiation at
//! all is not tested (that needs a completed handshake). TLS 1.3 has neither renegotiation nor compression.

use tls_check_model::registry::ProtocolVersion;

use crate::versions::{Answer, exchange, hellos, judge, no_common_suite};
use crate::{ClientHello, Connect, ProbeOptions, ServerHello, ServerResponse, VersionSupport};

/// `null` compression (RFC 5246 §7.4.1.2).
pub const COMPRESSION_NULL: u8 = 0;
/// `DEFLATE` compression (RFC 3749), the one CRIME exploits.
pub const COMPRESSION_DEFLATE: u8 = 1;

/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 §3.3), signals secure renegotiation without extensions.
const RENEGOTIATION_SCSV: u16 = 0x00ff;

/// What the server's `ServerHello` says about renegotiation and compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenegotiationCompression {
    /// The server answered with an (empty) `renegotiation_info` extension (RFC 5746); `false` = it does not
    /// support secure renegotiation, so renegotiation (if allowed at all) is insecure.
    pub secure_renegotiation: bool,
    /// The compression method it selected while `DEFLATE` and `null` were offered: [`COMPRESSION_NULL`],
    /// [`COMPRESSION_DEFLATE`] or another (non-standard) value.
    pub compression_method: u8,
}

/// Probes secure renegotiation and compression with `version` (which the server should support, see
/// [`crate::probe_version`]).
///
/// # Errors
///
/// The reason when the server accepted none of the hellos, answered with another version or something
/// unexpected, sent a non-empty `renegotiation_info`, or could not be reached; TLS 1.3 (and `SSLv2`) without
/// connecting.
///
/// Connections: 1 (one per suite chunk until accepted).
pub async fn probe_renegotiation_compression<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<RenegotiationCompression, String> {
    match version {
        ProtocolVersion::Tls13 => return Err(format!("{version} has neither renegotiation nor compression")),
        ProtocolVersion::Ssl2 => return Err(format!("{version} cannot be probed")),
        _ => {}
    }
    let mut last = None;
    for hello in probe_hellos(version, options.sni.as_deref()) {
        let answer = exchange(connector, &hello, options.timeout).await?;
        if let Answer::Response(ServerResponse::ServerHello(server_hello)) = &answer
            && server_hello.selected_version() == version.id()
        {
            return evaluate(server_hello);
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
        None => format!("{version} cannot be probed"),
    })
}

fn evaluate(hello: &ServerHello) -> Result<RenegotiationCompression, String> {
    let secure_renegotiation = match hello.renegotiation_info() {
        None => false,
        Some([]) => true,
        Some(_) => return Err("server sent a non-empty renegotiation_info in an initial handshake".into()),
    };
    Ok(RenegotiationCompression { secure_renegotiation, compression_method: hello.compression_method })
}

/// The version probe's hellos for `version`, offering `DEFLATE` and signalling secure renegotiation.
fn probe_hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    hellos(version, sni)
        .into_iter()
        .map(|mut hello| {
            hello.compression_methods = vec![COMPRESSION_DEFLATE, COMPRESSION_NULL];
            if version == ProtocolVersion::Ssl3 {
                hello.cipher_suites.push(RENEGOTIATION_SCSV);
            }
            hello
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, legacy_server_hello, sent_compression_methods, sent_extension, sent_suites,
    };
    use crate::{Extension, MAX_SUITES_PER_HELLO};

    const RENEGOTIATION_INFO: u16 = 0xff01;

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    fn answering(compression: u8, extensions: &'static [(u16, &'static [u8])]) -> Scripted {
        Scripted::new(vec![Reply::Bytes(legacy_server_hello(0x0303, 0xc02f, compression, extensions))])
    }

    async fn probe(server: &Scripted) -> Result<RenegotiationCompression, String> {
        probe_renegotiation_compression(server, ProtocolVersion::Tls12, &options()).await
    }

    // Hello construction.

    #[test]
    fn tls_hellos_offer_deflate_and_renegotiation_info() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            let probing = probe_hellos(version, Some("example.com"));
            assert_eq!(probing.len(), hellos(version, None).len());
            for hello in &probing {
                assert_eq!(hello.version, version.id());
                assert_eq!(hello.compression_methods, [COMPRESSION_DEFLATE, COMPRESSION_NULL]);
                assert!(hello.extensions.contains(&Extension::RenegotiationInfo(Vec::new())));
                assert!(!hello.cipher_suites.contains(&RENEGOTIATION_SCSV));
            }
        }
    }

    #[test]
    fn ssl3_hellos_signal_with_the_scsv() {
        for hello in probe_hellos(ProtocolVersion::Ssl3, Some("example.com")) {
            assert_eq!(hello.extensions, []);
            assert_eq!(hello.compression_methods, [COMPRESSION_DEFLATE, COMPRESSION_NULL]);
            assert_eq!(hello.cipher_suites.last(), Some(&RENEGOTIATION_SCSV));
        }
    }

    #[test]
    fn no_hello_is_between_256_and_511_bytes() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            for hello in probe_hellos(version, Some("example.com")) {
                let len = hello.handshake_message().unwrap().len();
                assert!(!(256..512).contains(&len), "{version}: {len}");
            }
        }
    }

    // Scripted servers.

    #[tokio::test]
    async fn secure_renegotiation_without_compression() {
        let server = answering(0, &[(RENEGOTIATION_INFO, &[0])]);
        assert_eq!(
            probe(&server).await,
            Ok(RenegotiationCompression { secure_renegotiation: true, compression_method: 0 })
        );
        assert_eq!(server.connections(), 1);
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_compression_methods(&hello), [1, 0]);
        assert_eq!(sent_extension(&hello, RENEGOTIATION_INFO), Some(vec![0]));
    }

    #[tokio::test]
    async fn no_renegotiation_info_is_insecure_renegotiation() {
        let server = answering(0, &[]);
        assert_eq!(
            probe(&server).await,
            Ok(RenegotiationCompression { secure_renegotiation: false, compression_method: 0 })
        );
    }

    #[tokio::test]
    async fn deflate_selected() {
        let server = answering(COMPRESSION_DEFLATE, &[(RENEGOTIATION_INFO, &[0])]);
        assert_eq!(
            probe(&server).await,
            Ok(RenegotiationCompression { secure_renegotiation: true, compression_method: 1 })
        );
    }

    #[tokio::test]
    async fn non_empty_renegotiation_info_in_an_initial_handshake_is_an_error() {
        let server = answering(0, &[(RENEGOTIATION_INFO, &[2, 0xaa, 0xbb])]);
        assert_eq!(
            probe(&server).await,
            Err("server sent a non-empty renegotiation_info in an initial handshake".into())
        );
    }

    #[tokio::test]
    async fn ssl3_server_hello_without_extensions() {
        let server = Scripted::new(vec![Reply::Bytes(legacy_server_hello(0x0300, 0x000a, 0, &[]))]);
        let result = probe_renegotiation_compression(&server, ProtocolVersion::Ssl3, &options()).await;
        assert_eq!(
            result,
            Ok(RenegotiationCompression { secure_renegotiation: false, compression_method: 0 })
        );
        let hello = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(sent_suites(&hello).last(), Some(&RENEGOTIATION_SCSV));
    }

    #[tokio::test]
    async fn handshake_failure_tries_the_next_suite_chunk() {
        let server = Scripted::new(vec![
            Reply::Bytes(alert(40)),
            Reply::Bytes(legacy_server_hello(0x0303, 0x0013, 0, &[(RENEGOTIATION_INFO, &[0])])),
        ]);
        assert!(probe(&server).await.unwrap().secure_renegotiation);
        let offered = server.offered();
        assert_eq!(offered.len(), 2);
        assert!(offered[0].len() == MAX_SUITES_PER_HELLO && offered[0] != offered[1]);
    }

    #[tokio::test]
    async fn no_hello_accepted_is_an_error() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        assert_eq!(
            probe(&server).await,
            Err("server accepted none of the hellos (fatal alert handshake_failure (40))".into())
        );
        assert_eq!(server.connections(), hellos(ProtocolVersion::Tls12, None).len());
    }

    #[tokio::test]
    async fn other_answers_are_errors() {
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        assert_eq!(probe(&server).await, Err("fatal alert protocol_version (70)".into()));
        assert_eq!(server.connections(), 1);
        let server = answering(0, &[]);
        let result = probe_renegotiation_compression(&server, ProtocolVersion::Tls11, &options()).await;
        assert_eq!(result, Err("server answered with TLSv1.2".into()));
    }

    #[tokio::test]
    async fn tls13_and_ssl2_are_not_probed() {
        let server = answering(0, &[]);
        let result = probe_renegotiation_compression(&server, ProtocolVersion::Tls13, &options()).await;
        assert_eq!(result, Err("TLSv1.3 has neither renegotiation nor compression".into()));
        let result = probe_renegotiation_compression(&server, ProtocolVersion::Ssl2, &options()).await;
        assert_eq!(result, Err("SSLv2 cannot be probed".into()));
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn connect_failure_is_an_error() {
        let refuse = || {
            std::future::ready(Err::<tokio::io::DuplexStream, _>(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )))
        };
        let result = probe_renegotiation_compression(&refuse, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result, Err("connection refused".into()));
    }

    // rustls (secure renegotiation indication, never compresses).

    #[tokio::test]
    async fn rustls_tls12() {
        let config = tls_check_testkit::server_config(
            tls_check_testkit::self_signed(&["example.com"]),
            &[&rustls::version::TLS12],
        );
        let connector = move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0));
        let result = probe_renegotiation_compression(&connector, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(
            result,
            Ok(RenegotiationCompression { secure_renegotiation: true, compression_method: 0 })
        );
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_renegotiation_compression(&connector, ProtocolVersion::Tls12, &options).await;
        assert_eq!(
            result,
            Ok(RenegotiationCompression { secure_renegotiation: true, compression_method: 0 })
        );
    }
}

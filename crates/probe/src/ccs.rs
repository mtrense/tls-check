//! CCS injection (CVE-2014-0224): whether the server accepts a `ChangeCipherSpec` before the key exchange.
//!
//! One hello (one per suite chunk until the server answers, as in [`crate::probe_version`]) offers a TLS
//! ≤ 1.2 version; the server's flight is read up to `ServerHelloDone`. Then two `ChangeCipherSpec` records
//! follow right away, before any `ClientKeyExchange` (as `testssl.sh` does). A patched server refuses the
//! first one (`unexpected_message`); a vulnerable OpenSSL (before 0.9.8za, 1.0.0m, 1.0.1h) accepts it and
//! switches to keys derived from an empty master secret, so the second record fails to decrypt
//! (`bad_record_mac` or `decryption_failed`).
//!
//! Non-destructive: no handshake is completed and nothing is decrypted.

use tls_check_model::registry::ProtocolVersion;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::robot::{Reaction, closed, read_reaction};
use crate::versions::{AcceptedFlight, accepted_flight, hellos};
use crate::{ClientHello, Connect, ProbeOptions};

/// How the server reacted to the early `ChangeCipherSpec` records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcsInjection {
    /// It accepted the first and failed to decrypt the second record.
    pub vulnerable: bool,
    /// Its reaction, e.g. `fatal alert unexpected_message (10)` or `connection closed`.
    pub reaction: String,
}

/// Tests `version` (TLS 1.0 … 1.2, supported by the server) for CCS injection.
///
/// # Errors
///
/// The reason when the server accepted none of the hellos, answered with another version, another alert,
/// an unexpected record or something malformed, or could not be reached; `SSLv2`, `SSLv3` and TLS 1.3
/// without connecting.
///
/// Connections: 1 (one per suite chunk until answered).
pub async fn probe_ccs_injection<C: Connect>(
    connector: &C,
    version: ProtocolVersion,
    options: &ProbeOptions,
) -> Result<CcsInjection, String> {
    let hellos = ccs_hellos(version, options.sni.as_deref());
    let no_hellos = || format!("{version} has no CCS injection hello");
    let AcceptedFlight { mut stream, received, server_hello } =
        accepted_flight(connector, version, hellos, options, no_hellos).await?;
    let records = [ccs(server_hello.version), ccs(server_hello.version)].concat();
    let reaction = tokio::time::timeout(options.timeout, async {
        if let Err(error) = write(&mut stream, &records).await {
            return Ok(closed(&error));
        }
        read_reaction(&mut stream, received).await
    })
    .await
    .unwrap_or(Ok(Reaction::Timeout))
    .map_err(|e| e.to_string())?;
    match reaction {
        Reaction::Alert(alert) => Ok(CcsInjection {
            vulnerable: matches!(alert.description, ALERT_BAD_RECORD_MAC | ALERT_DECRYPTION_FAILED),
            reaction: alert.to_string(),
        }),
        Reaction::Closed | Reaction::Reset | Reaction::Timeout => {
            Ok(CcsInjection { vulnerable: false, reaction: reaction.to_string() })
        }
        Reaction::Record(kind) => Err(format!("unexpected record of type {kind}")),
    }
}

const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT_BAD_RECORD_MAC: u8 = 20;
const ALERT_DECRYPTION_FAILED: u8 = 21;

/// A `ChangeCipherSpec` record of `record_version` (the negotiated version).
fn ccs(record_version: u16) -> Vec<u8> {
    [&[CONTENT_TYPE_CHANGE_CIPHER_SPEC][..], &record_version.to_be_bytes(), &[0, 1, 1]].concat()
}

async fn write<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// The version probe's hellos for `version`; none for `SSLv2`, `SSLv3` and TLS 1.3.
fn ccs_hellos(version: ProtocolVersion, sni: Option<&str>) -> Vec<ClientHello> {
    if matches!(version, ProtocolVersion::Ssl2 | ProtocolVersion::Ssl3 | ProtocolVersion::Tls13) {
        return Vec::new();
    }
    hellos(version, sni)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::test_support::{
        Reply, Scripted, alert, handshake_message, hello_done_flight, legacy_server_hello, record,
        sent_suites, tls12_certificate,
    };

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("example.com".into()), timeout: Duration::from_secs(5) }
    }

    async fn probe(server: &Scripted) -> Result<CcsInjection, String> {
        probe_ccs_injection(server, ProtocolVersion::Tls12, &options()).await
    }

    fn flight() -> Vec<u8> {
        hello_done_flight(0x0303, 0xc02f, &[])
    }

    fn ccs(record_version: u16) -> Vec<u8> {
        let mut bytes = record(20, &[1]);
        bytes[1..3].copy_from_slice(&record_version.to_be_bytes());
        assert_eq!(bytes, super::ccs(record_version));
        bytes
    }

    fn result(vulnerable: bool, reaction: &str) -> CcsInjection {
        CcsInjection { vulnerable, reaction: reaction.into() }
    }

    #[test]
    fn hellos_are_the_version_probes() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls11, ProtocolVersion::Tls12] {
            assert_eq!(ccs_hellos(version, Some("example.com")), hellos(version, Some("example.com")));
        }
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            assert_eq!(ccs_hellos(version, None), [], "{version}");
        }
    }

    #[tokio::test]
    async fn bad_record_mac_after_the_second_ccs_is_vulnerable() {
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(flight()),
            Reply::Bytes(Vec::new()),
            Reply::Bytes(alert(20)),
        ])]);
        assert_eq!(probe(&server).await, Ok(result(true, "fatal alert bad_record_mac (20)")));
        assert_eq!(server.connections(), 1);
        assert_eq!(*server.followups.lock().unwrap(), [ccs(0x0303), ccs(0x0303)]);
    }

    #[tokio::test]
    async fn decryption_failed_is_vulnerable() {
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(flight()),
            Reply::Bytes(Vec::new()),
            Reply::Bytes(alert(21)),
        ])]);
        assert_eq!(probe(&server).await, Ok(result(true, "fatal alert decryption_failed (21)")));
    }

    #[tokio::test]
    async fn unexpected_message_is_not_vulnerable() {
        let server =
            Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(alert(10))])]);
        assert_eq!(probe(&server).await, Ok(result(false, "fatal alert unexpected_message (10)")));
        assert_eq!(server.followups.lock().unwrap()[0], ccs(0x0303));
    }

    #[tokio::test]
    async fn other_alerts_and_closing_are_not_vulnerable() {
        let server =
            Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(alert(40))])]);
        assert_eq!(probe(&server).await, Ok(result(false, "fatal alert handshake_failure (40)")));
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Close])]);
        assert_eq!(probe(&server).await, Ok(result(false, "connection closed")));
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_is_not_vulnerable() {
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Hang])]);
        assert_eq!(probe(&server).await, Ok(result(false, "no answer (timeout)")));
    }

    #[tokio::test]
    async fn records_carry_the_negotiated_version() {
        let flight = hello_done_flight(0x0301, 0xc013, &[]);
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight), Reply::Bytes(alert(10))])]);
        let result = probe_ccs_injection(&server, ProtocolVersion::Tls10, &options()).await;
        assert_eq!(result.map(|r| r.vulnerable), Ok(false));
        assert_eq!(server.followups.lock().unwrap()[0], ccs(0x0301));
    }

    #[tokio::test]
    async fn the_whole_flight_is_read_before_the_records() {
        let hello = legacy_server_hello(0x0303, 0xc02f, 0, &[]);
        let rest = [
            handshake_message(11, &tls12_certificate(&[b"certificate"])),
            handshake_message(12, &[3, 0, 0x1d, 1, 4]),
            handshake_message(14, &[]),
        ]
        .concat();
        let (first, second) = rest.split_at(10);
        let flight = [hello, record(22, first), record(22, second)].concat();
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(flight),
            Reply::Bytes(Vec::new()),
            Reply::Bytes(alert(20)),
        ])]);
        assert_eq!(probe(&server).await.map(|r| r.vulnerable), Ok(true));
    }

    #[tokio::test]
    async fn another_record_is_an_error() {
        let server =
            Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(ccs(0x0303))])]);
        assert_eq!(probe(&server).await, Err("unexpected record of type 20".into()));
    }

    #[tokio::test]
    async fn handshake_failure_tries_the_next_suite_chunk() {
        let server = Scripted::new(vec![
            Reply::Bytes(alert(40)),
            Reply::Dialog(vec![Reply::Bytes(flight()), Reply::Bytes(alert(10))]),
        ]);
        assert_eq!(probe(&server).await.map(|r| r.vulnerable), Ok(false));
        assert_eq!(server.connections(), 2);
        let offered = server.offered();
        assert_eq!(offered[1], sent_suites(&ccs_hellos(ProtocolVersion::Tls12, None)[1].encode().unwrap()));
    }

    #[tokio::test]
    async fn other_answers_are_errors() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        assert_eq!(
            probe(&server).await,
            Err("server accepted none of the hellos (fatal alert handshake_failure (40))".into())
        );
        let server = Scripted::new(vec![Reply::Bytes(alert(70))]);
        assert_eq!(probe(&server).await, Err("fatal alert protocol_version (70)".into()));
    }

    #[tokio::test]
    async fn ssl2_ssl3_and_tls13_are_not_probed() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40))]);
        for version in [ProtocolVersion::Ssl2, ProtocolVersion::Ssl3, ProtocolVersion::Tls13] {
            let result = probe_ccs_injection(&server, version, &options()).await;
            assert_eq!(result, Err(format!("{version} has no CCS injection hello")));
        }
        assert_eq!(server.connections(), 0);
    }

    // rustls refuses an early ChangeCipherSpec.

    #[tokio::test]
    async fn rustls_is_not_vulnerable() {
        let config = tls_check_testkit::server_config(
            tls_check_testkit::self_signed(&["example.com"]),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        );
        let connector = move || std::future::ready(Ok(tls_check_testkit::serve(Arc::clone(&config)).0));
        let result = probe_ccs_injection(&connector, ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.as_ref().map(|r| r.vulnerable), Ok(false), "{result:?}");
    }

    // Live hosts (`just test-live`).

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_modern_server() {
        let connector = || tokio::net::TcpStream::connect(("www.google.com", 443));
        let options = ProbeOptions { sni: Some("www.google.com".into()), timeout: Duration::from_secs(10) };
        let result = probe_ccs_injection(&connector, ProtocolVersion::Tls12, &options).await;
        assert_eq!(result.map(|r| r.vulnerable), Ok(false));
    }
}

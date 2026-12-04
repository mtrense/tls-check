//! Orchestration of quick/full/online runs, multi-IP handling, cross-cutting findings and grading.
//!
//! Currently only the quick run (resolve → connect → handshake → report) exists, see [`quick`].

use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use time::OffsetDateTime;
use tls_check_cert as cert;
pub use tls_check_cert::ExpiryThresholds;
use tls_check_model::{CodePoint, Connection, Handshake, Report, Target};
use tls_check_net::{
    self as net, ConnectError, Connected, DnsError, HandshakeError, Lookup, Negotiated, SystemResolver,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Settings of a check run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Per connection attempt and for the whole handshake (DNS not yet covered, see `PLAN.md` M4).
    pub timeout: Duration,
    /// `--warn-days` / `--crit-days`.
    pub expiry: ExpiryThresholds,
}

/// The check could not be performed (exit code 3).
#[derive(Debug)]
pub enum CheckError {
    /// The async runtime could not be started.
    Runtime(io::Error),
    Dns(DnsError),
    Connect(ConnectError),
    Handshake(HandshakeError),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Runtime(e) => write!(f, "cannot start the async runtime: {e}"),
            CheckError::Dns(e) => e.fmt(f),
            CheckError::Connect(e) => e.fmt(f),
            CheckError::Handshake(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CheckError {}

impl From<DnsError> for CheckError {
    fn from(e: DnsError) -> Self {
        CheckError::Dns(e)
    }
}

impl From<ConnectError> for CheckError {
    fn from(e: ConnectError) -> Self {
        CheckError::Connect(e)
    }
}

impl From<HandshakeError> for CheckError {
    fn from(e: HandshakeError) -> Self {
        CheckError::Handshake(e)
    }
}

/// Runs [`quick`] on a fresh single-threaded runtime; for synchronous callers such as the CLI.
///
/// # Errors
///
/// See [`quick`]; additionally [`CheckError::Runtime`].
pub fn quick_blocking(target: &Target, options: &Options) -> Result<Report, CheckError> {
    let runtime =
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(CheckError::Runtime)?;
    runtime.block_on(quick(target, options))
}

/// Quick run: resolve the host, connect to the first reachable address, perform one handshake.
///
/// # Errors
///
/// [`CheckError`] if resolution, connection or handshake fails.
pub async fn quick(target: &Target, options: &Options) -> Result<Report, CheckError> {
    let resolver = SystemResolver::new()?;
    quick_with(&resolver, &Tcp, target, options, OffsetDateTime::now_utc()).await
}

/// Opens the transport to the target; [`Tcp`] in production, fakes in tests.
trait Connector {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> impl Future<Output = Result<Connected<Self::Stream>, ConnectError>>;
}

struct Tcp;

impl Connector for Tcp {
    type Stream = TcpStream;

    fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> impl Future<Output = Result<Connected<TcpStream>, ConnectError>> {
        net::connect(addresses, port, timeout)
    }
}

async fn quick_with<C: Connector>(
    lookup: &impl Lookup,
    connector: &C,
    target: &Target,
    options: &Options,
    now: OffsetDateTime,
) -> Result<Report, CheckError> {
    let resolution = net::resolve(lookup, &target.host).await?;
    let connected = connector.connect(&resolution.addresses, target.port, options.timeout).await?;
    let connection_findings = connected.findings();
    let connection = Connection {
        addresses: resolution.addresses.clone(),
        peer: connected.peer,
        connect_time: connected.connect_time,
    };
    let handshaken = net::handshake(connected.stream, &target.host, options.timeout).await?;
    // The connection is not used any further; dropping it closes the socket.
    let negotiated = handshaken.negotiated;
    let chain = cert::parse_chain(&handshaken.chain);
    let hostname_finding = chain.leaf().and_then(|leaf| cert::check_hostname(&target.host, leaf));
    let expiry_finding = chain.leaf().and_then(|leaf| cert::check_expiry(leaf, options.expiry, now));
    let strength_findings = cert::check_strength(&chain);
    let structure_findings = cert::check_structure(&handshaken.chain);

    let mut report = Report::new(target.clone());
    report.findings.extend(resolution.findings());
    report.findings.extend(connection_findings);
    report.findings.extend(negotiated.findings());
    report.findings.extend(chain.findings);
    report.findings.extend(hostname_finding);
    report.findings.extend(expiry_finding);
    report.findings.extend(strength_findings);
    report.findings.extend(structure_findings);
    report.connection = Some(connection);
    report.handshake = Some(handshake_summary(&negotiated));
    report.chain = chain.certificates;
    Ok(report)
}

fn handshake_summary(negotiated: &Negotiated) -> Handshake {
    Handshake {
        version: CodePoint::new(u16::from(negotiated.version), negotiated.version_name()),
        cipher_suite: CodePoint::new(u16::from(negotiated.cipher_suite), negotiated.cipher_suite_name()),
        key_exchange_group: negotiated
            .group
            .zip(negotiated.group_name())
            .map(|(group, name)| CodePoint::new(u16::from(group), name)),
        alpn: negotiated.alpn_name(),
        ocsp_stapled: negotiated.ocsp_response.is_some(),
        // Counted from the certificate / stapled OCSP response in M2/M6.
        sct_count: None,
        handshake_time: negotiated.handshake_time,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Mutex;

    use rustls::NamedGroup;
    use rustls::version::{TLS12, TLS13};
    use tls_check_model::{AltName, Severity};
    use tls_check_net::{AttemptError, FailedAttempt, LookupError};
    use tls_check_testkit as testkit;
    use tokio::io::DuplexStream;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn options() -> Options {
        Options { timeout: TIMEOUT, expiry: ExpiryThresholds::default() }
    }

    /// Inside the validity of the `rcgen` default certificates (1975 to 4096).
    fn now() -> OffsetDateTime {
        time::macros::datetime!(2026-12-04 12:00 UTC)
    }

    struct FakeDns {
        v4: Result<Vec<Ipv4Addr>, LookupError>,
        v6: Result<Vec<Ipv6Addr>, LookupError>,
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookup for FakeDns {
        async fn ipv4(&self, _name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            self.v4.clone()
        }
        async fn ipv6(&self, _name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            self.v6.clone()
        }
    }

    fn dns_v4(addr: &str) -> FakeDns {
        FakeDns { v4: Ok(vec![addr.parse().unwrap()]), v6: Err(LookupError::NoRecords) }
    }

    /// Hands out one prepared connection result and records what it was asked for.
    struct FakeConnector {
        result: Mutex<Option<Result<Connected<DuplexStream>, ConnectError>>>,
        asked: Mutex<Option<(Vec<IpAddr>, u16, Duration)>>,
    }

    impl FakeConnector {
        fn new(result: Result<Connected<DuplexStream>, ConnectError>) -> Self {
            FakeConnector { result: Mutex::new(Some(result)), asked: Mutex::new(None) }
        }

        /// Connected to `peer` with `stream`, after failing on `failed`.
        fn connected(stream: DuplexStream, peer: &str, failed: &[&str]) -> Self {
            let failed_attempts = failed
                .iter()
                .map(|addr| FailedAttempt {
                    addr: addr.parse().unwrap(),
                    error: AttemptError::Timeout(TIMEOUT),
                })
                .collect();
            FakeConnector::new(Ok(Connected {
                stream,
                peer: peer.parse().unwrap(),
                connect_time: Duration::from_millis(7),
                failed_attempts,
            }))
        }

        fn asked(&self) -> (Vec<IpAddr>, u16, Duration) {
            self.asked.lock().unwrap().clone().unwrap()
        }
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Connector for FakeConnector {
        type Stream = DuplexStream;

        async fn connect(
            &self,
            addresses: &[IpAddr],
            port: u16,
            timeout: Duration,
        ) -> Result<Connected<DuplexStream>, ConnectError> {
            *self.asked.lock().unwrap() = Some((addresses.to_vec(), port, timeout));
            self.result.lock().unwrap().take().unwrap()
        }
    }

    fn ids(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[tokio::test]
    async fn clean_tls13_pq_handshake_has_no_findings() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::with_intermediate(&["example.com"]), &[&TLS13]));
        let dns = dns_v4("192.0.2.1");
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let target: Target = "example.com".parse().unwrap();

        let report = quick_with(&dns, &connector, &target, &options(), now()).await.unwrap();

        assert_eq!(connector.asked(), (vec!["192.0.2.1".parse().unwrap()], 443, TIMEOUT));
        assert_eq!(report.target, target);
        assert_eq!(
            report.connection,
            Some(Connection {
                addresses: vec!["192.0.2.1".parse().unwrap()],
                peer: "192.0.2.1:443".parse().unwrap(),
                connect_time: Duration::from_millis(7),
            })
        );
        let handshake = report.handshake.as_ref().unwrap();
        assert_eq!(handshake.version, CodePoint::new(0x0304, "TLSv1.3"));
        assert!(handshake.cipher_suite.name.starts_with("TLS_"), "{}", handshake.cipher_suite);
        assert_eq!(handshake.cipher_suite.id >> 8, 0x13, "{:#06x}", handshake.cipher_suite.id);
        assert_eq!(handshake.key_exchange_group, Some(CodePoint::new(0x11ec, "X25519MLKEM768")));
        assert_eq!(handshake.alpn, None);
        assert!(!handshake.ocsp_stapled);
        assert_eq!(handshake.sct_count, None);
        assert_eq!(report.findings, []);
        assert_eq!(report.worst_severity(), None);
        assert_eq!(report.chain.len(), 2);
        assert_eq!(report.chain[0].subject_alt_names, [AltName::Dns("example.com".into())]);
        assert_eq!(report.grade, None);
    }

    #[tokio::test]
    async fn chain_is_reported_in_the_order_sent() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::with_intermediate(&["example.com"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        let issuers: Vec<_> = report.chain.iter().map(|c| c.issuer.as_str()).collect();
        assert_eq!(issuers, ["CN=Test Intermediate", "CN=Test Root"]);
        assert_eq!(report.chain[1].subject, "CN=Test Intermediate");
    }

    #[tokio::test]
    async fn hostname_mismatch_is_critical() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::with_intermediate(&["other.example"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn expired_leaf_is_critical() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::expired(&["example.com"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(ids(&report), ["cert.expired"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn weak_key_is_critical_and_follows_the_expiry_findings() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::small_rsa_key(&["other.example"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch", "cert.weak_key"]);
        assert_eq!(report.findings[1].title, "Leaf certificate has a weak RSA key (1024 bit)");
        assert_eq!(report.chain[0].public_key.to_string(), "RSA (1024 bit)");
    }

    #[tokio::test]
    async fn expiry_thresholds_and_clock_are_applied_to_the_leaf() {
        // The intermediate sent along is not judged by the expiry rule.
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::with_intermediate(&["other.example"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        // rcgen's default validity ends 4096-01-01; warn 100 days before.
        let options =
            Options { expiry: ExpiryThresholds { warn_days: Some(100), crit_days: None }, ..options() };
        let now = time::macros::datetime!(4095-12-01 00:00 UTC);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options, now)
                .await
                .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch", "cert.expires_soon"]);
        assert_eq!(report.findings[1].severity, Severity::Warn);
        assert_eq!(report.findings[1].title, "Certificate expires in 31 days");
    }

    #[tokio::test]
    async fn ip_target_matches_ip_san() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::with_intermediate(&["192.0.2.1"]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.9"), &connector, &"192.0.2.1".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(report.findings, []);
    }

    #[tokio::test]
    async fn unparseable_leaf_is_not_hostname_checked() {
        let mut identity = testkit::with_intermediate(&["example.com"]);
        identity.chain[0] = rustls::pki_types::CertificateDer::from(b"junk".to_vec());
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        // The intermediate (now chain[0]) must not be mistaken for the leaf.
        assert_eq!(ids(&report), ["cert.unparseable"]);
    }

    #[tokio::test]
    async fn unparseable_certificate_is_a_finding() {
        let mut identity = testkit::with_intermediate(&["example.com"]);
        identity.chain.push(rustls::pki_types::CertificateDer::from(b"junk".to_vec()));
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(report.chain.len(), 2);
        assert_eq!(ids(&report), ["cert.unparseable"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn collects_findings_of_every_stage_in_order() {
        let mut identity = testkit::self_signed(&["example.com"]);
        identity.ocsp = Some(vec![0x30, 0x00]);
        let config = testkit::server_config_with_groups(identity, &[&TLS12], &[NamedGroup::X25519]);
        let (client, _server) = testkit::serve(config);
        let dns = FakeDns {
            v4: Ok(vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()]),
            v6: Err(LookupError::Failed("SERVFAIL".into())),
        };
        let connector = FakeConnector::connected(client, "192.0.2.2:8443", &["192.0.2.1:8443"]);
        let target: Target = "example.com:8443".parse().unwrap();

        let report = quick_with(&dns, &connector, &target, &options(), now()).await.unwrap();

        assert_eq!(
            ids(&report),
            ["dns.partial_failure", "tcp.unreachable_address", "kx.no_pq", "cert.self_signed"]
        );
        assert_eq!(report.chain.len(), 1);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
        assert_eq!(connector.asked().1, 8443);
        let connection = report.connection.as_ref().unwrap();
        assert_eq!(connection.addresses.len(), 2);
        assert_eq!(connection.peer, "192.0.2.2:8443".parse::<SocketAddr>().unwrap());
        let handshake = report.handshake.as_ref().unwrap();
        assert_eq!(handshake.version, CodePoint::new(0x0303, "TLSv1.2"));
        assert_eq!(handshake.key_exchange_group, Some(CodePoint::new(0x001d, "X25519")));
        assert!(handshake.ocsp_stapled);
    }

    #[tokio::test]
    async fn chain_structure_findings_follow_the_strength_findings() {
        let pki = testkit::Pki::new(&["example.com"]);
        let mut identity = pki.identity(&[&pki.leaf, &pki.root, &pki.intermediate]);
        identity.chain[0] = testkit::small_rsa_key(&["example.com"]).chain.swap_remove(0);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        // The small-key leaf comes from another test PKI without key identifiers in the leaf, so the
        // intermediate of the same name counts as its issuer.
        assert_eq!(ids(&report), ["cert.weak_key", "cert.chain_order", "cert.root_sent"]);
    }

    #[tokio::test]
    async fn sent_root_and_wrong_order_are_reported() {
        let pki = testkit::Pki::new(&["example.com"]);
        let identity = pki.identity(&[&pki.leaf, &pki.root, &pki.intermediate]);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(ids(&report), ["cert.chain_order", "cert.root_sent"]);
        assert_eq!(report.worst_severity(), Some(Severity::Warn));
    }

    #[tokio::test]
    async fn leaf_without_intermediate_is_left_to_trust_validation() {
        let pki = testkit::Pki::new(&["example.com"]);
        let (client, _server) = testkit::serve(testkit::server_config(pki.identity(&[&pki.leaf]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap();

        assert_eq!(report.findings, []);
    }

    #[tokio::test]
    async fn ip_target_is_not_resolved() {
        let (client, _server) =
            testkit::serve(testkit::server_config(testkit::self_signed(&["192.0.2.9"]), &[&TLS13]));
        let dns = FakeDns { v4: Err(LookupError::NxDomain), v6: Err(LookupError::NxDomain) };
        let connector = FakeConnector::connected(client, "192.0.2.9:443", &[]);

        let report =
            quick_with(&dns, &connector, &"192.0.2.9".parse().unwrap(), &options(), now()).await.unwrap();

        assert_eq!(report.connection.unwrap().addresses, ["192.0.2.9".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn dns_failure_aborts() {
        let dns = FakeDns { v4: Err(LookupError::NxDomain), v6: Err(LookupError::NxDomain) };
        let connector = FakeConnector::new(Err(ConnectError::NoAddresses));

        let err = quick_with(&dns, &connector, &"nope.example".parse().unwrap(), &options(), now())
            .await
            .unwrap_err();

        assert!(matches!(err, CheckError::Dns(DnsError::NxDomain { .. })), "{err:?}");
        assert_eq!(err.to_string(), "DNS: 'nope.example' does not exist (NXDOMAIN)");
        assert!(connector.asked.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn connect_failure_aborts() {
        let failed =
            FailedAttempt { addr: "192.0.2.1:443".parse().unwrap(), error: AttemptError::Timeout(TIMEOUT) };
        let connector = FakeConnector::new(Err(ConnectError::AllFailed(vec![failed])));

        let err =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap_err();

        assert!(matches!(err, CheckError::Connect(_)), "{err:?}");
        assert_eq!(err.to_string(), "connect: 192.0.2.1:443: timed out after 5s");
    }

    #[tokio::test]
    async fn handshake_failure_aborts() {
        let client = testkit::serve_bytes(b"220 smtp.example.com ESMTP\r\n");
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let err =
            quick_with(&dns_v4("192.0.2.1"), &connector, &"example.com".parse().unwrap(), &options(), now())
                .await
                .unwrap_err();

        assert!(matches!(err, CheckError::Handshake(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake:"), "{err}");
    }

    #[test]
    fn runtime_error_message() {
        let err = CheckError::Runtime(io::Error::other("boom"));
        assert_eq!(err.to_string(), "cannot start the async runtime: boom");
    }

    /// Serves one TLS handshake on a loopback port from a separate thread; returns the port.
    fn loopback_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = testkit::server_config(testkit::with_intermediate(&["127.0.0.1"]), &[&TLS13]);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await.unwrap();
                drop(tls);
            });
        });
        port
    }

    #[test]
    fn quick_blocking_over_loopback() {
        let port = loopback_server();
        let target: Target = format!("127.0.0.1:{port}").parse().unwrap();

        let report = quick_blocking(&target, &options()).unwrap();

        assert_eq!(report.connection.unwrap().peer, SocketAddr::from(([127, 0, 0, 1], port)));
        assert_eq!(report.handshake.unwrap().version.name, "TLSv1.3");
        assert_eq!(report.findings, []);
    }

    #[test]
    fn quick_blocking_reports_unreachable_target() {
        // Port 1 (tcpmux) is closed on any sane test machine.
        let err = quick_blocking(&"127.0.0.1:1".parse().unwrap(), &options()).unwrap_err();
        assert!(matches!(err, CheckError::Connect(ConnectError::AllFailed(_))), "{err:?}");
        assert!(err.to_string().starts_with("connect: 127.0.0.1:1: "), "{err}");
    }
}

//! Orchestration of quick/full/online runs, multi-IP handling, cross-cutting findings and grading.
//!
//! One entry point, [`quick`] (trust stores → resolve → connect → handshake → report, once or per address with
//! `--all-ips`); `--full` adds the raw-prober scan, HSTS and the grade to the same run.

mod aia;
mod caa;
mod consistency;
mod ct;
mod dane;
mod grade;
mod hsts;
mod limit;
mod lookups;
pub mod progress;
mod revocation;
mod risks;
mod scan;
mod signature;

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::future::{OptionFuture, join_all};
use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use tls_check_cert as cert;
use tls_check_cert::TrustStores;
pub use tls_check_cert::{ExpiryThresholds, TrustStoreError};
use tls_check_model::{
    CheckedEndpoint, ClientAuthRequest, CodePoint, Endpoint, ErrorInfo, ErrorKind, FailedEndpoint, Finding,
    FindingId, Handshake, Host, Hsts, Report, Scan, Severity, StartTls, Target,
};
use tls_check_net::{
    self as net, ClientIdentity, ConnectError, Connected, DnsError, HandshakeError, Lookup, Negotiated,
    Resolution, StartTlsError, SystemResolver,
};
pub use tls_check_net::{ClientCertFiles, ClientIdentityError, Family, Policy};
use tls_check_online::{AiaClient, CrlClient, LogList, LogListClient, OcspClient};
use tls_check_probe::ProbeOptions;

pub use crate::progress::ProgressSink;
use crate::progress::{Phase, Reporter};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Settings of a check run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--timeout`: per DNS query (A and AAAA run concurrently), per connection attempt and for the whole
    /// handshake; for the raw probe handshakes per step (connection attempt, STARTTLS dialog, answer to each
    /// hello), so a probe connection takes at most three times this.
    pub timeout: Duration,
    /// `--warn-days` / `--crit-days`.
    pub expiry: ExpiryThresholds,
    /// `--ca-file`: validate against these roots only, instead of the system store and the Mozilla roots.
    pub ca_file: Option<PathBuf>,
    /// `--sni` / `--no-sni`.
    pub sni: Sni,
    /// `--ip`: connect to this address instead of resolving the target; the target's hostname (or `--sni`)
    /// is still used for SNI and verification.
    pub ip: Option<IpAddr>,
    /// `-4` / `-6`: resolve (and so connect to) addresses of this family only. Not applied to IP-literal
    /// targets or `--ip`; the CLI rejects a literal target of the other family.
    pub family: Option<Family>,
    /// `--all-ips`: check every address (concurrently) instead of the first reachable one; implied by
    /// `full` (see [`Options::checks_all_ips`]).
    pub all_ips: bool,
    /// `--full`: enumerate protocol versions, cipher suites, groups, signature schemes and renegotiation
    /// support per checked endpoint with the raw prober (see [`CheckedEndpoint::scan`]).
    pub full: bool,
    /// `--max-connections`: connections open to the target at the same time, across all addresses and
    /// probes (see [`DEFAULT_MAX_CONNECTIONS`]). Waiting for a free one does not count against `timeout`.
    pub max_connections: NonZeroUsize,
    /// `--alpn`: ALPN protocols to offer, in preference order (empty: none); `None` for the default by
    /// port, see [`default_alpn`].
    pub alpn: Option<Vec<String>>,
    /// `--client-cert` / `--client-key`: authenticate with this certificate if the server requests one.
    pub client_cert: Option<ClientCertFiles>,
    /// `--starttls` / `--no-starttls`: whether to upgrade the connection via STARTTLS before the handshake.
    pub starttls: StartTlsMode,
    /// `--starttls-ehlo`: the client's name in the SMTP `EHLO` command (a validated hostname: the dialog does
    /// not escape it).
    pub ehlo_name: String,
    /// `--online` / `--offline`: third-party lookups (OCSP, CRL, AIA, CT, CAA, DANE) obtain their
    /// [`net::ThirdParty`] token only from [`Policy::third_party`] on this field, so none happens offline.
    pub policy: Policy,
    /// Receives the run's [`progress`] events (phases per endpoint, connections); `None` for none. The engine
    /// itself never prints.
    pub progress: Option<ProgressSink>,
}

impl Options {
    /// Whether every address is checked: `--all-ips`, or `--full`. With `--ip` (or an IP target) there is only
    /// one address; `-4`/`-6` still filter the resolved ones.
    pub fn checks_all_ips(&self) -> bool {
        self.all_ips || self.full
    }
}

/// Whether and how the connection is upgraded via STARTTLS before the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StartTlsMode {
    /// By well-known port, see [`StartTls::for_port`].
    #[default]
    Auto,
    /// `--no-starttls`: direct TLS on every port.
    Off,
    /// `--starttls <proto>`: this protocol on any port.
    Protocol(StartTls),
}

impl StartTlsMode {
    /// The protocol to upgrade with on `port`; `None` for direct TLS.
    pub fn protocol(self, port: u16) -> Option<StartTls> {
        match self {
            StartTlsMode::Auto => StartTls::for_port(port),
            StartTlsMode::Off => None,
            StartTlsMode::Protocol(protocol) => Some(protocol),
        }
    }
}

/// Default `--max-connections`: like sslyze's default per server, polite without serializing a scan.
pub const DEFAULT_MAX_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(5).expect("not zero");

/// Ports treated as HTTPS: the default ALPN offer applies, and in full mode the HSTS check (see `hsts::is_http`).
pub const HTTPS_PORTS: [u16; 2] = [443, 8443];

/// ALPN protocols offered without `--alpn`: `h2,http/1.1` on [`HTTPS_PORTS`], none otherwise (an
/// unexpected protocol can make non-HTTP servers abort the handshake).
pub fn default_alpn(port: u16) -> Vec<String> {
    if HTTPS_PORTS.contains(&port) { vec!["h2".to_owned(), "http/1.1".to_owned()] } else { Vec::new() }
}

/// Server name indication sent in the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Sni {
    /// The target's hostname (nothing for IP targets, RFC 6066).
    #[default]
    Target,
    /// `--sni <name>`: send this (normalized DNS) name and verify the certificate against it instead of
    /// the target, as the server picks the certificate by SNI.
    Name(String),
    /// `--no-sni`: send none; the certificate is still verified against the target.
    None,
}

/// The check could not be performed (exit code 3).
#[derive(Debug)]
pub enum CheckError {
    /// The async runtime could not be started.
    Runtime(io::Error),
    /// `--ca-file` cannot be used.
    TrustStore(TrustStoreError),
    /// `--client-cert` / `--client-key` cannot be used.
    ClientCert(ClientIdentityError),
    Dns(DnsError),
    Connect(ConnectError),
    StartTls(StartTlsError),
    Handshake(HandshakeError),
}

impl CheckError {
    /// Stable category for the JSON error object.
    pub fn kind(&self) -> ErrorKind {
        match self {
            CheckError::Runtime(_) => ErrorKind::Runtime,
            CheckError::TrustStore(_) => ErrorKind::TrustStore,
            CheckError::ClientCert(_) => ErrorKind::ClientCert,
            CheckError::Dns(_) => ErrorKind::Dns,
            CheckError::Connect(_) => ErrorKind::Connect,
            CheckError::StartTls(_) => ErrorKind::StartTls,
            CheckError::Handshake(_) => ErrorKind::Handshake,
        }
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Runtime(e) => write!(f, "cannot start the async runtime: {e}"),
            CheckError::TrustStore(e) => e.fmt(f),
            CheckError::ClientCert(e) => e.fmt(f),
            CheckError::Dns(e) => e.fmt(f),
            CheckError::Connect(e) => e.fmt(f),
            CheckError::StartTls(e) => e.fmt(f),
            CheckError::Handshake(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CheckError {}

impl From<TrustStoreError> for CheckError {
    fn from(e: TrustStoreError) -> Self {
        CheckError::TrustStore(e)
    }
}

impl From<ClientIdentityError> for CheckError {
    fn from(e: ClientIdentityError) -> Self {
        CheckError::ClientCert(e)
    }
}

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

impl From<StartTlsError> for CheckError {
    fn from(e: StartTlsError) -> Self {
        CheckError::StartTls(e)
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

/// Quick run: load the trust stores, resolve the host (unless pinned by `--ip`), connect to the first
/// reachable address (to every address with `--all-ips`), perform one handshake and judge the certificate
/// chain; online, the CT log list is downloaded meanwhile and the SCTs are judged with it. In full mode (also
/// scan, HSTS) the report is graded last.
///
/// # Errors
///
/// With `--all-ips`, connection and handshake errors abort only if every address fails.
/// [`CheckError`] if `--ca-file` or `--client-cert`/`--client-key` cannot be used, or resolution, connection,
/// the STARTTLS dialog or the handshake fails. A server not offering STARTTLS is no error but a failed
/// endpoint with a `starttls.not_offered` finding.
pub async fn quick(target: &Target, options: &Options) -> Result<Report, CheckError> {
    let stores = {
        let _phase = Reporter::new(options.progress.as_ref(), None).phase(Phase::TrustStore);
        TrustStores::load(options.ca_file.as_deref())?
    };
    let client = options.client_cert.as_ref().map(ClientIdentity::from_pem_files).transpose()?;
    // The log list and CAA are needed once per run, whatever the number of endpoints; they download meanwhile.
    let (checked, log_list, caa, tlsa) = tokio::join!(
        check_endpoints(
            SystemResolver::new,
            &Tcp,
            target,
            options,
            &stores,
            OffsetDateTime::now_utc(),
            client.as_ref(),
        ),
        log_list(options),
        caa::lookup(target, options),
        dane::lookup(target, options),
    );
    let (mut report, chains) = checked?;
    ct::apply_log_list(&mut report, log_list.as_ref());
    caa::apply(&mut report, caa);
    dane::apply(&mut report, tlsa, &chains);
    if options.full {
        grade::apply(&mut report);
    }
    Ok(report)
}

/// The CT log list (online only).
async fn log_list(options: &Options) -> Result<LogList, ct::NoLogList> {
    let third_party = options.policy.third_party().map_err(|_| ct::NoLogList::Offline)?;
    let _phase = Reporter::new(options.progress.as_ref(), None).phase(Phase::CtLogList);
    let client =
        LogListClient::new(third_party, options.timeout).map_err(|e| ct::NoLogList::Failed(e.to_string()))?;
    client.fetch().await.map_err(|e| ct::NoLogList::Failed(e.to_string()))
}

/// Opens the transport to the target; [`Tcp`] in production, fakes in tests.
trait Connector: Sync {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> impl Future<Output = Result<Connected<Self::Stream>, ConnectError>> + Send;
}

struct Tcp;

impl Connector for Tcp {
    type Stream = TcpStream;

    fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> impl Future<Output = Result<Connected<TcpStream>, ConnectError>> + Send {
        net::connect(addresses, port, timeout)
    }
}

/// The DER chains as sent of a report's endpoints, by endpoint index (`None` for failed endpoints); for the
/// checks that need the certificates themselves after the report is built (DANE).
type Chains = Vec<Option<Vec<CertificateDer<'static>>>>;

/// [`check_endpoints`] without the chains.
#[cfg(test)]
async fn quick_with<C: Connector, L: Lookup>(
    make_lookup: impl FnOnce() -> Result<L, DnsError>,
    connector: &C,
    target: &Target,
    options: &Options,
    stores: &TrustStores,
    now: OffsetDateTime,
    client: Option<&ClientIdentity>,
) -> Result<Report, CheckError> {
    check_endpoints(make_lookup, connector, target, options, stores, now, client)
        .await
        .map(|(report, _)| report)
}

/// Resolves the target and checks its endpoints; the report plus the chains as sent, by endpoint index.
///
/// `make_lookup` is only called when a name has to be resolved, so IP targets and `--ip` work without a
/// usable resolver configuration.
async fn check_endpoints<C: Connector, L: Lookup>(
    make_lookup: impl FnOnce() -> Result<L, DnsError>,
    connector: &C,
    target: &Target,
    options: &Options,
    stores: &TrustStores,
    now: OffsetDateTime,
    client: Option<&ClientIdentity>,
) -> Result<(Report, Chains), CheckError> {
    let resolution = match (options.ip, &target.host) {
        (Some(ip), _) | (None, &Host::Ip(ip)) => Resolution { addresses: vec![ip], partial_failure: None },
        (None, host @ Host::Name(_)) => {
            let _phase = Reporter::new(options.progress.as_ref(), None).phase(Phase::Dns);
            net::resolve(&make_lookup()?, host, options.family, options.timeout).await?
        }
    };
    let connector = &limit::Limited::new(connector, options.max_connections, options.progress.as_ref());
    let check = EndpointCheck { connector, target, options, stores, now, client };

    let mut report = Report::new(target.clone());
    let mut chains = Vec::new();
    report.findings.extend(resolution.findings());
    if options.checks_all_ips() {
        let results =
            join_all(resolution.addresses.iter().map(|ip| check.run(std::slice::from_ref(ip)))).await;
        if results.iter().all(Result::is_err) {
            return Err(all_failed(results.into_iter().filter_map(Result::err).collect()));
        }
        for (result, &ip) in results.into_iter().zip(&resolution.addresses) {
            report.endpoints.push(match result {
                // A single address: no connection findings, only `starttls.not_offered`.
                Ok((endpoint, findings, chain)) => {
                    report.findings.extend(findings);
                    chains.push(chain);
                    endpoint
                }
                Err(error) => {
                    chains.push(None);
                    let peer = SocketAddr::new(ip, target.port);
                    report.findings.push(failed_finding(peer, &error));
                    failed_endpoint(peer, &error, None)
                }
            });
        }
        report.findings.extend(consistency::check(&report.endpoints));
    } else {
        let (endpoint, connection_findings, chain) = check.run(&resolution.addresses).await?;
        report.findings.extend(connection_findings);
        report.endpoints.push(endpoint);
        chains.push(chain);
    }
    report.findings.extend(stores.findings.iter().cloned());
    report.addresses = resolution.addresses;
    Ok((report, chains))
}

/// The error of a run where every address failed: one [`ConnectError`] listing all attempts if every address
/// was unreachable (as without `--all-ips`), otherwise the first error.
fn all_failed(errors: Vec<CheckError>) -> CheckError {
    let mut attempts = Vec::new();
    for error in &errors {
        match error {
            CheckError::Connect(ConnectError::AllFailed(failed)) => attempts.extend(failed.iter().cloned()),
            _ => return errors.into_iter().next().unwrap_or(CheckError::Connect(ConnectError::NoAddresses)),
        }
    }
    CheckError::Connect(if attempts.is_empty() {
        ConnectError::NoAddresses
    } else {
        ConnectError::AllFailed(attempts)
    })
}

/// `ip.failed` (`WARN`) for an address that could not be checked with `--all-ips`.
fn failed_finding(peer: SocketAddr, error: &CheckError) -> Finding {
    Finding::new(FindingId::IpFailed, Severity::Warn, format!("{peer} could not be checked"))
        .with_detail(format!("{error}; clients using this address cannot connect"))
}

/// Everything needed to check one endpoint.
struct EndpointCheck<'a, C> {
    connector: &'a C,
    target: &'a Target,
    options: &'a Options,
    stores: &'a TrustStores,
    now: OffsetDateTime,
    client: Option<&'a ClientIdentity>,
}

impl<C: Connector> EndpointCheck<'_, C> {
    /// Connects to the first reachable of `addresses`, performs one handshake and judges the chain.
    ///
    /// Returns the endpoint, the findings that belong to the report rather than the endpoint — the
    /// connection findings (`tcp.unreachable_address`) and, if the server does not offer STARTTLS,
    /// `starttls.not_offered` with a failed endpoint (no handshake happens) — and the chain as sent (`None`
    /// for a failed endpoint).
    async fn run(
        &self,
        addresses: &[IpAddr],
    ) -> Result<(Endpoint, Vec<Finding>, Option<Vec<CertificateDer<'static>>>), CheckError> {
        let (target, options, now) = (self.target, self.options, self.now);
        let connected = self.connect(addresses).await?;
        let mut connection_findings = connected.findings();
        let (peer, connect_time) = (connected.peer, connected.connect_time);
        let reporter = self.reporter(peer);
        let server_name = match &options.sni {
            Sni::Name(name) => Host::Name(name.clone()),
            Sni::Target | Sni::None => target.host.clone(),
        };
        let starttls = options.starttls.protocol(target.port);
        let stream = match self.upgrade(connected.stream, starttls, peer, &server_name).await? {
            Ok(stream) => stream,
            Err((finding, error)) => {
                connection_findings.push(finding);
                return Ok((failed_endpoint(peer, &error, None), connection_findings, None));
            }
        };
        let handshake_options = self.handshake_options(&server_name, starttls);
        let handshaking = net::handshake(stream, &handshake_options);
        let handshaken = match reporter.during(Phase::Handshake, handshaking).await {
            Ok(handshaken) => handshaken,
            // Full mode: legacy-only servers are what the raw prober is for.
            Err(error) if options.full => {
                let sni = handshake_options.sni().map(str::to_owned);
                let (endpoint, findings) =
                    self.scan_failed(peer, starttls, &server_name, sni, error.into()).await;
                connection_findings.extend(findings);
                return Ok((endpoint, connection_findings, None));
            }
            Err(error) => return Err(error.into()),
        };
        // The connection is not used any further: closing it now frees its `--max-connections` permit for the
        // raw SCT handshake below.
        drop(handshaken.stream);
        let negotiated = handshaken.negotiated;
        let chain = cert::parse_chain(&handshaken.chain);
        let signature_finding = signature::check(&handshaken.signature, &chain);
        let hostname_finding = chain.leaf().and_then(|leaf| cert::check_hostname(&server_name, leaf));
        let expiry_finding = chain.leaf().and_then(|leaf| cert::check_expiry(leaf, options.expiry, now));
        let strength_findings = cert::check_strength(&chain);
        let mut structure_findings = cert::check_structure(&handshaken.chain);
        let validity_findings = cert::check_chain_validity(&chain, now);
        let online = online_lookups(options);
        let with_progress =
            online.as_ref().map(|inner| lookups::Reported { inner, reporter }).map_err(String::as_str);
        let lookups = with_progress.as_ref().map_err(|reason| *reason);
        let trust = cert::check_trust(&handshaken.chain, &self.stores.stores, now);
        let probes = scan::Probes {
            connector: self.probe_connector(peer, starttls, &server_name),
            options: ProbeOptions { sni: handshaken.sni.clone(), timeout: options.timeout },
        };
        // rustls does not request SCTs in the TLS extension: a raw handshake does, meanwhile; so do the full
        // scan's raw probes.
        let (extension_scts, (trust, fetched), scanned, (hsts, hsts_finding)) = tokio::join!(
            // Boxed: wrapped in its phase, the raw handshake would push every caller over clippy's future size limit.
            reporter.during(
                Phase::Scts,
                Box::pin(tls_check_probe::fetch_extension_scts(&probes.connector, &probes.options))
            ),
            aia::complete(&handshaken.chain, trust, &self.stores.stores, lookups, now),
            OptionFuture::from(options.full.then(|| Box::pin(scan::scan(&probes, reporter)))),
            self.hsts(peer, starttls, &negotiated, &server_name, &handshake_options),
        );
        let (scan, scan_finding) = scanned.unzip();
        cert::relax_self_signed(&mut structure_findings, &trust);
        // Revocation responses are verified with the leaf's issuer, which may have been fetched.
        let completed: Vec<_> =
            handshaken.chain.iter().cloned().chain(fetched.iter().map(|f| f.certificate.clone())).collect();
        let (revocation, revocation_findings) =
            revocation::check(&completed, negotiated.ocsp_response.as_deref(), lookups, now).await;
        let (ct, ct_findings) =
            ct::collect(&completed, negotiated.ocsp_response.as_deref(), &extension_scts, now);

        let mut findings = negotiated.findings();
        findings.extend(signature_finding);
        findings.extend(chain.findings);
        findings.extend(hostname_finding);
        findings.extend(expiry_finding);
        findings.extend(strength_findings);
        findings.extend(structure_findings);
        findings.extend(validity_findings);
        findings.extend(trust.findings);
        findings.extend(revocation_findings);
        findings.extend(ct_findings);
        findings.extend(scan_finding.flatten());
        findings.extend(scan.iter().flat_map(risks::findings));
        findings.extend(hsts_finding);
        let endpoint = CheckedEndpoint {
            peer,
            connect_time,
            handshake: Handshake {
                sct_count: Some(ct.scts.len()),
                ..handshake_summary(handshaken.sni, &negotiated)
            },
            chain: chain.entries,
            trust: trust.results,
            aia_fetched: fetched.iter().map(aia::summary).collect(),
            revocation,
            ct,
            dane: None,
            scan,
            hsts,
            findings,
        };
        Ok((Endpoint::Checked(endpoint), connection_findings, Some(handshaken.chain)))
    }
}

/// The third-party clients for the chain checks; `Err` says why there are none (offline, client setup).
fn online_lookups(options: &Options) -> Result<lookups::Online, String> {
    let third_party = options.policy.third_party().map_err(|_| "not queried (--offline)".to_owned())?;
    let client = || -> Result<_, net::HttpError> {
        Ok(lookups::Online {
            ocsp: OcspClient::new(third_party, options.timeout)?,
            crl: CrlClient::new(third_party, options.timeout)?,
            aia: AiaClient::new(third_party, options.timeout)?,
        })
    };
    client().map_err(|e| format!("not queried ({e})"))
}

impl<C: Connector> EndpointCheck<'_, C> {
    /// Reports progress events of `peer`.
    fn reporter(&self, peer: SocketAddr) -> Reporter<'_> {
        Reporter::new(self.options.progress.as_ref(), Some(peer.ip()))
    }

    /// The main connection, to the first reachable of `addresses`.
    async fn connect(&self, addresses: &[IpAddr]) -> Result<Connected<C::Stream>, CheckError> {
        let single = match addresses {
            [single] => Some(*single),
            _ => None,
        };
        let options = self.options;
        let connecting = self.connector.connect(addresses, self.target.port, options.timeout);
        Ok(Reporter::new(options.progress.as_ref(), single).during(Phase::Connect, connecting).await?)
    }

    /// The settings of the real handshake with `server_name`.
    fn handshake_options(&self, server_name: &Host, starttls: Option<StartTls>) -> net::HandshakeOptions {
        let options = self.options;
        // The default ALPN offer is for HTTPS; a STARTTLS protocol is not HTTP whatever the port.
        let default_alpn = if starttls.is_some() { Vec::new() } else { default_alpn(self.target.port) };
        net::HandshakeOptions {
            server_name: server_name.clone(),
            send_sni: options.sni != Sni::None,
            alpn: options.alpn.clone().unwrap_or(default_alpn).into_iter().map(String::into_bytes).collect(),
            client_identity: self.client.cloned(),
            timeout: options.timeout,
        }
    }

    /// The stream ready for the handshake: upgraded via STARTTLS if `starttls` is set; `Ok(Err(…))` with
    /// `starttls.not_offered` and the error for the failed endpoint if the server does not offer the upgrade.
    async fn upgrade(
        &self,
        stream: C::Stream,
        starttls: Option<StartTls>,
        peer: SocketAddr,
        server_name: &Host,
    ) -> Result<Result<C::Stream, (Finding, CheckError)>, CheckError> {
        let Some(protocol) = starttls else { return Ok(Ok(stream)) };
        let options = self.options;
        let _phase = self.reporter(peer).phase(Phase::StartTls);
        let upgraded = net::upgrade(stream, options.timeout, async |c| {
            starttls_dialog(c, protocol, &options.ehlo_name, server_name).await
        })
        .await;
        match upgraded {
            Ok(stream) => Ok(Ok(stream)),
            Err(StartTlsError::NotOffered(reply)) => {
                let finding = not_offered_finding(peer, protocol, &reply);
                Ok(Err((finding, CheckError::StartTls(StartTlsError::NotOffered(reply)))))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Full mode, HTTP targets (see [`hsts::is_http`]): the HSTS policy of `peer` from one `HEAD /` over a
    /// separate connection offering only ALPN `http/1.1` (the main handshake may have negotiated `h2`), and
    /// its finding; nothing otherwise.
    async fn hsts(
        &self,
        peer: SocketAddr,
        starttls: Option<StartTls>,
        negotiated: &Negotiated,
        server_name: &Host,
        handshake_options: &net::HandshakeOptions,
    ) -> (Option<Hsts>, Option<Finding>) {
        if !self.options.full || !hsts::is_http(peer.port(), starttls, negotiated.alpn_name().as_deref()) {
            return (None, None);
        }
        // Boxed: the connection and handshake futures would bloat every endpoint check's future.
        let result = self
            .reporter(peer)
            .during(Phase::Hsts, Box::pin(self.head(peer, server_name, handshake_options)))
            .await;
        let (hsts, finding) = hsts::evaluate(result.as_ref().map_err(Clone::clone));
        (Some(hsts), finding)
    }

    async fn head(
        &self,
        peer: SocketAddr,
        server_name: &Host,
        handshake_options: &net::HandshakeOptions,
    ) -> Result<net::ResponseHead, String> {
        let timeout = self.options.timeout;
        let connected =
            self.connector.connect(&[peer.ip()], peer.port(), timeout).await.map_err(|e| e.to_string())?;
        let options = net::HandshakeOptions { alpn: vec![b"http/1.1".to_vec()], ..handshake_options.clone() };
        let handshaken = net::handshake(connected.stream, &options).await.map_err(|e| e.to_string())?;
        net::hsts::head(handshaken.stream, &host_header(server_name, peer.port()), timeout)
            .await
            .map_err(|e| e.to_string())
    }

    /// Full mode, handshake with `peer` failed with `error`: the failed endpoint with the raw prober's scan,
    /// and the findings `tls.handshake_failed`, if so `scan.incomplete`, and the scan's risks (all
    /// report-level, as failed endpoints have no findings of their own; the risks' titles name `peer`).
    async fn scan_failed(
        &self,
        peer: SocketAddr,
        starttls: Option<StartTls>,
        server_name: &Host,
        sni: Option<String>,
        error: CheckError,
    ) -> (Endpoint, Vec<Finding>) {
        let probes = scan::Probes {
            connector: self.probe_connector(peer, starttls, server_name),
            options: ProbeOptions { sni, timeout: self.options.timeout },
        };
        let (scan, scan_finding) = Box::pin(scan::scan(&probes, self.reporter(peer))).await;
        let risks = risks::findings(&scan)
            .into_iter()
            .map(|risk| Finding { title: format!("{peer}: {}", risk.title), ..risk });
        let findings = std::iter::once(handshake_failed_finding(peer, &error))
            .chain(scan_finding)
            .chain(risks)
            .collect();
        (failed_endpoint(peer, &error, Some(scan)), findings)
    }

    /// Opens raw probe connections to `peer` (through the run's connection limit), after the same STARTTLS
    /// dialog as the real handshake.
    fn probe_connector<'s>(
        &'s self,
        peer: SocketAddr,
        starttls: Option<StartTls>,
        server_name: &'s Host,
    ) -> impl tls_check_probe::Connect + Sync + 's {
        let options = self.options;
        move || async move {
            let connected = self
                .connector
                .connect(&[peer.ip()], peer.port(), options.timeout)
                .await
                .map_err(io::Error::other)?;
            match starttls {
                Some(protocol) => net::upgrade(connected.stream, options.timeout, async |c| {
                    starttls_dialog(c, protocol, &options.ehlo_name, server_name).await
                })
                .await
                .map_err(io::Error::other),
                None => Ok(connected.stream),
            }
        }
    }
}

/// The `Host` header for `server_name` on `port`: IPv6 addresses in brackets, the port unless 443.
fn host_header(server_name: &Host, port: u16) -> String {
    let host = match server_name {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        host => host.to_string(),
    };
    if port == 443 { host } else { format!("{host}:{port}") }
}

/// `peer` failed with `error`; `scan` in full mode after a failed handshake.
fn failed_endpoint(peer: SocketAddr, error: &CheckError, scan: Option<Scan>) -> Endpoint {
    Endpoint::Failed(FailedEndpoint {
        peer,
        error: ErrorInfo { kind: error.kind(), message: error.to_string() },
        scan,
    })
}

/// `tls.handshake_failed` (`CRIT`, full mode): the handshake with `peer` failed with `error`.
fn handshake_failed_finding(peer: SocketAddr, error: &CheckError) -> Finding {
    Finding::new(FindingId::TlsHandshakeFailed, Severity::Crit, format!("{peer}: TLS handshake failed"))
        .with_detail(format!(
            "{error}; current clients cannot connect, see the full scan for what the server accepts"
        ))
}

/// `starttls.not_offered` (`CRIT`): `peer` answered the `protocol` upgrade with `reply`.
fn not_offered_finding(peer: SocketAddr, protocol: StartTls, reply: &str) -> Finding {
    Finding::new(FindingId::StarttlsNotOffered, Severity::Crit, format!("{peer} does not offer STARTTLS"))
        .with_detail(format!(
            "{} reply: {reply:?}; clients cannot upgrade this connection to TLS",
            protocol.name()
        ))
}

/// Runs the plaintext dialog of `protocol`; the XMPP service domain is the server name (`--sni` or the
/// target host).
async fn starttls_dialog<S: AsyncRead + AsyncWrite + Unpin>(
    c: &mut net::Conversation<S>,
    protocol: StartTls,
    ehlo_name: &str,
    server_name: &Host,
) -> Result<(), StartTlsError> {
    use net::starttls;
    match protocol {
        StartTls::Smtp => starttls::smtp(c, ehlo_name).await,
        StartTls::Imap => starttls::imap(c).await,
        StartTls::Pop3 => starttls::pop3(c).await,
        StartTls::Ftp => starttls::ftp(c).await,
        StartTls::Xmpp => starttls::xmpp(c, &server_name.to_string()).await,
        StartTls::Ldap => starttls::ldap(c).await,
        StartTls::Postgres => starttls::postgres(c).await,
    }
}

fn handshake_summary(sni: Option<String>, negotiated: &Negotiated) -> Handshake {
    Handshake {
        sni,
        version: CodePoint::version(u16::from(negotiated.version)),
        cipher_suite: CodePoint::cipher_suite(u16::from(negotiated.cipher_suite)),
        key_exchange_group: negotiated.group.map(|group| CodePoint::group(u16::from(group))),
        alpn: negotiated.alpn_name(),
        ocsp_stapled: negotiated.ocsp_response.is_some(),
        client_auth: negotiated.client_auth.as_ref().map(|request| ClientAuthRequest {
            acceptable_cas: request.acceptable_cas.iter().map(|dn| cert::format_name(dn)).collect(),
            sent: request.sent,
        }),
        // Counted by the caller (see `ct::collect`).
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
    use tls_check_cert::TrustStore;
    use tls_check_model::{
        AltName, Certificate, ChainEntry, Finding, FindingId, Grade, GradeCap, Renegotiation, Severity,
        Support, TrustResult, TrustStoreKind,
    };
    use tls_check_net::{AttemptError, FailedAttempt, LookupError};
    use tls_check_testkit as testkit;
    use tokio::io::DuplexStream;

    use super::*;
    use crate::progress::{Connection, Event, Phase, Progress, ProtocolVersion};

    const TIMEOUT: Duration = Duration::from_secs(5);

    pub(crate) fn options() -> Options {
        Options {
            timeout: TIMEOUT,
            expiry: ExpiryThresholds::default(),
            ca_file: None,
            sni: Sni::Target,
            ip: None,
            family: None,
            all_ips: false,
            full: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            alpn: None,
            client_cert: None,
            starttls: StartTlsMode::Auto,
            ehlo_name: "localhost".to_owned(),
            // Unit tests never contact third parties.
            policy: Policy::Offline,
            progress: None,
        }
    }

    fn no_stores() -> TrustStores {
        TrustStores { stores: Vec::new(), findings: Vec::new() }
    }

    /// System and Mozilla stores, both trusting the test root of `identity` (nothing for self-signed ones).
    fn trusting(identity: &testkit::Identity) -> TrustStores {
        let roots: Vec<_> = identity.root.iter().cloned().collect();
        TrustStores {
            stores: [TrustStoreKind::System, TrustStoreKind::Mozilla]
                .map(|kind| TrustStore::new(kind, &roots).unwrap())
                .to_vec(),
            findings: Vec::new(),
        }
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

    /// Hands out the prepared connection results in order and records what it was asked for first; later
    /// connections (the raw SCT handshake) fail once the results are used up.
    struct FakeConnector {
        results: Mutex<std::collections::VecDeque<ConnectResult>>,
        asked: Mutex<Option<(Vec<IpAddr>, u16, Duration)>>,
    }

    impl FakeConnector {
        fn new(result: ConnectResult) -> Self {
            FakeConnector { results: Mutex::new([result].into()), asked: Mutex::new(None) }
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

        /// Then connected to `peer` with `stream`.
        fn then(self, stream: DuplexStream, peer: &str) -> Self {
            let connected = Connected {
                stream,
                peer: peer.parse().unwrap(),
                connect_time: Duration::ZERO,
                failed_attempts: Vec::new(),
            };
            self.results.lock().unwrap().push_back(Ok(connected));
            self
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
            self.asked.lock().unwrap().get_or_insert_with(|| (addresses.to_vec(), port, timeout));
            self.results.lock().unwrap().pop_front().unwrap_or(Err(ConnectError::NoAddresses))
        }
    }

    /// All findings: the report's own, then the endpoints'.
    fn findings(report: &Report) -> Vec<Finding> {
        report.all_findings().cloned().collect()
    }

    type ConnectResult = Result<Connected<DuplexStream>, ConnectError>;

    /// Hands out one prepared result per address (`--all-ips` connects to one address at a time); further
    /// connections fail.
    struct PerAddressConnector {
        results: Mutex<Vec<(IpAddr, ConnectResult)>>,
        asked: Mutex<Vec<Vec<IpAddr>>>,
    }

    impl PerAddressConnector {
        fn new() -> Self {
            PerAddressConnector { results: Mutex::new(Vec::new()), asked: Mutex::new(Vec::new()) }
        }

        fn serving(self, addr: &str, stream: DuplexStream) -> Self {
            let peer = SocketAddr::new(addr.parse().unwrap(), 443);
            let connected = Connected {
                stream,
                peer,
                connect_time: Duration::from_millis(3),
                failed_attempts: Vec::new(),
            };
            self.results.lock().unwrap().push((peer.ip(), Ok(connected)));
            self
        }

        fn unreachable(self, addr: &str) -> Self {
            let ip: IpAddr = addr.parse().unwrap();
            let failed =
                FailedAttempt { addr: SocketAddr::new(ip, 443), error: AttemptError::Timeout(TIMEOUT) };
            self.results.lock().unwrap().push((ip, Err(ConnectError::AllFailed(vec![failed]))));
            self
        }

        fn asked(&self) -> Vec<Vec<IpAddr>> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Connector for PerAddressConnector {
        type Stream = DuplexStream;

        async fn connect(
            &self,
            addresses: &[IpAddr],
            port: u16,
            _timeout: Duration,
        ) -> Result<Connected<DuplexStream>, ConnectError> {
            let mut results = self.results.lock().unwrap();
            // used up: the raw SCT handshake's connections fail
            let Some(index) = results.iter().position(|(ip, _)| addresses == [*ip]) else {
                return Err(ConnectError::NoAddresses);
            };
            self.asked.lock().unwrap().push(addresses.to_vec());
            // prepared for port 443; the peer follows the requested port
            results
                .remove(index)
                .1
                .map(|connected| Connected { peer: SocketAddr::new(connected.peer.ip(), port), ..connected })
        }
    }

    fn all_ips() -> Options {
        Options { all_ips: true, ..options() }
    }

    fn dns(v4: &[&str], v6: &[&str]) -> FakeDns {
        FakeDns {
            v4: Ok(v4.iter().map(|a| a.parse().unwrap()).collect()),
            v6: Ok(v6.iter().map(|a| a.parse().unwrap()).collect()),
        }
    }

    fn status(report: &Report) -> Vec<(String, bool)> {
        report.endpoints.iter().map(|e| (e.peer().to_string(), e.checked().is_some())).collect()
    }

    fn ids(report: &Report) -> Vec<&str> {
        report.all_findings().map(|f| f.id.as_str()).collect()
    }

    /// The only endpoint, checked.
    fn endpoint(report: &Report) -> &CheckedEndpoint {
        assert_eq!(report.endpoints.len(), 1, "{:?}", report.endpoints);
        report.endpoints[0].checked().expect("checked endpoint")
    }

    fn cert(report: &Report, index: usize) -> &Certificate {
        endpoint(report).chain[index].certificate().expect("parsed certificate")
    }

    #[tokio::test]
    async fn clean_tls13_pq_handshake_has_no_findings() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);
        let config = testkit::server_config(identity, &[&TLS13]);
        let (client, _server) = testkit::serve(std::sync::Arc::clone(&config));
        // the raw handshake requesting SCTs in the TLS extension
        let (raw, _raw_server) = testkit::serve(config);
        let dns = dns_v4("192.0.2.1");
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]).then(raw, "192.0.2.1:443");
        let target: Target = "example.com".parse().unwrap();

        let report =
            quick_with(|| Ok(dns), &connector, &target, &options(), &stores, now(), None).await.unwrap();

        assert_eq!(connector.asked(), (vec!["192.0.2.1".parse().unwrap()], 443, TIMEOUT));
        assert!(connector.results.lock().unwrap().is_empty(), "the raw handshake connected");
        assert_eq!(report.target, target);
        assert_eq!(report.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(endpoint(&report).peer, "192.0.2.1:443".parse().unwrap());
        assert_eq!(endpoint(&report).connect_time, Duration::from_millis(7));
        let handshake = &endpoint(&report).handshake;
        assert_eq!(handshake.version, CodePoint::new(0x0304, "TLSv1.3"));
        assert!(handshake.cipher_suite.name.starts_with("TLS_"), "{}", handshake.cipher_suite);
        assert_eq!(handshake.cipher_suite.id >> 8, 0x13, "{:#06x}", handshake.cipher_suite.id);
        assert_eq!(handshake.key_exchange_group, Some(CodePoint::new(0x11ec, "X25519MLKEM768")));
        assert_eq!(handshake.sni.as_deref(), Some("example.com"));
        assert_eq!(handshake.alpn, None);
        assert!(!handshake.ocsp_stapled);
        assert_eq!(handshake.sct_count, Some(0));
        assert_eq!(endpoint(&report).ct, tls_check_model::Ct::default());
        assert_eq!(handshake.client_auth, None);
        assert_eq!(findings(&report), []);
        assert_eq!(report.worst_severity(), None);
        assert_eq!(endpoint(&report).chain.len(), 2);
        assert_eq!(cert(&report, 0).subject_alt_names, [AltName::Dns("example.com".into())]);
        assert_eq!(report.grade, None);
    }

    fn phase_events(events: &[Progress]) -> Vec<Progress> {
        events.iter().copied().filter(|p| !matches!(p.event, Event::Connection(_))).collect()
    }

    fn connection_events(events: &[Progress]) -> Vec<Progress> {
        events.iter().copied().filter(|p| matches!(p.event, Event::Connection(_))).collect()
    }

    #[tokio::test]
    async fn quick_mode_reports_its_phases_and_connections() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);
        let config = testkit::server_config(identity, &[&TLS13]);
        let (client, _server) = testkit::serve(std::sync::Arc::clone(&config));
        let (raw, _raw_server) = testkit::serve(config);
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]).then(raw, "192.0.2.1:443");
        let (sink, events) = progress::tests::collecting();
        let options = Options { progress: Some(sink), ..options() };

        quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        let events = events.lock().unwrap();
        let ip = Some("192.0.2.1".parse().unwrap());
        let at = |endpoint, event| Progress { endpoint, event };
        assert_eq!(
            phase_events(&events),
            [
                at(None, Event::Started(Phase::Dns)),
                at(None, Event::Finished(Phase::Dns)),
                at(ip, Event::Started(Phase::Connect)),
                at(ip, Event::Finished(Phase::Connect)),
                at(ip, Event::Started(Phase::Handshake)),
                at(ip, Event::Finished(Phase::Handshake)),
                at(ip, Event::Started(Phase::Scts)),
                at(ip, Event::Finished(Phase::Scts)),
            ]
        );
        let peer = "192.0.2.1:443".parse().unwrap();
        let connection =
            [Connection::Waiting, Connection::Connecting, Connection::Opened(peer), Connection::Closed(peer)]
                .map(|c| at(ip, Event::Connection(c)));
        assert_eq!(connection_events(&events), [connection, connection].concat());
    }

    #[tokio::test]
    async fn all_ips_reports_the_phases_per_endpoint() {
        let identity = || testkit::self_signed(&["example.com"]);
        let (first, _s1) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let connector = PerAddressConnector::new().serving("192.0.2.1", first).unreachable("192.0.2.2");
        let (sink, events) = progress::tests::collecting();
        let options = Options { progress: Some(sink), ..all_ips() };

        quick_with(
            || Ok(dns(&["192.0.2.1", "192.0.2.2"], &[])),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();

        let events = events.lock().unwrap();
        progress::tests::assert_balanced(&events);
        let started = |ip: &str| -> Vec<Phase> {
            let ip = Some(ip.parse().unwrap());
            events
                .iter()
                .filter_map(|p| match p.event {
                    Event::Started(phase) if p.endpoint == ip => Some(phase),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(started("192.0.2.1"), [Phase::Connect, Phase::Handshake, Phase::Scts]);
        assert_eq!(started("192.0.2.2"), [Phase::Connect]);
        assert!(
            connection_events(&events).contains(&Progress {
                endpoint: Some("192.0.2.2".parse().unwrap()),
                event: Event::Connection(Connection::Failed)
            }),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn reports_client_auth_request_and_sends_the_client_certificate() {
        let client_pki = testkit::Pki::new(&["client.example"]);
        let client_identity = client_pki.identity(&[&client_pki.leaf, &client_pki.intermediate]);
        let files = ClientCertFiles { cert: "c.pem".into(), key: "k.pem".into() };
        let client = ClientIdentity::new(client_identity.chain, client_identity.key, &files).unwrap();
        for (identity, sent) in [(None, false), (Some(&client), true)] {
            let config = testkit::server_config_with_client_auth(
                testkit::self_signed(&["example.com"]),
                &[&TLS13],
                std::slice::from_ref(&client_pki.root),
                false,
            );
            let (stream, server) = testkit::serve(config);
            let connector = FakeConnector::connected(stream, "192.0.2.1:443", &[]);
            let target: Target = "example.com".parse().unwrap();

            let report = quick_with(
                || Ok(dns_v4("192.0.2.1")),
                &connector,
                &target,
                &options(),
                &no_stores(),
                now(),
                identity,
            )
            .await
            .unwrap();

            assert_eq!(
                endpoint(&report).handshake.client_auth,
                Some(ClientAuthRequest { acceptable_cas: vec!["CN=Test Root".into()], sent })
            );
            assert_eq!(server.await.unwrap().unwrap().client_chain.is_empty(), !sent);
        }
    }

    #[tokio::test]
    async fn chain_is_reported_in_the_order_sent() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        let issuers: Vec<_> =
            endpoint(&report).chain.iter().map(|c| c.certificate().unwrap().issuer.as_str()).collect();
        assert_eq!(issuers, ["CN=Test Intermediate", "CN=Test Root"]);
        assert_eq!(cert(&report, 1).subject, "CN=Test Intermediate");
    }

    #[tokio::test]
    async fn hostname_mismatch_is_critical() {
        let identity = testkit::with_intermediate(&["other.example"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn expired_leaf_is_critical() {
        let identity = testkit::expired(&["example.com"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.expired"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn weak_key_is_critical_and_follows_the_expiry_findings() {
        let identity = testkit::small_rsa_key(&["other.example"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch", "cert.weak_key"]);
        assert_eq!(findings(&report)[1].title, "Leaf certificate has a weak RSA key (1024 bit)");
        assert_eq!(cert(&report, 0).public_key.to_string(), "RSA (1024 bit)");
    }

    #[tokio::test]
    async fn sha1_signed_leaf_is_critical() {
        let identity = testkit::sha1_signature(&["example.com"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(cert(&report, 0).signature_algorithm, "sha1WithRSAEncryption");
        assert_eq!(cert(&report, 1).public_key.to_string(), "RSA (2048 bit)");
        assert_eq!(ids(&report), ["cert.weak_signature", "cert.untrusted"]);
        assert_eq!(
            findings(&report)[0].title,
            "Leaf certificate is signed with SHA-1 (sha1WithRSAEncryption)"
        );
    }

    #[tokio::test]
    async fn expiry_thresholds_and_clock_are_applied_to_the_leaf() {
        // The intermediate sent along is not judged by the expiry rule.
        let identity = testkit::with_intermediate(&["other.example"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        // rcgen's default validity ends 4096-01-01; warn 100 days before.
        let options =
            Options { expiry: ExpiryThresholds { warn_days: Some(100), crit_days: None }, ..options() };
        let now = time::macros::datetime!(4095-12-01 00:00 UTC);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now,
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch", "cert.expires_soon"]);
        assert_eq!(findings(&report)[1].severity, Severity::Warn);
        assert_eq!(findings(&report)[1].title, "Certificate expires in 31 days");
    }

    #[tokio::test]
    async fn ip_target_matches_ip_san() {
        let identity = testkit::with_intermediate(&["192.0.2.1"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.9")),
            &connector,
            &"192.0.2.1".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(findings(&report), []);
    }

    /// Quick run against a server presenting a certificate for `names`, with `sni`.
    async fn check_sni(target: &str, names: &[&str], sni: Sni) -> (Report, Option<String>) {
        let identity = testkit::with_intermediate(names);
        let stores = trusting(&identity);
        let (client, server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let options = Options { sni, ..options() };
        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target.parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();
        (report, server.await.unwrap().unwrap().sni)
    }

    #[tokio::test]
    async fn target_name_is_sent_as_sni_by_default() {
        let (report, sent) = check_sni("example.com", &["example.com"], Sni::Target).await;
        assert_eq!(sent.as_deref(), Some("example.com"));
        assert_eq!(endpoint(&report).handshake.sni.as_deref(), Some("example.com"));
        assert_eq!(findings(&report), []);
    }

    #[tokio::test]
    async fn custom_sni_is_sent_and_verified() {
        let sni = Sni::Name("internal.example".into());
        let (report, sent) = check_sni("example.com", &["internal.example"], sni.clone()).await;
        assert_eq!(sent.as_deref(), Some("internal.example"));
        assert_eq!(endpoint(&report).handshake.sni.as_deref(), Some("internal.example"));
        assert_eq!(findings(&report), []);

        let (report, _) = check_sni("example.com", &["example.com"], sni).await;
        assert_eq!(ids(&report), ["cert.hostname_mismatch"]);
        assert_eq!(findings(&report)[0].title, "Certificate is not valid for internal.example");
    }

    #[tokio::test]
    async fn custom_sni_with_ip_target() {
        let sni = Sni::Name("example.com".into());
        let (report, sent) = check_sni("192.0.2.1", &["example.com"], sni).await;
        assert_eq!(sent.as_deref(), Some("example.com"));
        assert_eq!(findings(&report), []);
    }

    #[tokio::test]
    async fn no_sni_still_verifies_the_target_name() {
        let (report, sent) = check_sni("example.com", &["default.example"], Sni::None).await;
        assert_eq!(sent, None);
        assert_eq!(endpoint(&report).handshake.sni, None);
        assert_eq!(ids(&report), ["cert.hostname_mismatch"]);
        assert_eq!(findings(&report)[0].title, "Certificate is not valid for example.com");
    }

    /// Quick run against a server accepting `h2`; returns the report and the ALPN protocols offered.
    async fn check_alpn(target: &str, alpn: Option<&[&str]>) -> (Report, Vec<String>) {
        let identity = testkit::self_signed(&["example.com"]);
        let config = testkit::server_config(identity, &[&TLS13]);
        let (client, server) = testkit::serve(testkit::with_alpn(&config, &["h2"]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let alpn = alpn.map(|list| list.iter().map(|p| (*p).to_owned()).collect());
        let options = Options { alpn, ..options() };
        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target.parse().unwrap(),
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();
        let offered = server.await.unwrap().unwrap().offered_alpn;
        (report, offered.into_iter().map(|p| String::from_utf8(p).unwrap()).collect())
    }

    #[tokio::test]
    async fn https_ports_offer_h2_and_http11_by_default() {
        for target in ["example.com", "example.com:443", "example.com:8443"] {
            let (report, offered) = check_alpn(target, None).await;
            assert_eq!(offered, ["h2", "http/1.1"], "{target}");
            assert_eq!(endpoint(&report).handshake.alpn.as_deref(), Some("h2"), "{target}");
        }
    }

    #[tokio::test]
    async fn other_ports_offer_no_alpn_by_default() {
        for target in ["example.com:993", "example.com:8080"] {
            let (report, offered) = check_alpn(target, None).await;
            assert_eq!(offered, Vec::<String>::new(), "{target}");
            assert_eq!(endpoint(&report).handshake.alpn, None, "{target}");
        }
    }

    #[tokio::test]
    async fn explicit_alpn_list_replaces_the_default() {
        let (report, offered) = check_alpn("example.com:993", Some(&["imap", "h2"])).await;
        assert_eq!(offered, ["imap", "h2"]);
        assert_eq!(endpoint(&report).handshake.alpn.as_deref(), Some("h2"));

        let (report, offered) = check_alpn("example.com", Some(&[])).await;
        assert_eq!(offered, Vec::<String>::new());
        assert_eq!(endpoint(&report).handshake.alpn, None);
    }

    #[tokio::test]
    async fn unparseable_leaf_is_not_hostname_checked() {
        let mut identity = testkit::with_intermediate(&["example.com"]);
        identity.chain[0] = rustls::pki_types::CertificateDer::from(b"junk".to_vec());
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        // The intermediate (chain[1]) must not be mistaken for the leaf.
        assert_eq!(ids(&report), ["cert.unparseable"]);
        assert!(matches!(endpoint(&report).chain[0], ChainEntry::Unparseable(_)));
        assert_eq!(cert(&report, 1).subject, "CN=Test Intermediate");
    }

    #[tokio::test]
    async fn unparseable_certificate_is_a_finding() {
        let mut identity = testkit::with_intermediate(&["example.com"]);
        identity.chain.push(rustls::pki_types::CertificateDer::from(b"junk".to_vec()));
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(endpoint(&report).chain.len(), 3);
        assert!(matches!(endpoint(&report).chain[2], ChainEntry::Unparseable(_)));
        assert_eq!(ids(&report), ["cert.unparseable"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn collects_findings_of_every_stage_in_order() {
        let mut identity = testkit::self_signed(&["example.com"]);
        identity.ocsp = Some(vec![0x30, 0x00]);
        let stores = trusting(&identity);
        let config = testkit::server_config_with_groups(identity, &[&TLS12], &[NamedGroup::X25519]);
        let (client, _server) = testkit::serve(config);
        let dns = FakeDns {
            v4: Ok(vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()]),
            v6: Err(LookupError::Failed("SERVFAIL".into())),
        };
        let connector = FakeConnector::connected(client, "192.0.2.2:8443", &["192.0.2.1:8443"]);
        let target: Target = "example.com:8443".parse().unwrap();

        let report =
            quick_with(|| Ok(dns), &connector, &target, &options(), &stores, now(), None).await.unwrap();

        assert_eq!(
            ids(&report),
            ["dns.partial_failure", "tcp.unreachable_address", "kx.no_pq", "cert.self_signed"]
        );
        assert_eq!(endpoint(&report).chain.len(), 1);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
        assert_eq!(connector.asked().1, 8443);
        assert_eq!(report.addresses.len(), 2);
        assert_eq!(endpoint(&report).peer, "192.0.2.2:8443".parse::<SocketAddr>().unwrap());
        let handshake = &endpoint(&report).handshake;
        assert_eq!(handshake.version, CodePoint::new(0x0303, "TLSv1.2"));
        assert_eq!(handshake.key_exchange_group, Some(CodePoint::new(0x001d, "x25519")));
        assert!(handshake.ocsp_stapled);
    }

    #[tokio::test]
    async fn family_filter_resolves_and_connects_only_that_family() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        // The AAAA query would fail; with -4 it is not sent, so there is no dns.partial_failure.
        let dns = FakeDns {
            v4: Ok(vec!["192.0.2.1".parse().unwrap()]),
            v6: Err(LookupError::Failed("SERVFAIL".into())),
        };
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let options = Options { family: Some(Family::Ipv4), ..options() };

        let report = quick_with(
            || Ok(dns),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(connector.asked().0, [v4]);
        assert_eq!(report.addresses, [v4]);
        assert_eq!(findings(&report), []);
    }

    #[tokio::test]
    async fn family_filter_without_addresses_of_that_family_aborts() {
        let dns = FakeDns { v4: Ok(vec!["192.0.2.1".parse().unwrap()]), v6: Err(LookupError::NoRecords) };
        let connector = FakeConnector::new(Err(ConnectError::NoAddresses));
        let options = Options { family: Some(Family::Ipv6), ..options() };

        let err = quick_with(
            || Ok(dns),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(err.to_string(), "DNS: 'example.com' has no AAAA records");
        assert!(connector.asked.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn bad_handshake_signature_follows_the_key_exchange_findings() {
        let identity = testkit::mismatched_key(&["example.com"]);
        let stores = trusting(&identity);
        let config = testkit::server_config_with_groups(identity, &[&TLS12], &[NamedGroup::X25519]);
        let (client, _server) = testkit::serve(config);
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let target = "example.com".parse().unwrap();

        let report =
            quick_with(|| Ok(dns_v4("192.0.2.1")), &connector, &target, &options(), &stores, now(), None)
                .await
                .unwrap();

        assert_eq!(ids(&report), ["kx.no_pq", "tls.bad_signature", "cert.self_signed"]);
        assert_eq!(findings(&report)[1].severity, Severity::Crit);
    }

    #[tokio::test]
    async fn chain_structure_findings_follow_the_strength_findings() {
        let pki = testkit::Pki::new(&["example.com"]);
        let mut identity = pki.identity(&[&pki.leaf, &pki.root, &pki.intermediate]);
        identity.chain[0] = testkit::small_rsa_key(&["example.com"]).chain.swap_remove(0);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        // The small-key leaf comes from another test PKI without key identifiers in the leaf, so the
        // intermediate of the same name counts as its issuer for the structure rules; its signature does not
        // verify, so the chain is untrusted.
        assert_eq!(ids(&report), ["cert.weak_key", "cert.chain_order", "cert.root_sent", "cert.untrusted"]);
    }

    #[tokio::test]
    async fn sent_root_and_wrong_order_are_reported() {
        let pki = testkit::Pki::new(&["example.com"]);
        let identity = pki.identity(&[&pki.leaf, &pki.root, &pki.intermediate]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.chain_order", "cert.root_sent"]);
        assert_eq!(report.worst_severity(), Some(Severity::Warn));
    }

    #[tokio::test]
    async fn leaf_without_intermediate_is_an_incomplete_chain() {
        let pki = testkit::Pki::new(&["example.com"]);
        let stores = trusting(&pki.identity(&[]));
        let (client, _server) = testkit::serve(testkit::server_config(pki.identity(&[&pki.leaf]), &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.chain_incomplete"]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
        assert!(endpoint(&report).trust.iter().all(|r| !r.trusted));
        let detail = findings(&report)[0].detail.clone().unwrap();
        assert!(detail.ends_with("; AIA not queried (--offline)"), "{detail}");
        assert_eq!(endpoint(&report).aia_fetched, []);
    }

    /// Runs a quick check of `example.com` against a server presenting `identity`.
    async fn check(identity: testkit::Identity, stores: &TrustStores) -> Report {
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let target = "example.com".parse().unwrap();
        quick_with(|| Ok(dns_v4("192.0.2.1")), &connector, &target, &options(), stores, now(), None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn stapled_ocsp_response_is_evaluated() {
        let pki = testkit::Pki::with_ocsp_url(&["example.com"], "http://ocsp.example.test/");
        let mut identity = pki.identity(&[&pki.leaf, &pki.intermediate]);
        let revoked = testkit::ocsp::Status::Revoked(time::macros::datetime!(2026-11-01 00:00 UTC), None);
        let response = testkit::ocsp::Response::new(
            revoked,
            time::macros::datetime!(2026-12-04 00:00 UTC),
            time::macros::datetime!(2026-12-11 00:00 UTC),
        );
        identity.ocsp = Some(pki.ocsp(&response));
        let stores = trusting(&identity);

        let report = check(identity, &stores).await;

        assert_eq!(ids(&report), ["cert.revoked"]);
        let endpoint = endpoint(&report);
        assert!(endpoint.handshake.ocsp_stapled);
        assert_eq!(endpoint.revocation.status, tls_check_model::RevocationStatus::Revoked);
        assert_eq!(endpoint.revocation.source, Some(tls_check_model::RevocationSource::OcspStapled));
    }

    #[tokio::test]
    async fn tls_extension_of_another_certificate_or_unreachable_is_explained() {
        let config = |names: &[&str]| testkit::server_config(testkit::self_signed(names), &[&TLS13]);
        let (client, _server) = testkit::serve(config(&["example.com"]));
        let (raw, _raw_server) = testkit::serve(config(&["example.com"]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]).then(raw, "192.0.2.1:443");
        let target: Target = "example.com".parse().unwrap();
        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target,
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            endpoint(&report).ct.extension_detail.as_deref(),
            Some("TLS extension not counted (the separate handshake requesting it got another certificate)")
        );

        let (client, _server) = testkit::serve(config(&["example.com"]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target,
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            endpoint(&report).ct.extension_detail.as_deref(),
            Some(
                "TLS extension not read (TLS 1.3: connect: no address to connect to; TLS 1.2: connect: no address \
                 to connect to)"
            )
        );
        assert!(!ids(&report).iter().any(|id| id.starts_with("ct.")), "not a finding");
    }

    #[tokio::test]
    async fn embedded_and_stapled_scts_are_counted() {
        let at = time::macros::datetime!(2026-06-01 00:00 UTC);
        let pki = testkit::Pki::with_scts(&["example.com"], &[testkit::ct::Sct::new([1; 32], at)]);
        let response = testkit::ocsp::Response {
            sct_list: Some(testkit::ct::sct_list(&[testkit::ct::Sct::new([2; 32], at)])),
            ..testkit::ocsp::Response::new(
                testkit::ocsp::Status::Good,
                time::macros::datetime!(2026-12-04 00:00 UTC),
                time::macros::datetime!(2026-12-11 00:00 UTC),
            )
        };
        let identity = testkit::Identity {
            ocsp: Some(pki.ocsp(&response)),
            ..pki.identity(&[&pki.leaf, &pki.intermediate])
        };
        let report = check(identity, &no_stores()).await;
        let endpoint = endpoint(&report);
        assert_eq!(endpoint.handshake.sct_count, Some(2));
        let sources: Vec<_> = endpoint.ct.scts.iter().map(|sct| (sct.source, sct.log_id.as_str())).collect();
        let (one, two) = (testkit::ct::base64(&[1; 32]), testkit::ct::base64(&[2; 32]));
        assert_eq!(
            sources,
            [
                (tls_check_model::SctSource::Embedded, one.as_str()),
                (tls_check_model::SctSource::OcspStapled, two.as_str())
            ]
        );
    }

    #[tokio::test]
    async fn offline_without_stapled_response_the_revocation_status_is_unknown() {
        let pki = testkit::Pki::with_ocsp_url(&["example.com"], "http://ocsp.example.test/");
        let identity = pki.identity(&[&pki.leaf, &pki.intermediate]);
        let stores = trusting(&identity);

        let report = check(identity, &stores).await;

        assert_eq!(ids(&report), ["ocsp.not_stapled"]);
        let revocation = &endpoint(&report).revocation;
        assert_eq!(revocation.status, tls_check_model::RevocationStatus::Unknown);
        assert_eq!(revocation.ocsp_responder.as_deref(), Some("http://ocsp.example.test/"));
        assert_eq!(revocation.detail.as_deref(), Some("not queried (--offline)"));
    }

    #[tokio::test]
    async fn trust_results_are_reported_per_store() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);

        let report = check(identity, &stores).await;

        assert_eq!(
            endpoint(&report).trust,
            [TrustStoreKind::System, TrustStoreKind::Mozilla].map(|store| TrustResult {
                store,
                trusted: true,
                anchor: Some("CN=Test Root".to_owned()),
                error: None,
            })
        );
    }

    #[tokio::test]
    async fn store_findings_belong_to_the_report_trust_findings_to_the_endpoint() {
        let pki = testkit::Pki::new(&["example.com"]);
        let identity = pki.identity(&[&pki.leaf, &pki.root, &pki.intermediate]);
        let unavailable = Finding::new(FindingId::CertSystemStoreUnavailable, Severity::Info, "unavailable");
        let stores = TrustStores {
            stores: vec![
                TrustStore::new(TrustStoreKind::System, &[]).unwrap(),
                TrustStore::new(TrustStoreKind::Mozilla, std::slice::from_ref(&pki.root)).unwrap(),
            ],
            findings: vec![unavailable],
        };

        let report = check(identity, &stores).await;

        assert_eq!(
            ids(&report),
            ["cert.system_store_unavailable", "cert.chain_order", "cert.root_sent", "cert.trust_mismatch"]
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.worst_severity(), Some(Severity::Warn));
    }

    #[tokio::test]
    async fn expired_intermediate_is_critical_once() {
        let pki = testkit::Pki::expired_intermediate(&["example.com"]);
        let identity = pki.identity(&[&pki.leaf, &pki.intermediate]);
        let stores = trusting(&identity);

        let report = check(identity, &stores).await;

        assert_eq!(ids(&report), ["cert.intermediate_expired"]);
        assert_eq!(findings(&report)[0].severity, Severity::Crit);
        assert!(endpoint(&report).trust.iter().all(|r| !r.trusted));
    }

    #[tokio::test]
    async fn trusted_self_signed_leaf_is_only_info() {
        let identity = testkit::self_signed(&["example.com"]);
        let stores = TrustStores {
            stores: vec![TrustStore::new(TrustStoreKind::Custom, &identity.chain).unwrap()],
            findings: Vec::new(),
        };

        let report = check(identity, &stores).await;

        assert_eq!(ids(&report), ["cert.self_signed"]);
        assert_eq!(report.worst_severity(), Some(Severity::Info));
        assert!(endpoint(&report).trust[0].trusted);
    }

    const SMTP_DIALOG: [testkit::Step; 5] = [
        testkit::Step::Send(b"220 mail.example ESMTP\r\n"),
        testkit::Step::Expect(b"EHLO localhost\r\n"),
        testkit::Step::Send(b"250-mail.example\r\n250 STARTTLS\r\n"),
        testkit::Step::Expect(b"STARTTLS\r\n"),
        testkit::Step::Send(b"220 go ahead\r\n"),
    ];

    /// Quick run of `target` against a server playing `steps` before the TLS handshake (certificate for
    /// `example.com`, accepting ALPN `h2`); returns the report (or error) and what the server observed.
    async fn check_starttls(
        target: &str,
        steps: &[testkit::Step],
        options: Options,
    ) -> (Result<Report, CheckError>, Option<testkit::ServedAfter>) {
        let identity = testkit::self_signed(&["example.com"]);
        let config = testkit::with_alpn(&testkit::server_config(identity, &[&TLS13]), &["h2"]);
        let (client, server) = testkit::serve_after(steps, config);
        let target: Target = target.parse().unwrap();
        let connector = FakeConnector::connected(client, &format!("192.0.2.1:{}", target.port), &[]);
        let result =
            quick_with(|| Ok(dns_v4("192.0.2.1")), &connector, &target, &options, &no_stores(), now(), None)
                .await;
        (result, server.await.unwrap().ok())
    }

    #[tokio::test]
    async fn well_known_starttls_ports_upgrade_before_the_handshake() {
        for target in ["example.com:25", "example.com:587"] {
            let (report, served) = check_starttls(target, &SMTP_DIALOG, options()).await;
            let report = report.unwrap();
            let served = served.unwrap();
            assert_eq!(served.received, testkit::expected(&SMTP_DIALOG), "{target}");
            assert_eq!(served.served.sni.as_deref(), Some("example.com"), "{target}");
            assert_eq!(endpoint(&report).handshake.version.name, "TLSv1.3", "{target}");
        }
    }

    #[tokio::test]
    async fn the_starttls_dialog_is_a_phase_before_the_handshake() {
        let (sink, events) = progress::tests::collecting();
        let options = Options { progress: Some(sink), ..options() };

        let (report, _) = check_starttls("example.com:25", &SMTP_DIALOG, options).await;

        report.unwrap();
        let ip = Some("192.0.2.1".parse().unwrap());
        let started: Vec<_> = phase_events(&events.lock().unwrap())
            .into_iter()
            .filter(|p| p.endpoint == ip && matches!(p.event, Event::Started(_)))
            .map(|p| p.event)
            .collect();
        assert_eq!(started[..3], [Phase::Connect, Phase::StartTls, Phase::Handshake].map(Event::Started));
    }

    #[tokio::test]
    async fn raw_sct_handshake_runs_the_starttls_dialog_too() {
        let config = testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (client, _server) = testkit::serve_after(&SMTP_DIALOG, std::sync::Arc::clone(&config));
        let (raw, raw_server) = testkit::serve_after(&SMTP_DIALOG, config);
        let connector = FakeConnector::connected(client, "192.0.2.1:25", &[]).then(raw, "192.0.2.1:25");
        let target: Target = "example.com:25".parse().unwrap();
        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target,
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(endpoint(&report).ct.extension_detail, None);
        // the server saw the dialog; the raw handshake is never completed
        let _ = raw_server.await.unwrap();
        assert!(connector.results.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn custom_ehlo_name_is_sent() {
        let steps = [
            testkit::Step::Send(b"220 mail.example ESMTP\r\n"),
            testkit::Step::Expect(b"EHLO client.example\r\n"),
            testkit::Step::Send(b"250-mail.example\r\n250 STARTTLS\r\n"),
            testkit::Step::Expect(b"STARTTLS\r\n"),
            testkit::Step::Send(b"220 go ahead\r\n"),
        ];
        let options = Options { ehlo_name: "client.example".to_owned(), ..options() };
        let (report, served) = check_starttls("example.com:25", &steps, options).await;
        report.unwrap();
        assert_eq!(served.unwrap().received, testkit::expected(&steps));
    }

    /// XMPP stream header to `domain`, the features offering STARTTLS, `<starttls/>`, `<proceed/>`.
    fn xmpp_dialog(header: &'static [u8]) -> [testkit::Step; 5] {
        [
            testkit::Step::Expect(header),
            testkit::Step::Send(
                b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
            ),
            testkit::Step::Send(
                b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>",
            ),
            testkit::Step::Expect(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
            testkit::Step::Send(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
        ]
    }

    #[tokio::test]
    async fn explicit_starttls_on_another_port_without_default_alpn() {
        let steps = xmpp_dialog(
            b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' \
              xmlns:stream='http://etherx.jabber.org/streams' to='example.com' version='1.0'>",
        );
        let options = Options { starttls: StartTlsMode::Protocol(StartTls::Xmpp), ..options() };
        let (report, served) = check_starttls("example.com:443", &steps, options).await;
        report.unwrap();
        let served = served.unwrap();
        assert_eq!(served.received, testkit::expected(&steps));
        assert_eq!(served.served.offered_alpn, Vec::<Vec<u8>>::new());
    }

    #[tokio::test]
    async fn xmpp_domain_follows_sni() {
        let steps = xmpp_dialog(
            b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' \
              xmlns:stream='http://etherx.jabber.org/streams' to='example.com' version='1.0'>",
        );
        let options = Options { sni: Sni::Name("example.com".to_owned()), ..options() };
        let (report, served) = check_starttls("xmpp.example.net:5222", &steps, options).await;
        report.unwrap();
        assert_eq!(served.unwrap().received, testkit::expected(&steps));
    }

    #[tokio::test]
    async fn no_starttls_uses_direct_tls_on_well_known_ports() {
        let options = Options { starttls: StartTlsMode::Off, ..options() };
        let (report, served) = check_starttls("example.com:25", &[], options).await;
        report.unwrap();
        assert_eq!(served.unwrap().received, Vec::<u8>::new());
    }

    /// SMTP server whose `EHLO` reply lacks `STARTTLS`.
    const SMTP_WITHOUT_STARTTLS: [testkit::Step; 3] = [
        testkit::Step::Send(b"220 mail.example ESMTP\r\n"),
        testkit::Step::Expect(b"EHLO localhost\r\n"),
        testkit::Step::Send(b"250 mail.example\r\n"),
    ];

    #[tokio::test]
    async fn starttls_not_offered_is_a_critical_finding_of_a_failed_endpoint() {
        let (result, _) = check_starttls("example.com:25", &SMTP_WITHOUT_STARTTLS, options()).await;
        let report = result.unwrap();

        assert_eq!(report.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        let [Endpoint::Failed(failed)] = report.endpoints.as_slice() else {
            panic!("{:?}", report.endpoints)
        };
        assert_eq!(failed.peer, "192.0.2.1:25".parse().unwrap());
        assert_eq!(failed.error.kind, ErrorKind::StartTls);
        assert_eq!(failed.error.message, "STARTTLS: not offered by the server: \"250 mail.example\"");
        assert_eq!(
            report.findings,
            [Finding::new(
                FindingId::StarttlsNotOffered,
                Severity::Crit,
                "192.0.2.1:25 does not offer STARTTLS"
            )
            .with_detail("smtp reply: \"250 mail.example\"; clients cannot upgrade this connection to TLS")]
        );
        assert_eq!(report.worst_severity(), Some(Severity::Crit));
    }

    #[tokio::test]
    async fn other_starttls_failures_are_check_errors() {
        let steps = [testkit::Step::Send(b"554 go away\r\n")];
        let (result, _) = check_starttls("example.com:25", &steps, options()).await;
        let error = result.unwrap_err();
        assert!(matches!(error, CheckError::StartTls(StartTlsError::Unexpected(_))), "{error:?}");
        assert_eq!(error.kind(), ErrorKind::StartTls);
    }

    #[tokio::test]
    async fn all_ips_reports_starttls_not_offered_per_address() {
        let config = || testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (offering, _s1) = testkit::serve_after(&SMTP_DIALOG, config());
        let (refusing, _s2) = testkit::serve_after(&SMTP_WITHOUT_STARTTLS, config());
        let connector =
            PerAddressConnector::new().serving("192.0.2.1", offering).serving("192.0.2.2", refusing);
        let lookup = dns(&["192.0.2.1", "192.0.2.2"], &[]);
        let target: Target = "example.com:25".parse().unwrap();

        let report = quick_with(|| Ok(lookup), &connector, &target, &all_ips(), &no_stores(), now(), None)
            .await
            .unwrap();

        assert_eq!(status(&report), [("192.0.2.1:25".into(), true), ("192.0.2.2:25".into(), false)]);
        let global: Vec<_> = report.findings.iter().map(|f| (f.id.as_str(), f.severity)).collect();
        assert_eq!(global, [("starttls.not_offered", Severity::Crit)]);
        assert_eq!(report.findings[0].title, "192.0.2.2:25 does not offer STARTTLS");
    }

    #[tokio::test]
    async fn all_ips_with_starttls_not_offered_anywhere_is_a_report() {
        let config = || testkit::server_config(testkit::self_signed(&["example.com"]), &[&TLS13]);
        let (first, _s1) = testkit::serve_after(&SMTP_WITHOUT_STARTTLS, config());
        let (second, _s2) = testkit::serve_after(&SMTP_WITHOUT_STARTTLS, config());
        let connector = PerAddressConnector::new().serving("192.0.2.1", first).serving("192.0.2.2", second);
        let lookup = dns(&["192.0.2.1", "192.0.2.2"], &[]);
        let target: Target = "example.com:25".parse().unwrap();

        let report = quick_with(|| Ok(lookup), &connector, &target, &all_ips(), &no_stores(), now(), None)
            .await
            .unwrap();

        assert_eq!(status(&report), [("192.0.2.1:25".into(), false), ("192.0.2.2:25".into(), false)]);
        assert_eq!(ids(&report), ["starttls.not_offered", "starttls.not_offered"]);
    }

    #[test]
    fn starttls_mode_selects_the_protocol() {
        assert_eq!(StartTlsMode::Auto.protocol(25), Some(StartTls::Smtp));
        assert_eq!(StartTlsMode::Auto.protocol(443), None);
        assert_eq!(StartTlsMode::Off.protocol(25), None);
        assert_eq!(StartTlsMode::Protocol(StartTls::Ldap).protocol(443), Some(StartTls::Ldap));
    }

    #[tokio::test]
    async fn ip_target_is_not_resolved() {
        let identity = testkit::self_signed(&["192.0.2.9"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.9:443", &[]);

        let report = quick_with(
            no_resolver,
            &connector,
            &"192.0.2.9".parse().unwrap(),
            &options(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.addresses, ["192.0.2.9".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_server_bounds_the_raw_sct_handshake_by_the_timeout_per_hello() {
        let identity = testkit::self_signed(&["192.0.2.9"]);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        // Both raw hellos (TLS 1.3, then TLS 1.2) go to servers that accept the connection but never answer.
        let (silent13, _s13) = tokio::io::duplex(1 << 16);
        let (silent12, _s12) = tokio::io::duplex(1 << 16);
        let connector = FakeConnector::connected(client, "192.0.2.9:443", &[])
            .then(silent13, "192.0.2.9:443")
            .then(silent12, "192.0.2.9:443");
        let started = tokio::time::Instant::now();

        let report = quick_with(
            no_resolver,
            &connector,
            &"192.0.2.9".parse().unwrap(),
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(started.elapsed(), 2 * TIMEOUT);
        let detail = endpoint(&report).ct.extension_detail.as_deref().unwrap();
        assert!(detail.ends_with("TLS 1.3: no answer (timeout); TLS 1.2: no answer (timeout))"), "{detail}");
    }

    /// Resolver factory for runs that must not resolve anything (not even create a resolver).
    fn no_resolver() -> Result<FakeDns, DnsError> {
        panic!("no resolver must be created")
    }

    #[tokio::test]
    async fn pinned_ip_replaces_resolution_and_keeps_the_hostname() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let stores = trusting(&identity);
        let (client, server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.7:8443", &[]);
        let options = Options { ip: Some("192.0.2.7".parse().unwrap()), ..options() };
        let target: Target = "example.com:8443".parse().unwrap();

        let report =
            quick_with(no_resolver, &connector, &target, &options, &stores, now(), None).await.unwrap();

        let pinned: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(connector.asked(), (vec![pinned], 8443, TIMEOUT));
        assert_eq!(report.target, target);
        assert_eq!(report.addresses, [pinned]);
        assert_eq!(endpoint(&report).handshake.sni.as_deref(), Some("example.com"));
        assert_eq!(server.await.unwrap().unwrap().sni.as_deref(), Some("example.com"));
        // Verified against the hostname: the certificate matches, nothing to report.
        assert_eq!(findings(&report), []);
    }

    #[tokio::test]
    async fn pinned_ip_verifies_the_hostname_not_the_ip() {
        let identity = testkit::with_intermediate(&["other.example"]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.7:443", &[]);
        let options = Options { ip: Some("192.0.2.7".parse().unwrap()), ..options() };

        let report = quick_with(
            no_resolver,
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.hostname_mismatch"]);
        assert!(findings(&report)[0].title.contains("example.com"), "{}", findings(&report)[0].title);
    }

    #[tokio::test]
    async fn pinned_ip_with_custom_sni_sends_and_verifies_the_sni() {
        let identity = testkit::with_intermediate(&["internal.example"]);
        let stores = trusting(&identity);
        let (client, server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "[2001:db8::7]:443", &[]);
        let options = Options {
            ip: Some("2001:db8::7".parse().unwrap()),
            sni: Sni::Name("internal.example".into()),
            ..options()
        };

        let report = quick_with(
            no_resolver,
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(connector.asked().0, ["2001:db8::7".parse::<IpAddr>().unwrap()]);
        assert_eq!(server.await.unwrap().unwrap().sni.as_deref(), Some("internal.example"));
        assert_eq!(findings(&report), []);
    }

    #[tokio::test]
    async fn pinned_ip_overrides_an_ip_target() {
        let identity = testkit::self_signed(&["192.0.2.9"]);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.7:443", &[]);
        let options = Options { ip: Some("192.0.2.7".parse().unwrap()), ..options() };

        let report = quick_with(
            no_resolver,
            &connector,
            &"192.0.2.9".parse().unwrap(),
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(connector.asked().0, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert!(!ids(&report).contains(&"cert.hostname_mismatch"), "{:?}", ids(&report));
    }

    #[tokio::test]
    async fn resolver_creation_failure_aborts_name_targets() {
        let connector = FakeConnector::new(Err(ConnectError::NoAddresses));

        let err = quick_with(
            || Err::<FakeDns, _>(DnsError::Config("no config".into())),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, CheckError::Dns(DnsError::Config(_))), "{err:?}");
        assert!(connector.asked.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn dns_failure_aborts() {
        let dns = FakeDns { v4: Err(LookupError::NxDomain), v6: Err(LookupError::NxDomain) };
        let connector = FakeConnector::new(Err(ConnectError::NoAddresses));

        let err = quick_with(
            || Ok(dns),
            &connector,
            &"nope.example".parse().unwrap(),
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, CheckError::Dns(DnsError::NxDomain { .. })), "{err:?}");
        assert_eq!(err.to_string(), "DNS: 'nope.example' does not exist (NXDOMAIN)");
        assert!(connector.asked.lock().unwrap().is_none());
    }

    /// Never answers any query.
    struct HangingDns;

    impl Lookup for HangingDns {
        async fn ipv4(&self, _name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            std::future::pending().await
        }
        async fn ipv6(&self, _name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dns_queries_are_limited_by_the_timeout() {
        let connector = FakeConnector::new(Err(ConnectError::NoAddresses));
        let options = Options { timeout: Duration::from_millis(800), ..options() };
        let started = tokio::time::Instant::now();

        let err = quick_with(
            || Ok(HangingDns),
            &connector,
            &"slow.example".parse().unwrap(),
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(started.elapsed(), Duration::from_millis(800));
        assert_eq!(
            err.to_string(),
            "DNS: resolving 'slow.example' failed: timed out after 800ms; timed out after 800ms"
        );
        assert!(connector.asked.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn all_ips_checks_every_address() {
        let pki = testkit::Pki::new(&["example.com"]);
        let identity = || pki.identity(&[&pki.leaf, &pki.intermediate]);
        let stores = trusting(&identity());
        let (first, _s1) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let (second, _s2) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let connector = PerAddressConnector::new().serving("192.0.2.1", first).serving("2001:db8::1", second);
        let target: Target = "example.com".parse().unwrap();

        let report = quick_with(
            || Ok(dns(&["192.0.2.1"], &["2001:db8::1"])),
            &connector,
            &target,
            &all_ips(),
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        // resolve() interleaves IPv6 first; each address is connected to on its own
        let addresses: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        assert_eq!(report.addresses, addresses);
        let mut asked = connector.asked();
        asked.sort();
        assert_eq!(asked, [vec![addresses[1]], vec![addresses[0]]]);
        assert_eq!(status(&report), [("[2001:db8::1]:443".into(), true), ("192.0.2.1:443".into(), true)]);
        assert_eq!(ids(&report), Vec::<&str>::new());
    }

    #[tokio::test]
    async fn full_mode_checks_every_address() {
        let identity = || testkit::self_signed(&["example.com"]);
        let (first, _s1) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let (second, _s2) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let connector = PerAddressConnector::new().serving("192.0.2.1", first).serving("192.0.2.2", second);
        let target: Target = "example.com".parse().unwrap();
        let options = Options { full: true, ..options() };

        let report = quick_with(
            || Ok(dns(&["192.0.2.1", "192.0.2.2"], &[])),
            &connector,
            &target,
            &options,
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(status(&report), [("192.0.2.1:443".into(), true), ("192.0.2.2:443".into(), true)]);
    }

    #[tokio::test]
    async fn full_mode_with_a_pinned_address_checks_only_that_one() {
        let identity = testkit::self_signed(&["example.com"]);
        let (stream, _s) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = PerAddressConnector::new().serving("192.0.2.2", stream);
        let target: Target = "example.com".parse().unwrap();
        let options = Options { full: true, ip: Some("192.0.2.2".parse().unwrap()), ..options() };

        let report =
            quick_with(no_resolver, &connector, &target, &options, &no_stores(), now(), None).await.unwrap();

        assert_eq!(status(&report), [("192.0.2.2:443".into(), true)]);
    }

    #[tokio::test]
    async fn a_single_connection_at_a_time_suffices() {
        // The main handshake's connection must be closed before the raw SCT handshake waits for its permit.
        let identity = || testkit::self_signed(&["example.com"]);
        let (first, _s1) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let (second, _s2) = testkit::serve(testkit::server_config(identity(), &[&TLS13]));
        let connector = PerAddressConnector::new().serving("192.0.2.1", first).serving("192.0.2.2", second);
        let target: Target = "example.com".parse().unwrap();
        let options = Options { max_connections: NonZeroUsize::MIN, ..all_ips() };

        let stores = no_stores();
        let run = quick_with(
            || Ok(dns(&["192.0.2.1", "192.0.2.2"], &[])),
            &connector,
            &target,
            &options,
            &stores,
            now(),
            None,
        );
        let report = tokio::time::timeout(TIMEOUT, run).await.expect("no deadlock").unwrap();

        assert_eq!(status(&report), [("192.0.2.1:443".into(), true), ("192.0.2.2:443".into(), true)]);
    }

    #[tokio::test]
    async fn all_ips_reports_failed_addresses_and_differences() {
        let identity = testkit::with_intermediate(&["example.com"]);
        let other = testkit::with_intermediate(&["example.com"]);
        let (tls13, _s1) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let (tls12, _s2) = testkit::serve(testkit::server_config(other, &[&TLS12]));
        let smtp = testkit::serve_bytes(b"220 smtp.example.com ESMTP\r\n");
        let connector = PerAddressConnector::new()
            .serving("192.0.2.1", tls13)
            .unreachable("192.0.2.2")
            .serving("192.0.2.3", tls12)
            .serving("192.0.2.4", smtp);
        let lookup = dns(&["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"], &[]);
        let target: Target = "example.com".parse().unwrap();

        let report = quick_with(|| Ok(lookup), &connector, &target, &all_ips(), &no_stores(), now(), None)
            .await
            .unwrap();

        assert_eq!(
            status(&report),
            [
                ("192.0.2.1:443".into(), true),
                ("192.0.2.2:443".into(), false),
                ("192.0.2.3:443".into(), true),
                ("192.0.2.4:443".into(), false)
            ]
        );
        let Endpoint::Failed(unreachable) = &report.endpoints[1] else { panic!() };
        assert_eq!(unreachable.error.kind, ErrorKind::Connect);
        assert_eq!(unreachable.error.message, "connect: 192.0.2.2:443: timed out after 5s");
        let Endpoint::Failed(not_tls) = &report.endpoints[3] else { panic!() };
        assert_eq!(not_tls.error.kind, ErrorKind::Handshake);
        // report-level findings: failed addresses, then the differences between the checked ones
        let global: Vec<_> = report.findings.iter().map(|f| (f.id.as_str(), f.severity)).collect();
        assert_eq!(
            global,
            [
                ("ip.failed", Severity::Warn),
                ("ip.failed", Severity::Warn),
                ("ip.version_mismatch", Severity::Warn),
                ("ip.cipher_mismatch", Severity::Info),
                ("ip.leaf_mismatch", Severity::Info)
            ]
        );
        assert_eq!(report.findings[0].title, "192.0.2.2:443 could not be checked");
        assert_eq!(
            report.findings[0].detail.as_deref(),
            Some("connect: 192.0.2.2:443: timed out after 5s; clients using this address cannot connect")
        );
        assert_eq!(
            report.findings[2].detail.as_deref(),
            Some("TLSv1.3: 192.0.2.1:443; TLSv1.2: 192.0.2.3:443")
        );
    }

    #[tokio::test]
    async fn all_ips_fails_when_every_address_fails() {
        let connector = PerAddressConnector::new().unreachable("192.0.2.1").unreachable("192.0.2.2");
        let lookup = dns(&["192.0.2.1", "192.0.2.2"], &[]);
        let target: Target = "example.com".parse().unwrap();

        let err = quick_with(|| Ok(lookup), &connector, &target, &all_ips(), &no_stores(), now(), None)
            .await
            .unwrap_err();

        assert!(matches!(err, CheckError::Connect(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "connect: no address reachable (192.0.2.1:443: timed out after 5s; 192.0.2.2:443: timed out after 5s)"
        );

        let smtp = testkit::serve_bytes(b"220 smtp.example.com ESMTP\r\n");
        let connector = PerAddressConnector::new().unreachable("192.0.2.1").serving("192.0.2.2", smtp);
        let lookup = dns(&["192.0.2.1", "192.0.2.2"], &[]);

        let err = quick_with(|| Ok(lookup), &connector, &target, &all_ips(), &no_stores(), now(), None)
            .await
            .unwrap_err();

        // not all unreachable: the first address's error
        assert_eq!(err.to_string(), "connect: 192.0.2.1:443: timed out after 5s");
    }

    #[tokio::test]
    async fn connect_failure_aborts() {
        let failed =
            FailedAttempt { addr: "192.0.2.1:443".parse().unwrap(), error: AttemptError::Timeout(TIMEOUT) };
        let connector = FakeConnector::new(Err(ConnectError::AllFailed(vec![failed])));

        let err = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, CheckError::Connect(_)), "{err:?}");
        assert_eq!(err.to_string(), "connect: 192.0.2.1:443: timed out after 5s");
    }

    #[tokio::test]
    async fn handshake_failure_aborts() {
        let client = testkit::serve_bytes(b"220 smtp.example.com ESMTP\r\n");
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);

        let err = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, CheckError::Handshake(_)), "{err:?}");
        assert!(err.to_string().starts_with("TLS handshake:"), "{err}");
    }

    #[tokio::test]
    async fn full_mode_scans_an_endpoint_whose_handshake_fails() {
        let client = testkit::serve_bytes(b"220 smtp.example.com ESMTP\r\n");
        // The probe connections fail: every version is unknown.
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let options = Options { full: true, ..options() };
        let target = "example.com".parse().unwrap();

        let report =
            quick_with(|| Ok(dns_v4("192.0.2.1")), &connector, &target, &options, &no_stores(), now(), None)
                .await
                .unwrap();

        let [Endpoint::Failed(failed)] = &report.endpoints[..] else { panic!("{:?}", report.endpoints) };
        assert_eq!(failed.error.kind, ErrorKind::Handshake);
        let scan = failed.scan.as_ref().unwrap();
        assert_eq!(scan.versions.len(), 6);
        assert!(scan.versions.iter().all(|v| v.support == Support::Unknown), "{scan:?}");
        assert_eq!(ids(&report), ["tls.handshake_failed", "scan.incomplete"]);
        let finding = &report.findings[0];
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "192.0.2.1:443: TLS handshake failed");
        assert!(finding.detail.as_deref().unwrap().starts_with("TLS handshake: "), "{finding:?}");
    }

    #[test]
    fn host_header_brackets_ipv6_and_omits_port_443() {
        assert_eq!(host_header(&Host::Name("example.com".into()), 443), "example.com");
        assert_eq!(host_header(&Host::Name("example.com".into()), 8443), "example.com:8443");
        assert_eq!(host_header(&Host::Ip("192.0.2.1".parse().unwrap()), 443), "192.0.2.1");
        assert_eq!(host_header(&Host::Ip("2001:db8::1".parse().unwrap()), 8443), "[2001:db8::1]:8443");
    }

    #[test]
    fn runtime_error_message() {
        let err = CheckError::Runtime(io::Error::other("boom"));
        assert_eq!(err.to_string(), "cannot start the async runtime: boom");
    }

    #[test]
    fn quick_blocking_over_loopback() {
        let identity = testkit::with_intermediate(&["127.0.0.1"]);
        let ca_file =
            testkit::temp_file("loopback-ca.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
        let port = testkit::serve_loopback(testkit::server_config(identity, &[&TLS13]));
        let target: Target = format!("127.0.0.1:{port}").parse().unwrap();
        let options = Options { ca_file: Some(ca_file), ..options() };

        let (sink, events) = progress::tests::collecting();
        let options = Options { progress: Some(sink), ..options };

        let report = quick_blocking(&target, &options).unwrap();

        let events = events.lock().unwrap();
        progress::tests::assert_balanced(&events);
        assert_eq!(
            events[..2],
            [Event::Started(Phase::TrustStore), Event::Finished(Phase::TrustStore)]
                .map(|event| Progress { endpoint: None, event })
        );
        assert!(
            !events.iter().any(|p| p.event == Event::Started(Phase::Dns)),
            "an IP target is not resolved"
        );
        assert_eq!(endpoint(&report).peer, SocketAddr::from(([127, 0, 0, 1], port)));
        assert_eq!(endpoint(&report).handshake.version.name, "TLSv1.3");
        assert_eq!(findings(&report), []);
        assert_eq!(endpoint(&report).trust.len(), 1);
        assert_eq!(endpoint(&report).trust[0].store, TrustStoreKind::Custom);
    }

    /// The grade comes last, after CAA and DANE, in full mode only. Needs local port binding.
    #[test]
    fn full_mode_grades_the_report() {
        let identity = testkit::with_intermediate(&["127.0.0.1"]);
        let ca_file =
            testkit::temp_file("grade-ca.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
        let port = testkit::serve_loopback_many(testkit::server_config(identity, &[&TLS12]));
        let target: Target = format!("127.0.0.1:{port}").parse().unwrap();
        let options = Options { ca_file: Some(ca_file), full: true, ..options() };

        let report = quick_blocking(&target, &options).unwrap();

        assert_eq!(report.grade, Some(Grade::AMinus), "{:?}", findings(&report));
        assert!(
            report.grade_caps.contains(&GradeCap { id: FindingId::ProtoNoTls13, grade: Grade::AMinus }),
            "{:?}",
            report.grade_caps
        );
    }

    /// Needs local port binding (not available in every sandbox).
    #[tokio::test]
    async fn full_mode_scans_the_endpoint_with_the_raw_prober() {
        let identity = testkit::self_signed(&["localhost"]);
        let port = testkit::serve_loopback_many(testkit::server_config(identity, &[&TLS12, &TLS13]));
        let target: Target = format!("localhost:{port}").parse().unwrap();
        let options = Options { full: true, ip: Some([127, 0, 0, 1].into()), ..options() };

        let report =
            quick_with(no_resolver, &Tcp, &target, &options, &no_stores(), now(), None).await.unwrap();

        let scan = endpoint(&report).scan.as_ref().unwrap();
        let support: Vec<_> = scan.versions.iter().map(|v| (v.version.name.as_str(), v.support)).collect();
        assert_eq!(
            support,
            [
                ("SSLv2", Support::NotSupported),
                ("SSLv3", Support::NotSupported),
                ("TLSv1.0", Support::NotSupported),
                ("TLSv1.1", Support::NotSupported),
                ("TLSv1.2", Support::Supported),
                ("TLSv1.3", Support::Supported),
            ]
        );
        let tls13 = &scan.versions[5];
        let mut suites: Vec<_> = tls13.cipher_suites.as_ref().unwrap().values.iter().map(|s| s.id).collect();
        suites.sort_unstable();
        assert_eq!(suites, [0x1301, 0x1302, 0x1303]);
        assert!(
            tls13.groups.as_ref().unwrap().values.iter().any(|g| g.name == "X25519MLKEM768"),
            "{tls13:?}"
        );
        assert!(
            tls13
                .signature_schemes
                .as_ref()
                .unwrap()
                .values
                .iter()
                .any(|s| s.name == "ecdsa_secp256r1_sha256")
        );
        let tls12 = &scan.versions[4];
        assert!(tls12.cipher_suites.as_ref().unwrap().values.iter().any(|s| s.id == 0xc02b), "{tls12:?}");
        assert_eq!(
            tls12.renegotiation,
            Some(Renegotiation { secure: Some(true), compression_method: Some(0), detail: None })
        );
        assert!(!ids(&report).contains(&"scan.incomplete"), "{:?}", findings(&report));
        // No HTTP target (no ALPN, not an HTTPS port): no HSTS request.
        assert_eq!(endpoint(&report).hsts, None);
    }

    /// Needs local port binding (not available in every sandbox).
    #[tokio::test]
    async fn full_mode_derives_risk_findings_from_the_scan() {
        let identity = testkit::self_signed(&["localhost"]);
        let port = testkit::serve_loopback_many(testkit::server_config(identity, &[&TLS12]));
        let target: Target = format!("localhost:{port}").parse().unwrap();
        let options = Options { full: true, ip: Some([127, 0, 0, 1].into()), ..options() };

        let report =
            quick_with(no_resolver, &Tcp, &target, &options, &no_stores(), now(), None).await.unwrap();

        let finding = endpoint(&report).findings.iter().find(|f| f.id == FindingId::ProtoNoTls13);
        assert_eq!(
            finding.map(|f| f.title.as_str()),
            Some("TLS 1.3 not supported"),
            "{:?}",
            findings(&report)
        );
        assert!(!report.findings.iter().any(|f| f.id == FindingId::ProtoNoTls13), "{report:?}");
    }

    /// An HTTP server (ALPN `http/1.1`) with a short HSTS `max-age`. Needs local port binding.
    #[tokio::test]
    async fn full_mode_reads_the_hsts_header_of_http_targets() {
        let identity = testkit::self_signed(&["localhost"]);
        let config = testkit::with_alpn(&testkit::server_config(identity, &[&TLS13]), &["http/1.1"]);
        let port = testkit::serve_loopback_http(
            config,
            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=86400; includeSubDomains\r\n\r\n",
        );
        let target: Target = format!("localhost:{port}").parse().unwrap();
        let options = Options {
            full: true,
            ip: Some([127, 0, 0, 1].into()),
            alpn: Some(vec!["http/1.1".into()]),
            ..options()
        };

        let (sink, events) = progress::tests::collecting();
        let options = Options { progress: Some(sink), ..options };

        let report =
            quick_with(no_resolver, &Tcp, &target, &options, &no_stores(), now(), None).await.unwrap();

        let events = events.lock().unwrap();
        progress::tests::assert_balanced(&events);
        for phase in
            [Phase::Version(ProtocolVersion::Tls13), Phase::CipherSuites(ProtocolVersion::Tls13), Phase::Hsts]
        {
            assert!(
                events.contains(&Progress {
                    endpoint: Some([127, 0, 0, 1].into()),
                    event: Event::Started(phase)
                }),
                "{phase:?} missing: {events:?}"
            );
        }
        let count = |f: fn(&Connection) -> bool| {
            events.iter().filter(|p| matches!(&p.event, Event::Connection(c) if f(c))).count()
        };
        assert_eq!(
            count(|c| matches!(c, Connection::Opened(_))),
            count(|c| matches!(c, Connection::Closed(_)))
        );
        let hsts = endpoint(&report).hsts.as_ref().unwrap();
        assert_eq!(hsts.status, Some(200));
        assert_eq!(hsts.max_age, Some(86_400));
        assert!(hsts.include_subdomains);
        assert!(ids(&report).contains(&"hsts.short_max_age"), "{:?}", findings(&report));
    }

    #[tokio::test]
    async fn quick_mode_does_not_request_hsts() {
        let identity = testkit::self_signed(&["localhost"]);
        let config = testkit::with_alpn(&testkit::server_config(identity, &[&TLS13]), &["http/1.1"]);
        let port = testkit::serve_loopback_http(config, b"HTTP/1.1 200 OK\r\n\r\n");
        let target: Target = format!("localhost:{port}").parse().unwrap();
        let options =
            Options { ip: Some([127, 0, 0, 1].into()), alpn: Some(vec!["http/1.1".into()]), ..options() };

        let report =
            quick_with(no_resolver, &Tcp, &target, &options, &no_stores(), now(), None).await.unwrap();

        assert_eq!(endpoint(&report).hsts, None);
        assert!(!ids(&report).iter().any(|id| id.starts_with("hsts.")), "{:?}", findings(&report));
    }

    /// A raw server speaking only TLS 1.0 with `TLS_RSA_WITH_AES_128_CBC_SHA`: rustls cannot connect, the
    /// scan's risks are report-level findings naming the address. Needs local port binding.
    #[tokio::test]
    async fn full_mode_risks_of_a_failed_endpoint_name_the_address() {
        let server = testkit::raw::Scripted::responding(|_, hello| {
            let client_version = u16::from_be_bytes([hello[9], hello[10]]);
            if client_version == 0x0301 && testkit::raw::sent_suites(hello).contains(&0x002f) {
                testkit::raw::Reply::Bytes(testkit::raw::server_hello(0x0301, 0x002f))
            } else {
                testkit::raw::Reply::Bytes(testkit::raw::alert(70))
            }
        });
        let port = server.serve_loopback();
        let target: Target = format!("localhost:{port}").parse().unwrap();
        let options = Options { full: true, ip: Some([127, 0, 0, 1].into()), ..options() };

        let report =
            quick_with(no_resolver, &Tcp, &target, &options, &no_stores(), now(), None).await.unwrap();

        assert!(matches!(report.endpoints[..], [Endpoint::Failed(_)]), "{:?}", report.endpoints);
        let titles: Vec<_> = report.findings.iter().map(|f| (f.id.as_str(), f.title.as_str())).collect();
        let peer = format!("127.0.0.1:{port}");
        for (id, title) in [
            ("proto.legacy_tls", "Deprecated TLS versions supported: TLSv1.0"),
            ("proto.no_tls13", "TLS 1.3 not supported"),
            ("cipher.beast", "CBC cipher suites with SSLv3/TLS 1.0 (BEAST)"),
        ] {
            let expected = format!("{peer}: {title}");
            assert!(titles.contains(&(id, expected.as_str())), "{expected}: {titles:?}");
        }
    }

    #[tokio::test]
    async fn quick_mode_does_not_scan() {
        let identity = testkit::self_signed(&["example.com"]);
        let (stream, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(stream, "192.0.2.1:443", &[]);
        let target: Target = "example.com".parse().unwrap();

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &target,
            &options(),
            &no_stores(),
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(endpoint(&report).scan, None);
    }

    /// Needs local port binding (not available in every sandbox).
    #[tokio::test]
    async fn online_the_ocsp_responder_is_queried() {
        let listener = testkit::HttpListener::bind();
        let url = format!("http://127.0.0.1:{}/ocsp", listener.port());
        let pki = testkit::Pki::with_ocsp_url(&["example.com"], &url);
        let response = testkit::ocsp::Response::new(
            testkit::ocsp::Status::Good,
            time::macros::datetime!(2026-12-04 00:00 UTC),
            time::macros::datetime!(2026-12-11 00:00 UTC),
        );
        let responder = listener.respond(200, "application/ocsp-response", pki.ocsp(&response));
        let identity = pki.identity(&[&pki.leaf, &pki.intermediate]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let options = Options { policy: Policy::Online, ..options() };

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["ocsp.not_stapled"]);
        let revocation = &endpoint(&report).revocation;
        assert_eq!(revocation.status, tls_check_model::RevocationStatus::Good);
        assert_eq!(revocation.source, Some(tls_check_model::RevocationSource::OcspResponder));
        let exchange = responder.join().unwrap();
        assert_eq!(exchange.request_line, "POST /ocsp HTTP/1.1");
        assert_eq!(exchange.body, cert::ocsp_request(&pki.leaf, &pki.intermediate).unwrap());
    }

    /// Needs local port binding (not available in every sandbox).
    #[tokio::test]
    async fn online_the_crl_is_downloaded_without_ocsp_responder() {
        let listener = testkit::HttpListener::bind();
        let url = format!("http://127.0.0.1:{}/1.crl", listener.port());
        let pki = testkit::Pki::with_crl_url(&["example.com"], &url);
        let crl = testkit::crl::Crl {
            leaf_revoked: Some((time::macros::datetime!(2026-11-01 08:00 UTC), Some(1))),
            ..testkit::crl::Crl::new(
                time::macros::datetime!(2026-12-04 00:00 UTC),
                time::macros::datetime!(2026-12-11 00:00 UTC),
            )
        };
        let server = listener.respond(200, "application/pkix-crl", pki.crl(&crl));
        let identity = pki.identity(&[&pki.leaf, &pki.intermediate]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let options = Options { policy: Policy::Online, ..options() };

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(ids(&report), ["cert.revoked"]);
        let revocation = &endpoint(&report).revocation;
        assert_eq!(revocation.status, tls_check_model::RevocationStatus::Revoked);
        assert_eq!(revocation.source, Some(tls_check_model::RevocationSource::Crl));
        assert_eq!(revocation.crl_distribution_point.as_deref(), Some(url.as_str()));
        assert_eq!(server.join().unwrap().request_line, "GET /1.crl HTTP/1.1");
    }

    /// Needs local port binding (not available in every sandbox).
    #[tokio::test]
    async fn online_a_missing_intermediate_is_fetched_via_aia_and_used_for_ocsp() {
        let aia = testkit::HttpListener::bind();
        let aia_url = format!("http://127.0.0.1:{}/intermediate.crt", aia.port());
        let ocsp = testkit::HttpListener::bind();
        let ocsp_url = format!("http://127.0.0.1:{}/ocsp", ocsp.port());
        let pki = testkit::Pki::with_ca_issuers_and_ocsp(&["example.com"], &aia_url, &ocsp_url);
        let aia = aia.respond(200, "application/pkix-cert", pki.intermediate.to_vec());
        let response = testkit::ocsp::Response::new(
            testkit::ocsp::Status::Good,
            time::macros::datetime!(2026-12-04 00:00 UTC),
            time::macros::datetime!(2026-12-11 00:00 UTC),
        );
        let ocsp = ocsp.respond(200, "application/ocsp-response", pki.ocsp(&response));
        let identity = pki.identity(&[&pki.leaf]);
        let stores = trusting(&identity);
        let (client, _server) = testkit::serve(testkit::server_config(identity, &[&TLS13]));
        let connector = FakeConnector::connected(client, "192.0.2.1:443", &[]);
        let (sink, events) = progress::tests::collecting();
        let options = Options { policy: Policy::Online, progress: Some(sink), ..options() };

        let report = quick_with(
            || Ok(dns_v4("192.0.2.1")),
            &connector,
            &"example.com".parse().unwrap(),
            &options,
            &stores,
            now(),
            None,
        )
        .await
        .unwrap();

        let events = events.lock().unwrap();
        progress::tests::assert_balanced(&events);
        let lookups: Vec<_> = events
            .iter()
            .filter(|p| matches!(p.event, Event::Started(Phase::Aia | Phase::Ocsp | Phase::Crl)))
            .map(|p| (p.endpoint, p.event))
            .collect();
        let ip = Some("192.0.2.1".parse().unwrap());
        assert_eq!(lookups, [(ip, Event::Started(Phase::Aia)), (ip, Event::Started(Phase::Ocsp))]);
        assert_eq!(ids(&report), ["cert.chain_incomplete", "ocsp.not_stapled"]);
        assert_eq!(report.worst_severity(), Some(Severity::Warn));
        let endpoint = endpoint(&report);
        assert!(endpoint.trust.iter().all(|r| r.trusted), "{:?}", endpoint.trust);
        assert_eq!(
            endpoint.aia_fetched,
            [tls_check_model::FetchedCertificate { url: aia_url, subject: "CN=Test Intermediate".into() }]
        );
        assert_eq!(endpoint.chain.len(), 1, "the chain stays as sent");
        assert_eq!(endpoint.revocation.status, tls_check_model::RevocationStatus::Good);
        assert_eq!(aia.join().unwrap().request_line, "GET /intermediate.crt HTTP/1.1");
        assert_eq!(ocsp.join().unwrap().request_line, "POST /ocsp HTTP/1.1");
    }

    #[test]
    fn unusable_ca_file_aborts_before_any_network_access() {
        let options = Options { ca_file: Some("/nonexistent/ca.pem".into()), ..options() };

        let err = quick_blocking(&"127.0.0.1:1".parse().unwrap(), &options).unwrap_err();

        assert!(matches!(err, CheckError::TrustStore(TrustStoreError::File { .. })), "{err:?}");
        assert!(err.to_string().starts_with("--ca-file /nonexistent/ca.pem: "), "{err}");
    }

    #[test]
    fn unusable_client_cert_aborts_before_any_network_access() {
        let client_cert =
            Some(ClientCertFiles { cert: "/nonexistent/c.pem".into(), key: "/nonexistent/k.pem".into() });
        let options = Options { client_cert, ..options() };

        let err = quick_blocking(&"127.0.0.1:1".parse().unwrap(), &options).unwrap_err();

        assert!(matches!(err, CheckError::ClientCert(ClientIdentityError::CertFile { .. })), "{err:?}");
        assert_eq!(err.kind(), ErrorKind::ClientCert);
        assert!(err.to_string().starts_with("--client-cert /nonexistent/c.pem: "), "{err}");
    }

    #[test]
    fn check_error_kinds() {
        let errors = [
            CheckError::Runtime(io::Error::other("x")),
            CheckError::TrustStore(TrustStoreError::NoCertificates { path: "ca.pem".into() }),
            CheckError::Dns(DnsError::NxDomain { name: "x".into() }),
            CheckError::Connect(ConnectError::NoAddresses),
            CheckError::Handshake(HandshakeError::Timeout(TIMEOUT)),
        ];
        let kinds: Vec<_> = errors.iter().map(CheckError::kind).collect();
        assert_eq!(
            kinds,
            [
                ErrorKind::Runtime,
                ErrorKind::TrustStore,
                ErrorKind::Dns,
                ErrorKind::Connect,
                ErrorKind::Handshake
            ]
        );
    }

    #[test]
    fn quick_blocking_reports_unreachable_target() {
        // Port 1 (tcpmux) is closed on any sane test machine.
        let err = quick_blocking(&"127.0.0.1:1".parse().unwrap(), &options()).unwrap_err();
        assert!(matches!(err, CheckError::Connect(ConnectError::AllFailed(_))), "{err:?}");
        assert!(err.to_string().starts_with("connect: 127.0.0.1:1: "), "{err}");
    }
}

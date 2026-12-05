//! DNS resolution of the target host (A + AAAA), and CAA and TLSA queries for third-party lookups ([`Dns`]).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::{self as hickory_net, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::rr::rdata::{CAA, TLSA};
use hickory_resolver::proto::rr::{RData, RecordType};
use tls_check_model::{CaaRecord, DnssecStatus, Finding, FindingId, Host, Severity, TlsaRecord};

use crate::tcp::format_duration;

/// Failure of a single A or AAAA query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist (NXDOMAIN).
    NxDomain,
    /// The name exists but has no record of the queried type (NODATA).
    NoRecords,
    /// The query could not be answered (timeout, SERVFAIL, transport error, …).
    Failed(String),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LookupError::NxDomain => f.write_str("the name does not exist (NXDOMAIN)"),
            LookupError::NoRecords => f.write_str("no records of the queried type"),
            LookupError::Failed(reason) => f.write_str(reason),
        }
    }
}

/// Source of A and AAAA records; implemented by [`SystemResolver`] and by fakes in tests.
pub trait Lookup {
    fn ipv4(&self, name: &str) -> impl Future<Output = Result<Vec<Ipv4Addr>, LookupError>> + Send;
    fn ipv6(&self, name: &str) -> impl Future<Output = Result<Vec<Ipv6Addr>, LookupError>> + Send;
}

/// [`Lookup`] backed by `hickory-resolver` with the operating system's resolver configuration and hosts file.
#[derive(Clone)]
pub struct SystemResolver {
    inner: TokioResolver,
}

impl fmt::Debug for SystemResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemResolver").finish_non_exhaustive()
    }
}

impl SystemResolver {
    /// Reads the system configuration (`/etc/resolv.conf`, registry on Windows).
    ///
    /// # Errors
    ///
    /// [`DnsError::Config`] if the configuration cannot be read or is unusable.
    pub fn new() -> Result<Self, DnsError> {
        let inner = TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|e| DnsError::Config(e.to_string()))?;
        Ok(SystemResolver { inner })
    }
}

impl Lookup for SystemResolver {
    async fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
        let lookup = self.inner.ipv4_lookup(name).await.map_err(|e| classify(&e))?;
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect())
    }

    async fn ipv6(&self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
        let lookup = self.inner.ipv6_lookup(name).await.map_err(|e| classify(&e))?;
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::AAAA(a) => Some(a.0),
                _ => None,
            })
            .collect())
    }
}

/// Source of CAA records of a single name (no tree climbing); implemented by [`Dns`] and by fakes in tests.
pub trait CaaLookup {
    /// The CAA records at `name`; empty if the name exists but has none.
    fn caa(&self, name: &str) -> impl Future<Output = Result<Vec<CaaRecord>, LookupError>> + Send;
}

/// TLSA records of a name, with the DNSSEC status of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaAnswer {
    /// Empty if the name does not exist or has no TLSA records, or the answer is bogus.
    pub records: Vec<TlsaRecord>,
    pub dnssec: DnssecStatus,
}

/// Source of TLSA records of a single name; implemented by [`Dns`] and by fakes in tests.
pub trait TlsaLookup {
    /// The TLSA records at `name` (e.g. `_443._tcp.example.com`), DNSSEC-validated. A bogus answer is no
    /// error but [`DnssecStatus::Bogus`] (with the records as received without validation, if any); a
    /// validating resolver upstream answers bogus queries with SERVFAIL, though, which is an error.
    fn tlsa(&self, name: &str) -> impl Future<Output = Result<TlsaAnswer, LookupError>> + Send;
}

/// DNS client for third-party lookups (CAA, TLSA), obtained from [`ThirdParty::dns`](crate::ThirdParty::dns):
/// the operating system's resolver configuration, each query limited by a timeout. Names are queried fully
/// qualified (no search domains); CNAMEs are followed by the resolver. CAA answers are not DNSSEC-validated;
/// TLSA answers are, locally from the root trust anchor (so the system resolver must pass DNSSEC records).
#[derive(Clone)]
pub struct Dns {
    inner: TokioResolver,
    validating: TokioResolver,
    timeout: Duration,
}

impl fmt::Debug for Dns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dns").field("timeout", &self.timeout).finish_non_exhaustive()
    }
}

impl Dns {
    pub(crate) fn new(timeout: Duration) -> Result<Self, DnsError> {
        let validating = TokioResolver::builder_tokio()
            .map(|mut builder| {
                builder.options_mut().validate = true;
                builder
            })
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|e| DnsError::Config(e.to_string()))?;
        Ok(Dns { inner: SystemResolver::new()?.inner, validating, timeout })
    }

    /// Like [`Dns::new`], but with the given resolvers instead of the system configuration.
    #[cfg(test)]
    fn with_config(
        config: &hickory_resolver::config::ResolverConfig,
        timeout: Duration,
    ) -> Result<Self, DnsError> {
        let build = |validate: bool| {
            let mut builder = hickory_resolver::Resolver::builder_with_config(
                config.clone(),
                hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            );
            builder.options_mut().validate = validate;
            builder.build().map_err(|e| DnsError::Config(e.to_string()))
        };
        Ok(Dns { inner: build(false)?, validating: build(true)?, timeout })
    }
}

impl TlsaLookup for Dns {
    async fn tlsa(&self, name: &str) -> Result<TlsaAnswer, LookupError> {
        let name = fqdn(name);
        let query = async {
            match self.validating.lookup(name.as_str(), RecordType::TLSA).await {
                Ok(lookup) => {
                    let tlsa: Vec<_> = lookup
                        .answers()
                        .iter()
                        .filter_map(|r| match &r.data {
                            RData::TLSA(tlsa) => Some((tlsa_record(tlsa), r.proof)),
                            _ => None,
                        })
                        .collect();
                    let dnssec = dnssec_status(tlsa.iter().map(|(_, proof)| *proof));
                    Ok(TlsaAnswer { records: tlsa.into_iter().map(|(record, _)| record).collect(), dnssec })
                }
                Err(NetError::Dns(hickory_net::DnsError::DnssecBogus)) => {
                    // Also what a resolver not passing DNSSEC records (or truncating them) looks like: tell
                    // the two apart by validating the root zone, and get the records without validation.
                    let (plain, root) = tokio::join!(
                        self.inner.lookup(name.as_str(), RecordType::TLSA),
                        self.validating.lookup(".", RecordType::SOA),
                    );
                    let plain = match plain {
                        Ok(lookup) => Ok(lookup
                            .answers()
                            .iter()
                            .filter_map(|r| match &r.data {
                                RData::TLSA(tlsa) => Some(tlsa_record(tlsa)),
                                _ => None,
                            })
                            .collect()),
                        Err(e) => Err(classify(&e)),
                    };
                    let root_validates =
                        root.is_ok_and(|lookup| lookup.answers().iter().all(|r| r.proof == Proof::Secure));
                    bogus(plain, root_validates)
                }
                Err(NetError::Dns(hickory_net::DnsError::Nsec { proof, .. })) => {
                    Ok(TlsaAnswer { records: Vec::new(), dnssec: dnssec_status([proof]) })
                }
                Err(e) => match classify(&e) {
                    LookupError::NoRecords | LookupError::NxDomain => {
                        Ok(TlsaAnswer { records: Vec::new(), dnssec: DnssecStatus::Indeterminate })
                    }
                    failed @ LookupError::Failed(_) => Err(failed),
                },
            }
        };
        limit(self.timeout, query).await
    }
}

/// The answer to a TLSA query that failed validation, given the records without validation (`plain`) and
/// whether the root zone validates: if it does not, the resolver cannot be used for validation and the
/// status is indeterminate rather than bogus.
fn bogus(
    plain: Result<Vec<TlsaRecord>, LookupError>,
    root_validates: bool,
) -> Result<TlsaAnswer, LookupError> {
    let records = match plain {
        Ok(records) => records,
        Err(LookupError::NoRecords | LookupError::NxDomain) => Vec::new(),
        // A validating resolver upstream refuses bogus answers (SERVFAIL).
        Err(LookupError::Failed(_)) if root_validates => Vec::new(),
        Err(e) => return Err(e),
    };
    let dnssec = if root_validates { DnssecStatus::Bogus } else { DnssecStatus::Indeterminate };
    Ok(TlsaAnswer { records, dnssec })
}

/// The status of a set of records: the weakest proof (bogus < indeterminate < insecure < secure);
/// indeterminate for none.
fn dnssec_status(proofs: impl IntoIterator<Item = Proof>) -> DnssecStatus {
    let rank = |proof| match proof {
        Proof::Bogus => 0,
        Proof::Indeterminate => 1,
        Proof::Insecure => 2,
        Proof::Secure => 3,
    };
    match proofs.into_iter().min_by_key(|proof| rank(*proof)) {
        Some(Proof::Secure) => DnssecStatus::Secure,
        Some(Proof::Insecure) => DnssecStatus::Insecure,
        Some(Proof::Bogus) => DnssecStatus::Bogus,
        Some(Proof::Indeterminate) | None => DnssecStatus::Indeterminate,
    }
}

fn tlsa_record(tlsa: &TLSA) -> TlsaRecord {
    use std::fmt::Write;
    TlsaRecord {
        usage: tlsa.cert_usage.into(),
        selector: tlsa.selector.into(),
        matching_type: tlsa.matching.into(),
        data: tlsa.cert_data.iter().fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        }),
    }
}

impl CaaLookup for Dns {
    async fn caa(&self, name: &str) -> Result<Vec<CaaRecord>, LookupError> {
        let query = async {
            match self.inner.lookup(fqdn(name).as_str(), RecordType::CAA).await {
                Ok(lookup) => Ok(lookup
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::CAA(caa) => Some(caa_record(caa)),
                        _ => None,
                    })
                    .collect()),
                Err(e) => match classify(&e) {
                    LookupError::NoRecords => Ok(Vec::new()),
                    other => Err(other),
                },
            }
        };
        limit(self.timeout, query).await
    }
}

/// `name` with a trailing dot, so the resolver does not try search domains.
fn fqdn(name: &str) -> String {
    if name.ends_with('.') { name.to_owned() } else { format!("{name}.") }
}

fn caa_record(caa: &CAA) -> CaaRecord {
    CaaRecord {
        critical: caa.issuer_critical,
        tag: caa.tag.clone(),
        value: String::from_utf8_lossy(&caa.value).into_owned(),
    }
}

fn classify(error: &NetError) -> LookupError {
    if error.is_nx_domain() {
        LookupError::NxDomain
    } else if error.is_no_records_found() {
        LookupError::NoRecords
    } else {
        LookupError::Failed(error.to_string())
    }
}

/// Resolution of the target host failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The name does not exist.
    NxDomain { name: String },
    /// The name exists but has no address records (of the requested `family`, or of either family).
    NoAddresses { name: String, family: Option<Family> },
    /// No address was found and at least one query failed.
    Failed { name: String, reason: String },
    /// The system resolver configuration could not be loaded.
    Config(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::NxDomain { name } => write!(f, "DNS: '{name}' does not exist (NXDOMAIN)"),
            DnsError::NoAddresses { name, family: None } => {
                write!(f, "DNS: '{name}' has no A or AAAA records")
            }
            DnsError::NoAddresses { name, family: Some(family) } => {
                write!(f, "DNS: '{name}' has no {} records", family.record_type())
            }
            DnsError::Failed { name, reason } => write!(f, "DNS: resolving '{name}' failed: {reason}"),
            DnsError::Config(reason) => {
                write!(f, "DNS: cannot load the system resolver configuration: {reason}")
            }
        }
    }
}

impl std::error::Error for DnsError {}

/// IP address family, identified by its DNS record type (A or AAAA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// DNS record type holding addresses of this family.
    pub fn record_type(self) -> &'static str {
        match self {
            Family::Ipv4 => "A",
            Family::Ipv6 => "AAAA",
        }
    }

    fn other(self) -> Family {
        match self {
            Family::Ipv4 => Family::Ipv6,
            Family::Ipv6 => Family::Ipv4,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Family::Ipv4 => "IPv4",
            Family::Ipv6 => "IPv6",
        })
    }
}

/// The query for one family failed while the other family returned addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialFailure {
    /// Family whose query failed.
    pub family: Family,
    pub reason: String,
}

/// Successful resolution of the target host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// Deduplicated addresses, interleaved IPv6-first.
    pub addresses: Vec<IpAddr>,
    /// Set if one family's query failed (only NXDOMAIN/NODATA answers are not failures); the addresses of
    /// that family may be missing from [`Resolution::addresses`].
    pub partial_failure: Option<PartialFailure>,
}

impl Resolution {
    /// Findings about the resolution: `dns.partial_failure` (`INFO`) if one family's query failed.
    pub fn findings(&self) -> Vec<Finding> {
        self.partial_failure
            .iter()
            .map(|PartialFailure { family, reason }| {
                let record = family.record_type();
                Finding::new(
                    FindingId::DnsPartialFailure,
                    Severity::Info,
                    format!("{record} lookup failed, only {} addresses checked", family.other()),
                )
                .with_detail(format!("The {record} query failed: {reason}"))
            })
            .collect()
    }
}

/// Resolves `host` to all its addresses.
///
/// IP literals are returned as-is without any query. Names are queried for A and AAAA concurrently; the
/// result is deduplicated and interleaved IPv6-first (RFC 8305 §4), so a "first reachable address"
/// strategy alternates between families. Resolution succeeds if either family yields an address; a
/// failed query of the other family is recorded in [`Resolution::partial_failure`].
///
/// With `only` set (`-4` / `-6`), the other family is not queried at all, so a broken resolver for that
/// family costs no time and is not reported. IP literals are returned unfiltered; rejecting a literal of
/// the wrong family is up to the caller.
///
/// Each query is limited to `timeout` (both run concurrently, so resolution takes at most `timeout`); a
/// query that does not answer in time counts as failed (`timed out after …`), so the other family's
/// addresses are still used.
///
/// # Errors
///
/// [`DnsError`] if no address was found.
pub async fn resolve(
    lookup: &impl Lookup,
    host: &Host,
    only: Option<Family>,
    timeout: Duration,
) -> Result<Resolution, DnsError> {
    let name = match host {
        Host::Ip(ip) => {
            return Ok(Resolution { addresses: vec![*ip], partial_failure: None });
        }
        Host::Name(name) => name,
    };
    // A skipped query counts as an empty answer: never a failure, never NXDOMAIN.
    let (v4_result, v6_result) = tokio::join!(
        async {
            if only == Some(Family::Ipv6) { Ok(Vec::new()) } else { limit(timeout, lookup.ipv4(name)).await }
        },
        async {
            if only == Some(Family::Ipv4) { Ok(Vec::new()) } else { limit(timeout, lookup.ipv6(name)).await }
        },
    );
    let v4 = dedup(v4_result.as_deref().unwrap_or_default());
    let v6 = dedup(v6_result.as_deref().unwrap_or_default());

    let mut addresses = Vec::with_capacity(v4.len() + v6.len());
    let (mut v4, mut v6) = (v4.into_iter(), v6.into_iter());
    loop {
        let (a, b) = (v6.next(), v4.next());
        if a.is_none() && b.is_none() {
            break;
        }
        addresses.extend(a.map(IpAddr::V6));
        addresses.extend(b.map(IpAddr::V4));
    }
    if !addresses.is_empty() {
        let partial_failure = match (v4_result, v6_result) {
            (Err(LookupError::Failed(reason)), _) => Some(PartialFailure { family: Family::Ipv4, reason }),
            (_, Err(LookupError::Failed(reason))) => Some(PartialFailure { family: Family::Ipv6, reason }),
            _ => None,
        };
        return Ok(Resolution { addresses, partial_failure });
    }

    let errors = [v4_result.err(), v6_result.err()];
    let failures: Vec<&str> = errors
        .iter()
        .filter_map(|e| match e {
            Some(LookupError::Failed(reason)) => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    let name = name.clone();
    if !failures.is_empty() {
        Err(DnsError::Failed { name, reason: failures.join("; ") })
    } else if errors.contains(&Some(LookupError::NxDomain)) {
        Err(DnsError::NxDomain { name })
    } else {
        Err(DnsError::NoAddresses { name, family: only })
    }
}

/// `query`, or [`LookupError::Failed`] if it does not answer within `timeout`.
async fn limit<T>(
    timeout: Duration,
    query: impl Future<Output = Result<T, LookupError>>,
) -> Result<T, LookupError> {
    tokio::time::timeout(timeout, query)
        .await
        .unwrap_or_else(|_| Err(LookupError::Failed(format!("timed out after {}", format_duration(timeout)))))
}

fn dedup<T: PartialEq + Copy>(items: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if !out.contains(item) {
            out.push(*item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone)]
    struct Fake {
        v4: Result<Vec<Ipv4Addr>, LookupError>,
        v6: Result<Vec<Ipv6Addr>, LookupError>,
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookup for Fake {
        async fn ipv4(&self, _name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            self.v4.clone()
        }
        async fn ipv6(&self, _name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            self.v6.clone()
        }
    }

    /// Panics on any query.
    struct NoQueries;

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookup for NoQueries {
        async fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            panic!("unexpected A query for {name}")
        }
        async fn ipv6(&self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            panic!("unexpected AAAA query for {name}")
        }
    }

    #[expect(clippy::unnecessary_wraps, reason = "used directly as a lookup result")]
    fn v4(addrs: &[&str]) -> Result<Vec<Ipv4Addr>, LookupError> {
        Ok(addrs.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[expect(clippy::unnecessary_wraps, reason = "used directly as a lookup result")]
    fn v6(addrs: &[&str]) -> Result<Vec<Ipv6Addr>, LookupError> {
        Ok(addrs.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn ips(addrs: &[&str]) -> Vec<IpAddr> {
        addrs.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn name() -> Host {
        Host::Name("example.com".into())
    }

    async fn run(fake: Fake) -> Result<Vec<IpAddr>, DnsError> {
        resolve(&fake, &name(), None, TIMEOUT).await.map(|r| r.addresses)
    }

    async fn run_full(fake: Fake) -> Resolution {
        resolve(&fake, &name(), None, TIMEOUT).await.unwrap()
    }

    #[tokio::test]
    async fn ip_literal_is_returned_without_query() {
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let host = Host::Ip(ip.parse().unwrap());
            let resolution = resolve(&NoQueries, &host, None, TIMEOUT).await.unwrap();
            assert_eq!(resolution, Resolution { addresses: ips(&[ip]), partial_failure: None });
            assert_eq!(resolution.findings(), Vec::<Finding>::new());
        }
    }

    #[tokio::test]
    async fn both_families_interleaved_ipv6_first() {
        let fake = Fake {
            v4: v4(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]),
            v6: v6(&["2001:db8::1", "2001:db8::2"]),
        };
        assert_eq!(
            run(fake).await,
            Ok(ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2", "192.0.2.3"]))
        );
    }

    #[tokio::test]
    async fn more_ipv6_than_ipv4() {
        let fake = Fake { v4: v4(&["192.0.2.1"]), v6: v6(&["2001:db8::1", "2001:db8::2", "2001:db8::3"]) };
        assert_eq!(run(fake).await, Ok(ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2", "2001:db8::3"])));
    }

    #[tokio::test]
    async fn duplicates_are_removed_keeping_order() {
        let fake = Fake {
            v4: v4(&["192.0.2.2", "192.0.2.1", "192.0.2.2"]),
            v6: v6(&["2001:db8::1", "2001:db8::1"]),
        };
        assert_eq!(run(fake).await, Ok(ips(&["2001:db8::1", "192.0.2.2", "192.0.2.1"])));
    }

    #[tokio::test]
    async fn one_family_missing_or_failing_is_fine() {
        let only_v4 = ["192.0.2.1"];
        for v6_result in [Ok(vec![]), Err(LookupError::NoRecords), Err(LookupError::Failed("timeout".into()))]
        {
            let fake = Fake { v4: v4(&only_v4), v6: v6_result };
            assert_eq!(run(fake).await, Ok(ips(&only_v4)));
        }
        let only_v6 = ["2001:db8::1"];
        let fake = Fake { v4: Err(LookupError::Failed("SERVFAIL".into())), v6: v6(&only_v6) };
        assert_eq!(run(fake).await, Ok(ips(&only_v6)));
    }

    #[tokio::test]
    async fn no_partial_failure_when_both_families_answer() {
        for aaaa in
            [v6(&["2001:db8::1"]), Ok(vec![]), Err(LookupError::NoRecords), Err(LookupError::NxDomain)]
        {
            let resolution = run_full(Fake { v4: v4(&["192.0.2.1"]), v6: aaaa }).await;
            assert_eq!(resolution.partial_failure, None);
            assert_eq!(resolution.findings(), Vec::<Finding>::new());
        }
    }

    #[tokio::test]
    async fn failed_aaaa_query_is_reported_as_partial_failure() {
        let resolution =
            run_full(Fake { v4: v4(&["192.0.2.1"]), v6: Err(LookupError::Failed("timed out".into())) }).await;
        assert_eq!(resolution.addresses, ips(&["192.0.2.1"]));
        assert_eq!(
            resolution.partial_failure,
            Some(PartialFailure { family: Family::Ipv6, reason: "timed out".into() })
        );
        assert_eq!(
            resolution.findings(),
            [Finding::new(
                FindingId::DnsPartialFailure,
                Severity::Info,
                "AAAA lookup failed, only IPv4 addresses checked"
            )
            .with_detail("The AAAA query failed: timed out")]
        );
    }

    #[tokio::test]
    async fn failed_a_query_is_reported_as_partial_failure() {
        let resolution =
            run_full(Fake { v4: Err(LookupError::Failed("SERVFAIL".into())), v6: v6(&["2001:db8::1"]) })
                .await;
        assert_eq!(
            resolution.partial_failure,
            Some(PartialFailure { family: Family::Ipv4, reason: "SERVFAIL".into() })
        );
        assert_eq!(
            resolution.findings(),
            [Finding::new(
                FindingId::DnsPartialFailure,
                Severity::Info,
                "A lookup failed, only IPv6 addresses checked"
            )
            .with_detail("The A query failed: SERVFAIL")]
        );
    }

    /// Answers only the given family's query; panics if the other one is sent.
    struct OnlyFamily {
        v4: Option<Result<Vec<Ipv4Addr>, LookupError>>,
        v6: Option<Result<Vec<Ipv6Addr>, LookupError>>,
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Lookup for OnlyFamily {
        async fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            self.v4.clone().unwrap_or_else(|| panic!("unexpected A query for {name}"))
        }
        async fn ipv6(&self, name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            self.v6.clone().unwrap_or_else(|| panic!("unexpected AAAA query for {name}"))
        }
    }

    #[tokio::test]
    async fn ipv4_only_skips_the_aaaa_query() {
        let fake = OnlyFamily { v4: Some(v4(&["192.0.2.1", "192.0.2.2"])), v6: None };
        let resolution = resolve(&fake, &name(), Some(Family::Ipv4), TIMEOUT).await.unwrap();
        assert_eq!(
            resolution,
            Resolution { addresses: ips(&["192.0.2.1", "192.0.2.2"]), partial_failure: None }
        );
    }

    #[tokio::test]
    async fn ipv6_only_skips_the_a_query() {
        let fake = OnlyFamily { v4: None, v6: Some(v6(&["2001:db8::1"])) };
        let resolution = resolve(&fake, &name(), Some(Family::Ipv6), TIMEOUT).await.unwrap();
        assert_eq!(resolution, Resolution { addresses: ips(&["2001:db8::1"]), partial_failure: None });
        assert_eq!(resolution.findings(), Vec::<Finding>::new());
    }

    #[tokio::test]
    async fn family_filter_without_records_names_the_record_type() {
        for answer in [Ok(vec![]), Err(LookupError::NoRecords)] {
            let fake = OnlyFamily { v4: Some(answer), v6: None };
            let err = resolve(&fake, &name(), Some(Family::Ipv4), TIMEOUT).await.unwrap_err();
            assert_eq!(err, DnsError::NoAddresses { name: "example.com".into(), family: Some(Family::Ipv4) });
            assert_eq!(err.to_string(), "DNS: 'example.com' has no A records");
        }
        let fake = OnlyFamily { v4: None, v6: Some(Ok(vec![])) };
        let err = resolve(&fake, &name(), Some(Family::Ipv6), TIMEOUT).await.unwrap_err();
        assert_eq!(err.to_string(), "DNS: 'example.com' has no AAAA records");
    }

    #[tokio::test]
    async fn family_filter_failures_and_nxdomain() {
        let fake = OnlyFamily { v4: None, v6: Some(Err(LookupError::Failed("timed out".into()))) };
        assert_eq!(
            resolve(&fake, &name(), Some(Family::Ipv6), TIMEOUT).await,
            Err(DnsError::Failed { name: "example.com".into(), reason: "timed out".into() })
        );
        let fake = OnlyFamily { v4: Some(Err(LookupError::NxDomain)), v6: None };
        assert_eq!(
            resolve(&fake, &name(), Some(Family::Ipv4), TIMEOUT).await,
            Err(DnsError::NxDomain { name: "example.com".into() })
        );
    }

    /// Answers each family after `delay`, or never if the answer is `None`.
    struct Slow {
        delay: Duration,
        v4: Option<Result<Vec<Ipv4Addr>, LookupError>>,
        v6: Option<Result<Vec<Ipv6Addr>, LookupError>>,
    }

    impl Lookup for Slow {
        async fn ipv4(&self, _name: &str) -> Result<Vec<Ipv4Addr>, LookupError> {
            tokio::time::sleep(self.delay).await;
            match &self.v4 {
                Some(answer) => answer.clone(),
                None => std::future::pending().await,
            }
        }
        async fn ipv6(&self, _name: &str) -> Result<Vec<Ipv6Addr>, LookupError> {
            tokio::time::sleep(self.delay).await;
            match &self.v6 {
                Some(answer) => answer.clone(),
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_aaaa_query_times_out_as_a_partial_failure() {
        let fake = Slow { delay: Duration::ZERO, v4: Some(v4(&["192.0.2.1"])), v6: None };
        let started = tokio::time::Instant::now();
        let resolution = resolve(&fake, &name(), None, Duration::from_secs(2)).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        assert_eq!(
            resolution,
            Resolution {
                addresses: ips(&["192.0.2.1"]),
                partial_failure: Some(PartialFailure {
                    family: Family::Ipv6,
                    reason: "timed out after 2s".into()
                }),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn both_queries_timing_out_fail_the_resolution() {
        let fake = Slow { delay: Duration::ZERO, v4: None, v6: None };
        let err = resolve(&fake, &name(), None, Duration::from_millis(1500)).await.unwrap_err();
        assert_eq!(
            err,
            DnsError::Failed {
                name: "example.com".into(),
                reason: "timed out after 1500ms; timed out after 1500ms".into()
            }
        );
        let err = resolve(&fake, &name(), Some(Family::Ipv4), Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(err.to_string(), "DNS: resolving 'example.com' failed: timed out after 1s");
    }

    #[tokio::test(start_paused = true)]
    async fn answers_within_the_timeout_are_used() {
        let fake = Slow {
            delay: Duration::from_millis(1999),
            v4: Some(v4(&["192.0.2.1"])),
            v6: Some(v6(&["2001:db8::1"])),
        };
        let resolution = resolve(&fake, &name(), None, Duration::from_secs(2)).await.unwrap();
        assert_eq!(resolution.addresses, ips(&["2001:db8::1", "192.0.2.1"]));
        assert_eq!(resolution.partial_failure, None);
    }

    #[test]
    fn family_display() {
        assert_eq!(Family::Ipv4.to_string(), "IPv4");
        assert_eq!(Family::Ipv6.to_string(), "IPv6");
        assert_eq!(Family::Ipv4.record_type(), "A");
        assert_eq!(Family::Ipv6.record_type(), "AAAA");
    }

    #[tokio::test]
    async fn nxdomain() {
        let fake = Fake { v4: Err(LookupError::NxDomain), v6: Err(LookupError::NxDomain) };
        assert_eq!(run(fake).await, Err(DnsError::NxDomain { name: "example.com".into() }));
        // One family reports NXDOMAIN, the other nothing: still NXDOMAIN.
        let fake = Fake { v4: Ok(vec![]), v6: Err(LookupError::NxDomain) };
        assert_eq!(run(fake).await, Err(DnsError::NxDomain { name: "example.com".into() }));
    }

    #[tokio::test]
    async fn no_addresses() {
        for (a, aaaa) in [
            (Ok(vec![]), Ok(vec![])),
            (Err(LookupError::NoRecords), Err(LookupError::NoRecords)),
            (Ok(vec![]), Err(LookupError::NoRecords)),
        ] {
            let fake = Fake { v4: a, v6: aaaa };
            assert_eq!(
                run(fake).await,
                Err(DnsError::NoAddresses { name: "example.com".into(), family: None })
            );
        }
    }

    #[tokio::test]
    async fn failure_wins_over_empty_answers() {
        let fake = Fake { v4: Err(LookupError::Failed("timed out".into())), v6: Err(LookupError::NoRecords) };
        assert_eq!(
            run(fake).await,
            Err(DnsError::Failed { name: "example.com".into(), reason: "timed out".into() })
        );
        // NXDOMAIN on one family and a failure on the other: the failure makes NXDOMAIN unreliable.
        let fake = Fake { v4: Err(LookupError::NxDomain), v6: Err(LookupError::Failed("SERVFAIL".into())) };
        assert_eq!(
            run(fake).await,
            Err(DnsError::Failed { name: "example.com".into(), reason: "SERVFAIL".into() })
        );
    }

    #[tokio::test]
    async fn both_failed_reasons_are_combined() {
        let fake = Fake {
            v4: Err(LookupError::Failed("A timed out".into())),
            v6: Err(LookupError::Failed("AAAA timed out".into())),
        };
        assert_eq!(
            run(fake).await,
            Err(DnsError::Failed {
                name: "example.com".into(),
                reason: "A timed out; AAAA timed out".into()
            })
        );
    }

    mod system {
        use hickory_resolver::net::NoRecords;
        use hickory_resolver::proto::op::{Query, ResponseCode};
        use hickory_resolver::proto::rr::{Name, RecordType};

        use super::*;

        fn no_records(code: ResponseCode) -> NetError {
            let query = Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::A);
            NoRecords::new(query, code).into()
        }

        #[test]
        fn classify_errors() {
            assert_eq!(classify(&no_records(ResponseCode::NXDomain)), LookupError::NxDomain);
            assert_eq!(classify(&no_records(ResponseCode::NoError)), LookupError::NoRecords);
            assert_eq!(
                classify(&NetError::from("request timed out")),
                LookupError::Failed("request timed out".into())
            );
        }

        /// Uses the hosts file only, so it works without network access.
        #[tokio::test]
        async fn localhost_from_hosts_file() {
            let resolver = SystemResolver::new().unwrap();
            let addrs =
                resolve(&resolver, &Host::Name("localhost".into()), None, TIMEOUT).await.unwrap().addresses;
            assert!(addrs.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)), "{addrs:?}");
            assert!(format!("{resolver:?}").starts_with("SystemResolver"));
        }

        #[tokio::test]
        #[ignore = "needs live DNS"]
        async fn live_example_com() {
            let resolver = SystemResolver::new().unwrap();
            let addrs =
                resolve(&resolver, &Host::Name("example.com".into()), None, TIMEOUT).await.unwrap().addresses;
            assert!(addrs.iter().any(IpAddr::is_ipv4), "{addrs:?}");
            assert!(addrs.iter().any(IpAddr::is_ipv6), "{addrs:?}");
        }

        #[tokio::test]
        #[ignore = "needs live DNS"]
        async fn live_nxdomain() {
            let resolver = SystemResolver::new().unwrap();
            let name = "does-not-exist.example.com";
            let result =
                resolve(&resolver, &Host::Name(name.into()), None, TIMEOUT).await.map(|r| r.addresses);
            assert_eq!(result, Err(DnsError::NxDomain { name: name.into() }));
        }
    }

    mod caa {
        use hickory_resolver::proto::rr::Name;
        use hickory_resolver::proto::rr::rdata::CAA;
        use hickory_resolver::proto::rr::rdata::caa::KeyValue;

        use super::*;
        use crate::Policy;

        #[test]
        fn records_keep_tag_value_and_critical_flag() {
            let issue = CAA::new_issue(
                false,
                Some(Name::from_ascii("letsencrypt.org").unwrap()),
                vec![KeyValue::new("validationmethods", "dns-01")],
            );
            assert_eq!(
                caa_record(&issue),
                CaaRecord {
                    critical: false,
                    tag: "issue".into(),
                    value: "letsencrypt.org; validationmethods=dns-01".into()
                }
            );
            let mut unknown = CAA::new_issue(true, None, Vec::new());
            unknown.tag = "tbs".into();
            unknown.value = b"\xffx".to_vec();
            assert_eq!(
                caa_record(&unknown),
                CaaRecord { critical: true, tag: "tbs".into(), value: "\u{fffd}x".into() }
            );
        }

        #[test]
        fn names_are_queried_fully_qualified() {
            assert_eq!(fqdn("example.com"), "example.com.");
            assert_eq!(fqdn("example.com."), "example.com.");
        }

        #[tokio::test]
        async fn client_from_the_gate() {
            let dns = Policy::Online.third_party().unwrap().dns(TIMEOUT).unwrap();
            assert!(format!("{dns:?}").starts_with("Dns"));
        }

        #[tokio::test]
        #[ignore = "needs live DNS"]
        async fn live_caa_records() {
            let dns = Policy::Online.third_party().unwrap().dns(TIMEOUT).unwrap();
            let records = dns.caa("google.com").await.unwrap();
            assert!(records.iter().any(|r| r.tag == "issue" && r.value == "pki.goog"), "{records:?}");
            assert_eq!(dns.caa("www.example.com").await, Ok(Vec::new()));
            assert_eq!(dns.caa("tls-check.invalid").await, Err(LookupError::NxDomain));
        }
    }

    mod tlsa {
        use hickory_resolver::config::{CLOUDFLARE, ResolverConfig};
        use hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};

        use super::*;
        use crate::Policy;

        #[test]
        fn records_keep_their_fields_as_numbers_and_hex() {
            let record = TLSA::new(CertUsage::DaneEe, Selector::Spki, Matching::Sha256, vec![0xab, 0x01]);
            assert_eq!(
                tlsa_record(&record),
                TlsaRecord { usage: 3, selector: 1, matching_type: 1, data: "ab01".into() }
            );
            let private = TLSA::new(CertUsage::from(255), Selector::from(7), Matching::from(9), Vec::new());
            assert_eq!(
                tlsa_record(&private),
                TlsaRecord { usage: 255, selector: 7, matching_type: 9, data: String::new() }
            );
        }

        #[test]
        fn the_weakest_proof_decides() {
            use DnssecStatus::{Bogus, Indeterminate, Insecure, Secure};
            assert_eq!(dnssec_status([Proof::Secure, Proof::Secure]), Secure);
            assert_eq!(dnssec_status([Proof::Secure, Proof::Insecure]), Insecure);
            assert_eq!(dnssec_status([Proof::Insecure, Proof::Indeterminate]), Indeterminate);
            assert_eq!(dnssec_status([Proof::Secure, Proof::Bogus, Proof::Indeterminate]), Bogus);
            assert_eq!(dnssec_status([]), Indeterminate);
        }

        fn record() -> TlsaRecord {
            TlsaRecord { usage: 3, selector: 1, matching_type: 1, data: "ab".into() }
        }

        #[test]
        fn bogus_only_if_the_root_zone_validates() {
            let answer = |records, dnssec| Ok(TlsaAnswer { records, dnssec });
            let failed = || Err(LookupError::Failed("SERVFAIL".into()));
            assert_eq!(bogus(Ok(vec![record()]), true), answer(vec![record()], DnssecStatus::Bogus));
            assert_eq!(bogus(Err(LookupError::NoRecords), true), answer(Vec::new(), DnssecStatus::Bogus));
            assert_eq!(bogus(failed(), true), answer(Vec::new(), DnssecStatus::Bogus));
            // The resolver does not pass DNSSEC records.
            assert_eq!(bogus(Ok(vec![record()]), false), answer(vec![record()], DnssecStatus::Indeterminate));
            assert_eq!(
                bogus(Err(LookupError::NxDomain), false),
                answer(Vec::new(), DnssecStatus::Indeterminate)
            );
            assert_eq!(bogus(failed(), false), Err(LookupError::Failed("SERVFAIL".into())));
        }

        #[tokio::test]
        #[ignore = "needs live DNS"]
        async fn live_tlsa_records_are_validated() {
            // Cloudflare's resolvers pass DNSSEC records (not every system resolver does, e.g. Tailscale's).
            let dns = Dns::with_config(&ResolverConfig::udp_and_tcp(&CLOUDFLARE), TIMEOUT).unwrap();
            // ietf.org is DNSSEC-signed and publishes DANE-EE records for its mail server.
            let answer = dns.tlsa("_25._tcp.mail.ietf.org").await.unwrap();
            assert_eq!(answer.dnssec, DnssecStatus::Secure, "{answer:?}");
            assert!(answer.records.iter().any(|r| r.usage == 3), "{answer:?}");
            // No TLSA records at an existing name.
            let none = dns.tlsa("_443._tcp.www.example.com").await.unwrap();
            assert!(none.records.is_empty(), "{none:?}");
            // A deliberately broken signature (Comcast's DNSSEC test zone): a validating resolver upstream
            // answers SERVFAIL (hickory cannot set the CD flag to get the records anyway).
            let bogus = dns.tlsa("_443._tcp.dnssec-failed.org").await;
            assert!(
                matches!(
                    &bogus,
                    Ok(TlsaAnswer { dnssec: DnssecStatus::Bogus, .. }) | Err(LookupError::Failed(_))
                ),
                "{bogus:?}"
            );
        }

        #[tokio::test]
        #[ignore = "needs live DNS"]
        async fn live_tlsa_with_the_system_resolver() {
            // Secure, or indeterminate if the system resolver does not pass DNSSEC records — never bogus.
            let dns = Policy::Online.third_party().unwrap().dns(TIMEOUT).unwrap();
            let answer = dns.tlsa("_25._tcp.mail.ietf.org").await.unwrap();
            assert!(!answer.records.is_empty(), "{answer:?}");
            assert_ne!(answer.dnssec, DnssecStatus::Bogus, "{answer:?}");
        }
    }

    #[test]
    fn lookup_error_messages() {
        assert_eq!(LookupError::NxDomain.to_string(), "the name does not exist (NXDOMAIN)");
        assert_eq!(LookupError::NoRecords.to_string(), "no records of the queried type");
        assert_eq!(LookupError::Failed("timed out after 5s".into()).to_string(), "timed out after 5s");
    }

    #[test]
    fn error_messages() {
        let n = || "example.com".to_owned();
        assert_eq!(
            DnsError::NxDomain { name: n() }.to_string(),
            "DNS: 'example.com' does not exist (NXDOMAIN)"
        );
        assert_eq!(
            DnsError::NoAddresses { name: n(), family: None }.to_string(),
            "DNS: 'example.com' has no A or AAAA records"
        );
        assert_eq!(
            DnsError::Failed { name: n(), reason: "timed out".into() }.to_string(),
            "DNS: resolving 'example.com' failed: timed out"
        );
        assert!(DnsError::Config("no resolv.conf".into()).to_string().contains("no resolv.conf"));
    }
}

//! Full mode: the raw prober's enumerations for one endpoint — protocol versions (`SSLv2` with a hello of
//! its own), then per supported version cipher suites, groups, signature schemes and
//! renegotiation/compression, `TLS_FALLBACK_SCSV` with the second-highest supported version, Heartbleed,
//! ROBOT and CCS injection with the highest supported of TLS 1.0–1.2, and Ticketbleed with TLS 1.2.

use std::future::Future;

use crate::progress::{Phase, Reporter};
use futures_util::future::{OptionFuture, join_all};
use tls_check_model::registry::ProtocolVersion;
use tls_check_model::{
    CcsInjection, CipherSpec, CodePoint, Enumeration, FallbackScsv, Finding, FindingId, Heartbleed,
    Preference, Renegotiation, Robot, Scan, Severity, Support, Ticketbleed, VersionScan,
};
use tls_check_probe::{
    self as probe, Connect, GroupEnumeration, PROBED_VERSIONS, ProbeOptions, RenegotiationCompression,
    SignatureEnumeration, Ssl2Support, SuiteEnumeration, VersionSupport,
};

/// The raw probes of one endpoint; [`Probes`] in production, fakes in tests.
pub(crate) trait Prober: Sync {
    fn ssl2(&self) -> impl Future<Output = Ssl2Support>;
    fn version(&self, version: ProtocolVersion) -> impl Future<Output = VersionSupport>;
    fn suites(&self, version: ProtocolVersion) -> impl Future<Output = SuiteEnumeration>;
    fn groups(&self, version: ProtocolVersion) -> impl Future<Output = GroupEnumeration>;
    fn signature_schemes(&self, version: ProtocolVersion) -> impl Future<Output = SignatureEnumeration>;
    fn renegotiation(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<RenegotiationCompression, String>>;
    fn fallback_scsv(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<probe::FallbackScsv, String>>;
    fn heartbleed(&self, version: ProtocolVersion)
    -> impl Future<Output = Result<probe::Heartbleed, String>>;
    fn robot(&self, version: ProtocolVersion) -> impl Future<Output = Result<probe::Robot, String>>;
    fn ccs_injection(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<probe::CcsInjection, String>>;
    /// Always with TLS 1.2.
    fn ticketbleed(&self) -> impl Future<Output = Result<probe::Ticketbleed, String>>;
}

/// [`tls_check_probe`] over connections from `connector`.
pub(crate) struct Probes<C> {
    pub(crate) connector: C,
    pub(crate) options: ProbeOptions,
}

impl<C: Connect + Sync> Prober for Probes<C> {
    fn ssl2(&self) -> impl Future<Output = Ssl2Support> {
        probe::probe_ssl2(&self.connector, &self.options)
    }

    fn version(&self, version: ProtocolVersion) -> impl Future<Output = VersionSupport> {
        probe::probe_version(&self.connector, version, &self.options)
    }

    fn suites(&self, version: ProtocolVersion) -> impl Future<Output = SuiteEnumeration> {
        probe::enumerate_suites(&self.connector, version, &self.options)
    }

    fn groups(&self, version: ProtocolVersion) -> impl Future<Output = GroupEnumeration> {
        probe::enumerate_groups(&self.connector, version, &self.options)
    }

    fn signature_schemes(&self, version: ProtocolVersion) -> impl Future<Output = SignatureEnumeration> {
        probe::enumerate_signature_schemes(&self.connector, version, &self.options)
    }

    fn renegotiation(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<RenegotiationCompression, String>> {
        probe::probe_renegotiation_compression(&self.connector, version, &self.options)
    }

    fn fallback_scsv(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<probe::FallbackScsv, String>> {
        probe::probe_fallback_scsv(&self.connector, version, &self.options)
    }

    fn heartbleed(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<probe::Heartbleed, String>> {
        probe::probe_heartbleed(&self.connector, version, &self.options)
    }

    fn robot(&self, version: ProtocolVersion) -> impl Future<Output = Result<probe::Robot, String>> {
        probe::probe_robot(&self.connector, version, &self.options)
    }

    fn ccs_injection(
        &self,
        version: ProtocolVersion,
    ) -> impl Future<Output = Result<probe::CcsInjection, String>> {
        probe::probe_ccs_injection(&self.connector, version, &self.options)
    }

    fn ticketbleed(&self) -> impl Future<Output = Result<probe::Ticketbleed, String>> {
        probe::probe_ticketbleed(&self.connector, &self.options)
    }
}

/// Which enumerations run for a supported version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plan {
    groups: bool,
    signature_schemes: bool,
    renegotiation: bool,
}

impl Plan {
    /// Groups for TLS 1.3 and the highest supported of TLS 1.0–1.2 (`highest_legacy`: curves and DH
    /// parameters rarely differ between those), signature schemes for TLS 1.2 and 1.3 (earlier versions do
    /// not negotiate them), renegotiation for `highest_legacy` and `SSLv3` (which signals it differently).
    fn for_version(version: ProtocolVersion, highest_legacy: Option<ProtocolVersion>) -> Plan {
        let is_highest_legacy = Some(version) == highest_legacy;
        Plan {
            groups: version == ProtocolVersion::Tls13 || is_highest_legacy,
            signature_schemes: version >= ProtocolVersion::Tls12,
            renegotiation: version == ProtocolVersion::Ssl3 || is_highest_legacy,
        }
    }
}

/// Probes `SSLv2` and every version of [`PROBED_VERSIONS`] concurrently, then runs the enumerations of all
/// supported versions concurrently, together with the `TLS_FALLBACK_SCSV` probe of the highest supported
/// version below the highest one, the Heartbleed, ROBOT and CCS injection probes of the highest supported of
/// TLS 1.0–1.2 and the Ticketbleed probe if TLS 1.2 is supported (the connector's limit bounds the
/// connections); returns the scan and a
/// `scan.incomplete` finding if any probe failed or stopped early. Every probe is a phase of `reporter`.
pub(crate) async fn scan(prober: &impl Prober, reporter: Reporter<'_>) -> (Scan, Option<Finding>) {
    let (ssl2, supports) = tokio::join!(
        reporter.during(Phase::Version(ProtocolVersion::Ssl2), prober.ssl2()),
        join_all(
            PROBED_VERSIONS.map(|version| reporter.during(Phase::Version(version), prober.version(version))),
        ),
    );
    let supported = |version: &ProtocolVersion| {
        PROBED_VERSIONS
            .iter()
            .zip(&supports)
            .any(|(v, support)| v == version && matches!(support, VersionSupport::Supported { .. }))
    };
    let highest_legacy = [ProtocolVersion::Tls12, ProtocolVersion::Tls11, ProtocolVersion::Tls10]
        .into_iter()
        .find(|version| supported(version));
    let mut supported_versions = PROBED_VERSIONS.into_iter().filter(supported).rev();
    let fallback_version = supported_versions.nth(1);
    let fallback = OptionFuture::from(
        fallback_version
            .map(|version| reporter.during(Phase::FallbackScsv(version), prober.fallback_scsv(version))),
    );
    let heartbleed = OptionFuture::from(
        highest_legacy.map(|version| reporter.during(Phase::Heartbleed(version), prober.heartbleed(version))),
    );
    let robot = OptionFuture::from(
        highest_legacy.map(|version| reporter.during(Phase::Robot(version), prober.robot(version))),
    );
    let ccs = OptionFuture::from(
        highest_legacy
            .map(|version| reporter.during(Phase::CcsInjection(version), prober.ccs_injection(version))),
    );
    let tls12 = supported(&ProtocolVersion::Tls12);
    let ticketbleed =
        OptionFuture::from(tls12.then(|| reporter.during(Phase::Ticketbleed, prober.ticketbleed())));
    let versions = join_all(PROBED_VERSIONS.into_iter().zip(supports).map(|(version, support)| async move {
        let VersionSupport::Supported { .. } = support else {
            return not_supported(version, &support);
        };
        let plan = Plan::for_version(version, highest_legacy);
        let (suites, groups, schemes, renegotiation) = tokio::join!(
            reporter.during(Phase::CipherSuites(version), prober.suites(version)),
            OptionFuture::from(
                plan.groups.then(|| reporter.during(Phase::Groups(version), prober.groups(version)))
            ),
            OptionFuture::from(plan.signature_schemes.then(|| {
                reporter.during(Phase::SignatureSchemes(version), prober.signature_schemes(version))
            })),
            OptionFuture::from(
                plan.renegotiation
                    .then(|| reporter.during(Phase::Renegotiation(version), prober.renegotiation(version)))
            ),
        );
        VersionScan {
            version: CodePoint::version(version.id()),
            support: Support::Supported,
            detail: None,
            cipher_specs: None,
            cipher_suites: Some(enumeration(
                &suites.suites,
                CodePoint::cipher_suite,
                suites.preference,
                suites.incomplete,
            )),
            dh_bits: groups.as_ref().and_then(|g| g.dh_bits),
            groups: groups.map(|g| enumeration(&g.groups, CodePoint::group, g.preference, g.incomplete)),
            signature_schemes: schemes
                .map(|s| enumeration(&s.schemes, CodePoint::signature_scheme, s.preference, s.incomplete)),
            renegotiation: renegotiation.map(|result| match result {
                Ok(r) => Renegotiation {
                    secure: Some(r.secure_renegotiation),
                    compression_method: Some(r.compression_method),
                    detail: None,
                },
                Err(reason) => Renegotiation { secure: None, compression_method: None, detail: Some(reason) },
            }),
        }
    }));
    let (versions, fallback, heartbleed, robot, ccs, ticketbleed) =
        tokio::join!(versions, fallback, heartbleed, robot, ccs, ticketbleed);
    let scan = Scan {
        versions: [ssl2_scan(ssl2)].into_iter().chain(versions).collect(),
        fallback_scsv: fallback_version.zip(fallback).map(|(version, result)| fallback_scsv(version, result)),
        heartbleed: highest_legacy.zip(heartbleed).map(|(version, result)| heartbleed_scan(version, result)),
        robot: highest_legacy.zip(robot).map(|(version, result)| robot_scan(version, result)),
        ccs_injection: highest_legacy.zip(ccs).map(|(version, result)| ccs_scan(version, result)),
        ticketbleed: ticketbleed.map(ticketbleed_scan),
    };
    let finding = incomplete_finding(&scan);
    (scan, finding)
}

fn fallback_scsv(version: ProtocolVersion, result: Result<probe::FallbackScsv, String>) -> FallbackScsv {
    let (supported, downgrade_sentinel, detail) = match result {
        Ok(probe::FallbackScsv::Supported) => (Some(true), None, None),
        Ok(probe::FallbackScsv::NotSupported { downgrade_sentinel }) => {
            (Some(false), Some(downgrade_sentinel), None)
        }
        Err(reason) => (None, None, Some(reason)),
    };
    FallbackScsv { version: CodePoint::version(version.id()), supported, downgrade_sentinel, detail }
}

fn heartbleed_scan(version: ProtocolVersion, result: Result<probe::Heartbleed, String>) -> Heartbleed {
    let (vulnerable, heartbeat, detail) = match result {
        Ok(probe::Heartbleed::NoHeartbeat) => (Some(false), Some(false), None),
        Ok(probe::Heartbleed::NotVulnerable) => (Some(false), Some(true), None),
        Ok(probe::Heartbleed::Vulnerable) => (Some(true), Some(true), None),
        Err(reason) => (None, None, Some(reason)),
    };
    Heartbleed { version: CodePoint::version(version.id()), vulnerable, heartbeat, detail }
}

fn robot_scan(version: ProtocolVersion, result: Result<probe::Robot, String>) -> Robot {
    let (vulnerable, rsa_key_exchange, strong_oracle, shortened_flow, detail) = match result {
        Ok(probe::Robot::NoRsaKeyExchange) => (Some(false), Some(false), None, None, None),
        Ok(probe::Robot::NotVulnerable) => (Some(false), Some(true), None, None, None),
        Ok(probe::Robot::Vulnerable { strong, shortened }) => {
            (Some(true), Some(true), Some(strong), Some(shortened), None)
        }
        Err(reason) => (None, None, None, None, Some(reason)),
    };
    Robot {
        version: CodePoint::version(version.id()),
        vulnerable,
        rsa_key_exchange,
        strong_oracle,
        shortened_flow,
        detail,
    }
}

fn ccs_scan(version: ProtocolVersion, result: Result<probe::CcsInjection, String>) -> CcsInjection {
    let (vulnerable, reaction, detail) = match result {
        Ok(probe::CcsInjection { vulnerable, reaction }) => (Some(vulnerable), Some(reaction), None),
        Err(reason) => (None, None, Some(reason)),
    };
    CcsInjection { version: CodePoint::version(version.id()), vulnerable, reaction, detail }
}

fn ticketbleed_scan(result: Result<probe::Ticketbleed, String>) -> Ticketbleed {
    let (vulnerable, session_ticket, detail) = match result {
        Ok(probe::Ticketbleed::NoTicket) => (Some(false), Some(false), None),
        Ok(probe::Ticketbleed::NotVulnerable) => (Some(false), Some(true), None),
        Ok(probe::Ticketbleed::Vulnerable) => (Some(true), Some(true), None),
        Err(reason) => (None, None, Some(reason)),
    };
    Ticketbleed {
        version: CodePoint::version(ProtocolVersion::Tls12.id()),
        vulnerable,
        session_ticket,
        detail,
    }
}

/// `SSLv2` has no enumerations: its `SERVER-HELLO` lists the cipher specs.
fn ssl2_scan(support: Ssl2Support) -> VersionScan {
    let (support, detail, cipher_specs) = match support {
        Ssl2Support::Supported { cipher_specs } => {
            (Support::Supported, None, Some(cipher_specs.into_iter().map(CipherSpec::ssl2).collect()))
        }
        Ssl2Support::NotSupported(rejection) => (Support::NotSupported, Some(rejection.to_string()), None),
        Ssl2Support::Failed(reason) => (Support::Unknown, Some(reason), None),
    };
    VersionScan {
        version: CodePoint::version(ProtocolVersion::Ssl2.id()),
        support,
        detail,
        cipher_specs,
        cipher_suites: None,
        groups: None,
        dh_bits: None,
        signature_schemes: None,
        renegotiation: None,
    }
}

fn not_supported(version: ProtocolVersion, support: &VersionSupport) -> VersionScan {
    let (support, detail) = match support {
        VersionSupport::NotSupported(rejection) => (Support::NotSupported, rejection.to_string()),
        VersionSupport::Failed(reason) => (Support::Unknown, reason.clone()),
        VersionSupport::Supported { .. } => unreachable!("handled by the caller"),
    };
    VersionScan {
        version: CodePoint::version(version.id()),
        support,
        detail: Some(detail),
        cipher_specs: None,
        cipher_suites: None,
        groups: None,
        dh_bits: None,
        signature_schemes: None,
        renegotiation: None,
    }
}

fn enumeration(
    ids: &[u16],
    code_point: fn(u16) -> CodePoint,
    preference: Option<probe::Preference>,
    incomplete: Option<String>,
) -> Enumeration {
    Enumeration {
        values: ids.iter().copied().map(code_point).collect(),
        preference: preference.map(|p| match p {
            probe::Preference::Server => Preference::Server,
            probe::Preference::Client => Preference::Client,
            probe::Preference::Mixed => Preference::Mixed,
        }),
        incomplete,
    }
}

/// `scan.incomplete` (`INFO`) listing every version that could not be probed and every enumeration that
/// stopped early; `None` if there is none.
fn incomplete_finding(scan: &Scan) -> Option<Finding> {
    let mut reasons = Vec::new();
    for v in &scan.versions {
        if v.support == Support::Unknown {
            reasons.push(format!("{}: {}", v.version, v.detail.as_deref().unwrap_or("unknown")));
        }
        let enumerations = [
            ("cipher suites", &v.cipher_suites),
            ("groups", &v.groups),
            ("signature schemes", &v.signature_schemes),
        ];
        for (what, enumeration) in enumerations {
            if let Some(reason) = enumeration.as_ref().and_then(|e| e.incomplete.as_deref()) {
                reasons.push(format!("{} {what}: {reason}", v.version));
            }
        }
        if let Some(reason) = v.renegotiation.as_ref().and_then(|r| r.detail.as_deref()) {
            reasons.push(format!("{} renegotiation: {reason}", v.version));
        }
    }
    if let Some(fallback) = &scan.fallback_scsv
        && let Some(reason) = &fallback.detail
    {
        reasons.push(format!("{} fallback SCSV: {reason}", fallback.version));
    }
    if let Some(heartbleed) = &scan.heartbleed
        && let Some(reason) = &heartbleed.detail
    {
        reasons.push(format!("{} Heartbleed: {reason}", heartbleed.version));
    }
    if let Some(robot) = &scan.robot
        && let Some(reason) = &robot.detail
    {
        reasons.push(format!("{} ROBOT: {reason}", robot.version));
    }
    if let Some(ccs) = &scan.ccs_injection
        && let Some(reason) = &ccs.detail
    {
        reasons.push(format!("{} CCS injection: {reason}", ccs.version));
    }
    if let Some(ticketbleed) = &scan.ticketbleed
        && let Some(reason) = &ticketbleed.detail
    {
        reasons.push(format!("{} Ticketbleed: {reason}", ticketbleed.version));
    }
    (!reasons.is_empty()).then(|| {
        Finding::new(FindingId::ScanIncomplete, Severity::Info, "full scan incomplete")
            .with_detail(format!("{}; the results may lack accepted settings", reasons.join("; ")))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use tls_check_probe::{Alert, Rejection};

    use super::*;
    use crate::progress::{Event, Phase, Reporter};
    use ProtocolVersion::{Ssl2, Ssl3, Tls10, Tls11, Tls12, Tls13};

    /// Canned answers per version; records every probe as `"<probe> <version>"`. Every probe takes one
    /// (virtual) second, so tests with paused time can tell concurrent from sequential runs.
    #[derive(Default)]
    struct Fake {
        versions: HashMap<ProtocolVersion, VersionSupport>,
        suites: HashMap<ProtocolVersion, SuiteEnumeration>,
        groups: HashMap<ProtocolVersion, GroupEnumeration>,
        schemes: HashMap<ProtocolVersion, SignatureEnumeration>,
        renegotiation: HashMap<ProtocolVersion, Result<RenegotiationCompression, String>>,
        /// `None`: closes without an answer.
        ssl2: Option<Ssl2Support>,
        /// `None`: refused with `inappropriate_fallback`.
        fallback: Option<Result<probe::FallbackScsv, String>>,
        /// `None`: no heartbeat extension.
        heartbleed: Option<Result<probe::Heartbleed, String>>,
        /// `None`: no RSA key exchange.
        robot: Option<Result<probe::Robot, String>>,
        /// `None`: refused with `unexpected_message`.
        ccs: Option<Result<probe::CcsInjection, String>>,
        /// `None`: no session ticket.
        ticketbleed: Option<Result<probe::Ticketbleed, String>>,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        /// `supported` accept a suite (`0x1301` with TLS 1.3, `0xc02f` before), the others close.
        fn supporting(supported: &[ProtocolVersion]) -> Fake {
            let versions = PROBED_VERSIONS
                .into_iter()
                .map(|v| {
                    let support = if supported.contains(&v) {
                        VersionSupport::Supported { cipher_suite: suite(v) }
                    } else {
                        VersionSupport::NotSupported(Rejection::Closed)
                    };
                    (v, support)
                })
                .collect();
            Fake { versions, ..Fake::default() }
        }

        async fn record(&self, probe: &str, version: ProtocolVersion) {
            self.calls.lock().unwrap().push(format!("{probe} {version}"));
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        fn calls(&self) -> Vec<String> {
            let mut calls = self.calls.lock().unwrap().clone();
            calls.sort();
            calls
        }
    }

    fn suite(version: ProtocolVersion) -> u16 {
        if version == Tls13 { 0x1301 } else { 0xc02f }
    }

    impl Prober for Fake {
        async fn ssl2(&self) -> Ssl2Support {
            self.record("version", Ssl2).await;
            self.ssl2.clone().unwrap_or(Ssl2Support::NotSupported(Rejection::Closed))
        }

        async fn version(&self, version: ProtocolVersion) -> VersionSupport {
            self.record("version", version).await;
            self.versions[&version].clone()
        }

        async fn suites(&self, version: ProtocolVersion) -> SuiteEnumeration {
            self.record("suites", version).await;
            self.suites.get(&version).cloned().unwrap_or(SuiteEnumeration {
                suites: vec![suite(version)],
                preference: None,
                incomplete: None,
            })
        }

        async fn groups(&self, version: ProtocolVersion) -> GroupEnumeration {
            self.record("groups", version).await;
            self.groups.get(&version).cloned().unwrap_or(GroupEnumeration {
                groups: vec![0x001d],
                preference: None,
                dh_bits: None,
                incomplete: None,
            })
        }

        async fn signature_schemes(&self, version: ProtocolVersion) -> SignatureEnumeration {
            self.record("signature_schemes", version).await;
            self.schemes.get(&version).cloned().unwrap_or(SignatureEnumeration {
                schemes: vec![0x0804],
                preference: None,
                incomplete: None,
            })
        }

        async fn renegotiation(&self, version: ProtocolVersion) -> Result<RenegotiationCompression, String> {
            self.record("renegotiation", version).await;
            self.renegotiation
                .get(&version)
                .cloned()
                .unwrap_or(Ok(RenegotiationCompression { secure_renegotiation: true, compression_method: 0 }))
        }

        async fn fallback_scsv(&self, version: ProtocolVersion) -> Result<probe::FallbackScsv, String> {
            self.record("fallback_scsv", version).await;
            self.fallback.clone().unwrap_or(Ok(probe::FallbackScsv::Supported))
        }

        async fn heartbleed(&self, version: ProtocolVersion) -> Result<probe::Heartbleed, String> {
            self.record("heartbleed", version).await;
            self.heartbleed.clone().unwrap_or(Ok(probe::Heartbleed::NoHeartbeat))
        }

        async fn robot(&self, version: ProtocolVersion) -> Result<probe::Robot, String> {
            self.record("robot", version).await;
            self.robot.clone().unwrap_or(Ok(probe::Robot::NoRsaKeyExchange))
        }

        async fn ccs_injection(&self, version: ProtocolVersion) -> Result<probe::CcsInjection, String> {
            self.record("ccs_injection", version).await;
            self.ccs.clone().unwrap_or_else(|| Ok(refused()))
        }

        async fn ticketbleed(&self) -> Result<probe::Ticketbleed, String> {
            self.record("ticketbleed", Tls12).await;
            self.ticketbleed.clone().unwrap_or(Ok(probe::Ticketbleed::NoTicket))
        }
    }

    fn refused() -> probe::CcsInjection {
        probe::CcsInjection { vulnerable: false, reaction: "fatal alert unexpected_message (10)".into() }
    }

    fn version_scan(scan: &Scan, version: ProtocolVersion) -> &VersionScan {
        scan.versions.iter().find(|v| v.version.id == version.id()).unwrap()
    }

    fn names(enumeration: Option<&Enumeration>) -> Vec<&str> {
        enumeration.unwrap().values.iter().map(|c| c.name.as_str()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn enumerates_only_supported_versions_concurrently() {
        let fake = Fake::supporting(&[Ssl3, Tls10, Tls11, Tls12, Tls13]);
        let start = tokio::time::Instant::now();

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        // one round of version probes, then one round of enumerations
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert_eq!(finding, None);
        let ids: Vec<_> = scan.versions.iter().map(|v| (v.version.name.as_str(), v.support)).collect();
        assert_eq!(
            ids,
            [
                ("SSLv2", Support::NotSupported),
                ("SSLv3", Support::Supported),
                ("TLSv1.0", Support::Supported),
                ("TLSv1.1", Support::Supported),
                ("TLSv1.2", Support::Supported),
                ("TLSv1.3", Support::Supported),
            ]
        );
        let mut expected: Vec<_> = [
            "version SSLv2",
            "version SSLv3",
            "version TLSv1.0",
            "version TLSv1.1",
            "version TLSv1.2",
            "version TLSv1.3",
            "suites SSLv3",
            "suites TLSv1.0",
            "suites TLSv1.1",
            "suites TLSv1.2",
            "suites TLSv1.3",
            "groups TLSv1.2",
            "groups TLSv1.3",
            "signature_schemes TLSv1.2",
            "signature_schemes TLSv1.3",
            "renegotiation SSLv3",
            "renegotiation TLSv1.2",
            "fallback_scsv TLSv1.2",
            "heartbleed TLSv1.2",
            "robot TLSv1.2",
            "ccs_injection TLSv1.2",
            "ticketbleed TLSv1.2",
        ]
        .map(str::to_owned)
        .to_vec();
        expected.sort();
        assert_eq!(fake.calls(), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn every_probe_is_a_phase_of_the_endpoint() {
        let fake = Fake::supporting(&[Tls12, Tls13]);
        let (sink, events) = crate::progress::tests::collecting();
        let ip = [192, 0, 2, 1].into();

        scan(&fake, Reporter::new(Some(&sink), Some(ip))).await;

        let events = events.lock().unwrap();
        crate::progress::tests::assert_balanced(&events);
        assert!(events.iter().all(|p| p.endpoint == Some(ip)), "{events:?}");
        let mut started: Vec<_> = events
            .iter()
            .filter_map(|p| match p.event {
                Event::Started(phase) => Some(format!("{phase:?}")),
                _ => None,
            })
            .collect();
        started.sort();
        let mut expected: Vec<_> = PROBED_VERSIONS
            .map(|v| format!("{:?}", Phase::Version(v)))
            .into_iter()
            .chain([format!("{:?}", Phase::Version(Ssl2))])
            .chain(
                [
                    Phase::CipherSuites(Tls12),
                    Phase::CipherSuites(Tls13),
                    Phase::Groups(Tls12),
                    Phase::Groups(Tls13),
                    Phase::SignatureSchemes(Tls12),
                    Phase::SignatureSchemes(Tls13),
                    Phase::Renegotiation(Tls12),
                    Phase::FallbackScsv(Tls12),
                    Phase::Heartbleed(Tls12),
                    Phase::Robot(Tls12),
                    Phase::CcsInjection(Tls12),
                    Phase::Ticketbleed,
                ]
                .map(|phase| format!("{phase:?}")),
            )
            .collect();
        expected.sort();
        assert_eq!(started, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn ssl2_comes_first_with_its_cipher_specs_and_no_enumerations() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.ssl2 = Some(Ssl2Support::Supported { cipher_specs: vec![0x02_0080, 0x01_0080, 0x08_0080] });

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        assert_eq!(scan.versions[0].version.name, "SSLv2");
        let ssl2 = version_scan(&scan, Ssl2);
        assert_eq!((ssl2.support, &ssl2.detail), (Support::Supported, &None));
        let specs: Vec<_> = ssl2.cipher_specs.iter().flatten().map(|s| s.name.as_str()).collect();
        assert_eq!(specs, ["SSL_CK_RC4_128_EXPORT40_WITH_MD5", "SSL_CK_RC4_128_WITH_MD5", "0x080080"]);
        assert_eq!(
            (&ssl2.cipher_suites, &ssl2.groups, &ssl2.signature_schemes, &ssl2.renegotiation),
            (&None, &None, &None, &None)
        );
        assert!(
            !fake.calls().iter().any(|c| c.ends_with("SSLv2") && c != "version SSLv2"),
            "{:?}",
            fake.calls()
        );
        assert_eq!(version_scan(&scan, Tls12).cipher_specs, None);
    }

    #[tokio::test(start_paused = true)]
    async fn ssl2_rejections_and_failures() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.ssl2 = Some(Ssl2Support::NotSupported(Rejection::Ssl2Error(1)));
        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;
        let ssl2 = version_scan(&result, Ssl2);
        assert_eq!(ssl2.support, Support::NotSupported);
        assert_eq!(ssl2.detail.as_deref(), Some("SSLv2 error 0x0001 (NO-CIPHER-ERROR)"));
        assert_eq!(ssl2.cipher_specs, None);
        assert_eq!(finding, None);

        fake.ssl2 = Some(Ssl2Support::Failed("connect: refused".into()));
        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(version_scan(&scan, Ssl2).support, Support::Unknown);
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some("SSLv2: connect: refused; the results may lack accepted settings")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn groups_and_renegotiation_of_the_highest_version_before_tls13() {
        let fake = Fake::supporting(&[Tls10, Tls11]);

        let (scan, _) = scan(&fake, Reporter::new(None, None)).await;

        let calls = fake.calls();
        let probed: Vec<_> =
            calls.iter().filter(|c| !c.starts_with("version ")).map(String::as_str).collect();
        assert_eq!(
            probed,
            [
                "ccs_injection TLSv1.1",
                "fallback_scsv TLSv1.0",
                "groups TLSv1.1",
                "heartbleed TLSv1.1",
                "renegotiation TLSv1.1",
                "robot TLSv1.1",
                "suites TLSv1.0",
                "suites TLSv1.1"
            ]
        );
        let tls10 = version_scan(&scan, Tls10);
        assert_eq!(names(tls10.cipher_suites.as_ref()), ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]);
        assert_eq!((&tls10.groups, &tls10.signature_schemes, &tls10.renegotiation), (&None, &None, &None));
        let tls11 = version_scan(&scan, Tls11);
        assert_eq!(names(tls11.groups.as_ref()), ["x25519"]);
        assert_eq!(
            tls11.renegotiation,
            Some(Renegotiation { secure: Some(true), compression_method: Some(0), detail: None })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_and_unprobed_versions_carry_the_reason() {
        let mut fake = Fake::supporting(&[Tls13]);
        fake.versions.insert(
            Tls10,
            VersionSupport::NotSupported(Rejection::Alert(Alert { level: 2, description: 70 })),
        );
        fake.versions.insert(Tls11, VersionSupport::Failed("connect: refused".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        let ssl3 = version_scan(&scan, Ssl3);
        assert_eq!(ssl3.support, Support::NotSupported);
        assert_eq!(ssl3.detail.as_deref(), Some("connection closed without an answer"));
        assert_eq!(ssl3.cipher_suites, None);
        let tls10 = version_scan(&scan, Tls10);
        assert_eq!(tls10.support, Support::NotSupported);
        assert_eq!(tls10.detail, Some(Rejection::Alert(Alert { level: 2, description: 70 }).to_string()));
        let tls11 = version_scan(&scan, Tls11);
        assert_eq!((tls11.support, tls11.detail.as_deref()), (Support::Unknown, Some("connect: refused")));
        let finding = finding.unwrap();
        assert_eq!((finding.id, finding.severity), (FindingId::ScanIncomplete, Severity::Info));
        assert_eq!(
            finding.detail.as_deref(),
            Some("TLSv1.1: connect: refused; the results may lack accepted settings")
        );
        // without TLS 1.0–1.2 nothing has groups or renegotiation probed but TLS 1.3
        let tls13 = version_scan(&scan, Tls13);
        assert_eq!(tls13.renegotiation, None);
        assert_eq!(names(tls13.groups.as_ref()), ["x25519"]);
    }

    #[tokio::test(start_paused = true)]
    async fn enumeration_results_are_mapped_with_names_and_preference() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.suites.insert(
            Tls12,
            SuiteEnumeration {
                suites: vec![0xc030, 0x0060],
                preference: Some(probe::Preference::Server),
                incomplete: None,
            },
        );
        fake.groups.insert(
            Tls12,
            GroupEnumeration {
                groups: vec![0x0017, 0x001d],
                preference: Some(probe::Preference::Client),
                dh_bits: Some(1024),
                incomplete: None,
            },
        );
        fake.schemes.insert(
            Tls12,
            SignatureEnumeration {
                schemes: vec![0x0804, 0x0201],
                preference: Some(probe::Preference::Mixed),
                incomplete: None,
            },
        );
        fake.renegotiation.insert(
            Tls12,
            Ok(RenegotiationCompression { secure_renegotiation: false, compression_method: 1 }),
        );

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        let tls12 = version_scan(&scan, Tls12);
        assert_eq!(names(tls12.cipher_suites.as_ref()), ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "0x0060"]);
        assert_eq!(tls12.cipher_suites.as_ref().unwrap().preference, Some(Preference::Server));
        assert_eq!(names(tls12.groups.as_ref()), ["secp256r1", "x25519"]);
        assert_eq!(tls12.groups.as_ref().unwrap().preference, Some(Preference::Client));
        assert_eq!(tls12.dh_bits, Some(1024));
        assert_eq!(names(tls12.signature_schemes.as_ref()), ["rsa_pss_rsae_sha256", "rsa_pkcs1_sha1"]);
        assert_eq!(tls12.signature_schemes.as_ref().unwrap().preference, Some(Preference::Mixed));
        assert_eq!(
            tls12.renegotiation,
            Some(Renegotiation { secure: Some(false), compression_method: Some(1), detail: None })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stopped_enumerations_make_the_scan_incomplete() {
        let mut fake = Fake::supporting(&[Tls12, Tls13]);
        fake.suites.insert(
            Tls12,
            SuiteEnumeration {
                suites: vec![0xc02f],
                preference: None,
                incomplete: Some("no answer (timeout)".into()),
            },
        );
        fake.groups.insert(
            Tls13,
            GroupEnumeration {
                groups: vec![],
                preference: None,
                dh_bits: None,
                incomplete: Some("closed".into()),
            },
        );
        fake.schemes.insert(
            Tls13,
            SignatureEnumeration { schemes: vec![], preference: None, incomplete: Some("PQ only".into()) },
        );
        fake.renegotiation.insert(Tls12, Err("reset".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some(
                "TLSv1.2 cipher suites: no answer (timeout); TLSv1.2 renegotiation: reset; TLSv1.3 groups: \
                 closed; TLSv1.3 signature schemes: PQ only; the results may lack accepted settings"
            )
        );
        assert_eq!(
            version_scan(&scan, Tls12).renegotiation,
            Some(Renegotiation { secure: None, compression_method: None, detail: Some("reset".into()) })
        );
        assert_eq!(
            names(version_scan(&scan, Tls12).cipher_suites.as_ref()),
            ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_scsv_with_the_second_highest_supported_version() {
        let mut fake = Fake::supporting(&[Tls10, Tls12, Tls13]);
        fake.ssl2 = Some(Ssl2Support::Supported { cipher_specs: vec![] });

        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        assert!(fake.calls().contains(&"fallback_scsv TLSv1.2".to_owned()), "{:?}", fake.calls());
        assert_eq!(
            result.fallback_scsv,
            Some(FallbackScsv {
                version: CodePoint::version(0x0303),
                supported: Some(true),
                downgrade_sentinel: None,
                detail: None
            })
        );

        fake.fallback = Some(Ok(probe::FallbackScsv::NotSupported { downgrade_sentinel: true }));
        let (scan, _) = scan(&fake, Reporter::new(None, None)).await;
        let fallback = scan.fallback_scsv.unwrap();
        assert_eq!((fallback.supported, fallback.downgrade_sentinel), (Some(false), Some(true)));
    }

    #[tokio::test(start_paused = true)]
    async fn no_fallback_scsv_probe_with_a_single_version() {
        // SSLv2 has no TLS hello, so it does not count as a version to fall back to
        let mut fake = Fake::supporting(&[Tls12]);
        fake.ssl2 = Some(Ssl2Support::Supported { cipher_specs: vec![] });

        let (scan, _) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(scan.fallback_scsv, None);
        assert!(!fake.calls().iter().any(|c| c.starts_with("fallback_scsv")), "{:?}", fake.calls());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_fallback_scsv_probe_makes_the_scan_incomplete() {
        let mut fake = Fake::supporting(&[Tls11, Tls12]);
        fake.fallback = Some(Err("fatal alert protocol_version (70)".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(
            scan.fallback_scsv,
            Some(FallbackScsv {
                version: CodePoint::version(0x0302),
                supported: None,
                downgrade_sentinel: None,
                detail: Some("fatal alert protocol_version (70)".into())
            })
        );
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some(
                "TLSv1.1 fallback SCSV: fatal alert protocol_version (70); the results may lack accepted settings"
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn heartbleed_with_the_highest_version_before_tls13() {
        let mut fake = Fake::supporting(&[Ssl3, Tls10, Tls11, Tls13]);

        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        let probed: Vec<_> = fake.calls().into_iter().filter(|c| c.starts_with("heartbleed")).collect();
        assert_eq!(probed, ["heartbleed TLSv1.1"]);
        let heartbleed = |vulnerable, heartbeat| Heartbleed {
            version: CodePoint::version(0x0302),
            vulnerable,
            heartbeat,
            detail: None,
        };
        assert_eq!(result.heartbleed, Some(heartbleed(Some(false), Some(false))));

        fake.heartbleed = Some(Ok(probe::Heartbleed::NotVulnerable));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.heartbleed, Some(heartbleed(Some(false), Some(true))));

        fake.heartbleed = Some(Ok(probe::Heartbleed::Vulnerable));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.heartbleed, Some(heartbleed(Some(true), Some(true))));
    }

    #[tokio::test(start_paused = true)]
    async fn no_heartbleed_probe_without_tls10_to_tls12() {
        let fake = Fake::supporting(&[Ssl3, Tls13]);

        let (scan, _) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(scan.heartbleed, None);
        assert!(!fake.calls().iter().any(|c| c.starts_with("heartbleed")), "{:?}", fake.calls());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_heartbleed_probe_makes_the_scan_incomplete() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.heartbleed = Some(Err("no answer (timeout)".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(
            scan.heartbleed,
            Some(Heartbleed {
                version: CodePoint::version(0x0303),
                vulnerable: None,
                heartbeat: None,
                detail: Some("no answer (timeout)".into())
            })
        );
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some("TLSv1.2 Heartbleed: no answer (timeout); the results may lack accepted settings")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn robot_with_the_highest_version_before_tls13() {
        let mut fake = Fake::supporting(&[Ssl3, Tls10, Tls11, Tls13]);

        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        let probed: Vec<_> = fake.calls().into_iter().filter(|c| c.starts_with("robot")).collect();
        assert_eq!(probed, ["robot TLSv1.1"]);
        let robot = |vulnerable, rsa_key_exchange, strong_oracle, shortened_flow| Robot {
            version: CodePoint::version(0x0302),
            vulnerable,
            rsa_key_exchange,
            strong_oracle,
            shortened_flow,
            detail: None,
        };
        assert_eq!(result.robot, Some(robot(Some(false), Some(false), None, None)));

        fake.robot = Some(Ok(probe::Robot::NotVulnerable));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.robot, Some(robot(Some(false), Some(true), None, None)));

        fake.robot = Some(Ok(probe::Robot::Vulnerable { strong: true, shortened: false }));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.robot, Some(robot(Some(true), Some(true), Some(true), Some(false))));
    }

    #[tokio::test(start_paused = true)]
    async fn no_robot_probe_without_tls10_to_tls12() {
        let fake = Fake::supporting(&[Ssl3, Tls13]);

        let (scan, _) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(scan.robot, None);
        assert!(!fake.calls().iter().any(|c| c.starts_with("robot")), "{:?}", fake.calls());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_robot_probe_makes_the_scan_incomplete() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.robot = Some(Err("connection refused".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(
            scan.robot,
            Some(Robot {
                version: CodePoint::version(0x0303),
                vulnerable: None,
                rsa_key_exchange: None,
                strong_oracle: None,
                shortened_flow: None,
                detail: Some("connection refused".into())
            })
        );
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some("TLSv1.2 ROBOT: connection refused; the results may lack accepted settings")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ccs_injection_with_the_highest_version_before_tls13() {
        let mut fake = Fake::supporting(&[Ssl3, Tls10, Tls11, Tls13]);

        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(finding, None);
        let probed: Vec<_> = fake.calls().into_iter().filter(|c| c.starts_with("ccs")).collect();
        assert_eq!(probed, ["ccs_injection TLSv1.1"]);
        let ccs = |vulnerable, reaction: &str| CcsInjection {
            version: CodePoint::version(0x0302),
            vulnerable: Some(vulnerable),
            reaction: Some(reaction.into()),
            detail: None,
        };
        assert_eq!(result.ccs_injection, Some(ccs(false, "fatal alert unexpected_message (10)")));

        fake.ccs = Some(Ok(probe::CcsInjection {
            vulnerable: true,
            reaction: "fatal alert bad_record_mac (20)".into(),
        }));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.ccs_injection, Some(ccs(true, "fatal alert bad_record_mac (20)")));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_ccs_injection_probe_makes_the_scan_incomplete() {
        let mut fake = Fake::supporting(&[Tls12]);
        fake.ccs = Some(Err("unexpected record of type 20".into()));

        let (scan, finding) = scan(&fake, Reporter::new(None, None)).await;

        assert_eq!(
            scan.ccs_injection,
            Some(CcsInjection {
                version: CodePoint::version(0x0303),
                vulnerable: None,
                reaction: None,
                detail: Some("unexpected record of type 20".into())
            })
        );
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some(
                "TLSv1.2 CCS injection: unexpected record of type 20; the results may lack accepted settings"
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ticketbleed_only_with_tls12() {
        let mut fake = Fake::supporting(&[Tls11, Tls12, Tls13]);
        let ticketbleed = |vulnerable, session_ticket, detail: Option<&str>| Ticketbleed {
            version: CodePoint::version(0x0303),
            vulnerable,
            session_ticket,
            detail: detail.map(str::to_owned),
        };

        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(finding, None);
        assert_eq!(result.ticketbleed, Some(ticketbleed(Some(false), Some(false), None)));

        fake.ticketbleed = Some(Ok(probe::Ticketbleed::NotVulnerable));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.ticketbleed, Some(ticketbleed(Some(false), Some(true), None)));

        fake.ticketbleed = Some(Ok(probe::Ticketbleed::Vulnerable));
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(result.ticketbleed, Some(ticketbleed(Some(true), Some(true), None)));

        fake.ticketbleed = Some(Err("the server did not resume the session from its ticket".into()));
        let (result, finding) = scan(&fake, Reporter::new(None, None)).await;
        let reason = "the server did not resume the session from its ticket";
        assert_eq!(result.ticketbleed, Some(ticketbleed(None, None, Some(reason))));
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some(format!("TLSv1.2 Ticketbleed: {reason}; the results may lack accepted settings").as_str())
        );

        let fake = Fake::supporting(&[Tls11, Tls13]);
        let (result, _) = scan(&fake, Reporter::new(None, None)).await;
        assert_eq!(
            (result.ticketbleed, result.ccs_injection.map(|c| c.version.name)),
            (None, Some("TLSv1.1".into()))
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("ticketbleed")), "{:?}", fake.calls());
    }
}

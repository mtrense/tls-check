//! The check catalog: one static entry per [`FindingId`], describing what a finding means, the severities
//! it can have, the modes it can trigger in and the conditions it needs (for `--list-checks`).
//!
//! The entries are an exhaustive `match`, so every id has exactly one. The long description is the id's doc
//! comment ([`FindingId::description`]); tests keep the entries consistent with it.

use schemars::JsonSchema;
use serde::Serialize;

use crate::{FindingId, Grade, SCHEMA_VERSION, Severity};
use Condition::{
    AllAddresses, DefaultTrustStores, FirstReachable, HostName, HttpTarget, PubliclyTrusted, StartTls,
};
use FindingId as Id;

/// The check mode a finding can trigger in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The default: one handshake (per address) and the certificate analysis.
    Quick,
    /// `--full`: additionally the raw prober's scan, every address and HSTS.
    Full,
}

/// A precondition (besides mode and network policy) for a finding to be possible at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// The target is a host name (not an IP address).
    HostName,
    /// The host name resolves to several addresses and `--all-ips` is not given: the first reachable
    /// address is checked.
    FirstReachable,
    /// Every address is checked (`--all-ips`, always in full mode).
    AllAddresses,
    /// The connection is upgraded with STARTTLS.
    StartTls,
    /// The target is an HTTP server (HTTPS port or no STARTTLS).
    HttpTarget,
    /// The default trust stores are used (no `--ca-file`).
    DefaultTrustStores,
    /// The leaf certificate is publicly trusted (by the Mozilla roots, so not with `--ca-file`).
    PubliclyTrusted,
}

impl Condition {
    /// Human-readable form, e.g. for a note in `--list-checks`.
    pub const fn description(self) -> &'static str {
        match self {
            Condition::HostName => "host name targets",
            Condition::FirstReachable => "several addresses, without --all-ips",
            Condition::AllAddresses => "every address checked (--all-ips or --full)",
            Condition::StartTls => "STARTTLS",
            Condition::HttpTarget => "HTTP targets",
            Condition::DefaultTrustStores => "without --ca-file",
            Condition::PubliclyTrusted => "publicly trusted leaf (not with --ca-file)",
        }
    }
}

/// One catalog entry: a finding id and when and how it can be reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Check {
    pub id: FindingId,
    /// Short title (the findings' titles may be more specific).
    pub title: &'static str,
    /// The severities the finding can have, from harmless to critical.
    pub severities: &'static [Severity],
    /// The modes it can trigger in.
    pub modes: &'static [Mode],
    /// Whether it needs third-party lookups (OCSP, CRL, AIA, CT log list, CAA, DANE), i.e. never appears
    /// with `--offline`.
    pub online: bool,
    /// Further preconditions, all of which must hold.
    pub conditions: &'static [Condition],
}

const QUICK_FULL: &[Mode] = &[Mode::Quick, Mode::Full];
const FULL: &[Mode] = &[Mode::Full];
const QUICK: &[Mode] = &[Mode::Quick];
const INFO: &[Severity] = &[Severity::Info];
const WARN: &[Severity] = &[Severity::Warn];
const CRIT: &[Severity] = &[Severity::Crit];
const INFO_WARN: &[Severity] = &[Severity::Info, Severity::Warn];
const INFO_CRIT: &[Severity] = &[Severity::Info, Severity::Crit];
const WARN_CRIT: &[Severity] = &[Severity::Warn, Severity::Crit];

/// The catalog, in [`FindingId::ALL`] order (checked at compile time below).
const CATALOG: &[Check] = &[
    entry(
        Id::DnsPartialFailure,
        "DNS lookup of one address family failed",
        INFO,
        QUICK_FULL,
        false,
        &[HostName],
    ),
    entry(
        Id::TcpUnreachableAddress,
        "Addresses unreachable",
        INFO,
        QUICK,
        false,
        &[HostName, FirstReachable],
    ),
    entry(Id::StarttlsNotOffered, "STARTTLS not offered", CRIT, QUICK_FULL, false, &[StartTls]),
    entry(Id::IpFailed, "Address could not be checked", WARN, QUICK_FULL, false, &[HostName, AllAddresses]),
    entry(
        Id::IpVersionMismatch,
        "Addresses negotiate different protocol versions",
        WARN,
        QUICK_FULL,
        false,
        &[HostName, AllAddresses],
    ),
    entry(
        Id::IpCipherMismatch,
        "Addresses negotiate different cipher suites",
        INFO,
        QUICK_FULL,
        false,
        &[HostName, AllAddresses],
    ),
    entry(
        Id::IpLeafMismatch,
        "Addresses present different leaf certificates",
        INFO,
        QUICK_FULL,
        false,
        &[HostName, AllAddresses],
    ),
    entry(Id::KxNoPq, "No post-quantum key exchange", WARN, QUICK_FULL, false, &[]),
    entry(Id::TlsBadSignature, "Handshake signature does not verify", CRIT, QUICK_FULL, false, &[]),
    entry(Id::TlsHandshakeFailed, "TLS handshake failed", CRIT, FULL, false, &[]),
    entry(Id::CertUnparseable, "Certificate cannot be parsed", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertHostnameMismatch, "Certificate does not match the host name", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertExpired, "Certificate expired", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertNotYetValid, "Certificate not yet valid", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertExpiresSoon, "Certificate expires soon", WARN_CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertWeakKey, "Weak certificate key", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertUncommonCurve, "Uncommon certificate key curve", WARN, QUICK_FULL, false, &[]),
    entry(Id::CertWeakSignature, "Weak certificate signature", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertSelfSigned, "Leaf certificate is self-signed", INFO_CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertChainOrder, "Certificate chain is not in order", WARN, QUICK_FULL, false, &[]),
    entry(Id::CertChainExtra, "Unrelated certificate in the chain", WARN, QUICK_FULL, false, &[]),
    entry(Id::CertChainDuplicate, "Certificate sent more than once", INFO, QUICK_FULL, false, &[]),
    entry(Id::CertRootSent, "Root certificate sent", INFO, QUICK_FULL, false, &[]),
    entry(Id::CertIntermediateExpired, "Chain certificate expired", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertIntermediateNotYetValid, "Chain certificate not yet valid", CRIT, QUICK_FULL, false, &[]),
    entry(
        Id::CertSystemStoreUnavailable,
        "System trust store unavailable",
        INFO,
        QUICK_FULL,
        false,
        &[DefaultTrustStores],
    ),
    entry(Id::CertTrustMismatch, "Trust stores disagree", WARN, QUICK_FULL, false, &[DefaultTrustStores]),
    entry(
        Id::CertChainIncomplete,
        "Issuer certificate missing from the chain",
        WARN_CRIT,
        QUICK_FULL,
        false,
        &[],
    ),
    entry(Id::CertUntrusted, "Certificate chain is not trusted", CRIT, QUICK_FULL, false, &[]),
    entry(Id::CertRevoked, "Certificate revoked", CRIT, QUICK_FULL, false, &[]),
    entry(Id::OcspNotStapled, "No stapled OCSP response", INFO, QUICK_FULL, false, &[]),
    entry(Id::OcspInvalid, "OCSP response is invalid", WARN, QUICK_FULL, false, &[]),
    entry(Id::OcspUnknown, "OCSP responder does not know the certificate", WARN, QUICK_FULL, false, &[]),
    entry(Id::OcspQueryFailed, "OCSP responder could not be queried", INFO, QUICK_FULL, true, &[]),
    entry(Id::CrlInvalid, "CRL is invalid", WARN, QUICK_FULL, true, &[]),
    entry(Id::CrlFetchFailed, "CRL could not be downloaded", INFO, QUICK_FULL, true, &[]),
    entry(Id::CtNoScts, "No SCTs", INFO, QUICK_FULL, false, &[PubliclyTrusted]),
    entry(Id::CtMalformed, "SCT list cannot be parsed", WARN, QUICK_FULL, false, &[]),
    entry(Id::CtUnknownLog, "SCT from an unknown CT log", INFO, QUICK_FULL, true, &[]),
    entry(
        Id::CtPolicyNotMet,
        "SCTs do not satisfy the CT policy",
        WARN,
        QUICK_FULL,
        true,
        &[PubliclyTrusted],
    ),
    entry(Id::CtLogListFailed, "CT log list could not be downloaded", INFO, QUICK_FULL, true, &[]),
    entry(
        Id::CaaNotPermitted,
        "CAA records do not permit the issuer",
        WARN,
        QUICK_FULL,
        true,
        &[HostName, PubliclyTrusted],
    ),
    entry(
        Id::CaaUnknownIssuer,
        "Certificate issuer has no known CAA identity",
        INFO,
        QUICK_FULL,
        true,
        &[HostName, PubliclyTrusted],
    ),
    entry(Id::CaaLookupFailed, "CAA records could not be looked up", INFO, QUICK_FULL, true, &[HostName]),
    entry(
        Id::CaaIdentifiersFailed,
        "CAA identifiers could not be downloaded",
        INFO,
        QUICK_FULL,
        true,
        &[HostName],
    ),
    entry(
        Id::DaneMismatch,
        "No TLSA record matches the certificate chain",
        WARN_CRIT,
        QUICK_FULL,
        true,
        &[HostName],
    ),
    entry(Id::DaneInsecure, "TLSA records are not DNSSEC-secure", WARN, QUICK_FULL, true, &[HostName]),
    entry(Id::DaneBogus, "TLSA records fail DNSSEC validation", CRIT, QUICK_FULL, true, &[HostName]),
    entry(Id::DaneUnusable, "No usable TLSA records", INFO, QUICK_FULL, true, &[HostName]),
    entry(Id::DaneLookupFailed, "TLSA records could not be looked up", INFO, QUICK_FULL, true, &[HostName]),
    entry(Id::ScanIncomplete, "Full scan incomplete", INFO, FULL, false, &[]),
    entry(Id::ProtoSslv2, "SSLv2 supported (DROWN)", CRIT, FULL, false, &[]),
    entry(Id::ProtoSslv3, "SSLv3 supported (POODLE)", CRIT, FULL, false, &[]),
    entry(Id::ProtoLegacyTls, "TLS 1.0/1.1 supported", WARN, FULL, false, &[]),
    entry(Id::ProtoNoTls13, "TLS 1.3 not supported", WARN, FULL, false, &[]),
    entry(Id::ProtoNoFallbackScsv, "TLS_FALLBACK_SCSV not supported", INFO_WARN, FULL, false, &[]),
    entry(Id::CipherInsecure, "Insecure cipher suites accepted", CRIT, FULL, false, &[]),
    entry(Id::CipherBlock64, "64-bit block cipher suites accepted (SWEET32)", WARN, FULL, false, &[]),
    entry(
        Id::CipherNoForwardSecrecy,
        "Cipher suites without forward secrecy accepted",
        WARN,
        FULL,
        false,
        &[],
    ),
    entry(Id::CipherBeast, "CBC cipher suites with SSLv3/TLS 1.0 (BEAST)", WARN, FULL, false, &[]),
    entry(Id::KxWeakDh, "Weak DH parameters (Logjam)", WARN_CRIT, FULL, false, &[]),
    entry(Id::TlsCompression, "TLS compression enabled (CRIME)", CRIT, FULL, false, &[]),
    entry(Id::TlsInsecureRenegotiation, "Secure renegotiation not supported", CRIT, FULL, false, &[]),
    entry(Id::TlsHeartbleed, "Heartbleed (CVE-2014-0160)", CRIT, FULL, false, &[]),
    entry(Id::TlsRobot, "ROBOT (Bleichenbacher oracle)", CRIT, FULL, false, &[]),
    entry(Id::TlsCcsInjection, "CCS injection (CVE-2014-0224)", CRIT, FULL, false, &[]),
    entry(Id::TlsTicketbleed, "Ticketbleed (CVE-2016-9244)", CRIT, FULL, false, &[]),
    entry(Id::SigWeakScheme, "Weak handshake signature schemes accepted", INFO_WARN, FULL, false, &[]),
    entry(Id::HstsMissing, "No HSTS header", WARN, FULL, false, &[HttpTarget]),
    entry(Id::HstsInvalid, "Invalid HSTS header", WARN, FULL, false, &[HttpTarget]),
    entry(Id::HstsShortMaxAge, "HSTS max-age below 6 months", WARN, FULL, false, &[HttpTarget]),
    entry(Id::HstsRequestFailed, "HSTS not checked", INFO, FULL, false, &[HttpTarget]),
];

const _: () = {
    assert!(CATALOG.len() == FindingId::ALL.len());
    let mut i = 0;
    while i < CATALOG.len() {
        assert!(CATALOG[i].id as usize == FindingId::ALL[i] as usize, "catalog not in FindingId::ALL order");
        i += 1;
    }
};

const fn entry(
    id: FindingId,
    title: &'static str,
    severities: &'static [Severity],
    modes: &'static [Mode],
    online: bool,
    conditions: &'static [Condition],
) -> Check {
    Check { id, title, severities, modes, online, conditions }
}

impl Check {
    /// The catalog entry of `id`.
    pub fn of(id: FindingId) -> Check {
        CATALOG[id as usize]
    }

    /// Every entry, in [`FindingId::ALL`] order.
    pub fn all() -> impl Iterator<Item = Check> {
        CATALOG.iter().copied()
    }

    /// The area the check belongs to: the id's prefix, e.g. `cert` for `cert.expired`.
    pub fn area(&self) -> &'static str {
        self.id.as_str().split_once('.').map_or(self.id.as_str(), |(area, _)| area)
    }

    /// The long description (the id's doc comment).
    pub fn description(&self) -> &'static str {
        self.id.description()
    }

    /// Whether the finding can appear in `mode`, with third-party lookups allowed (`online`) or not.
    pub fn runs_in(&self, mode: Mode, online: bool) -> bool {
        self.modes.contains(&mode) && (online || !self.online)
    }

    /// The best grade a full-mode report can get with this finding at `severity` (README "Grade"); `None` if
    /// it does not cap.
    ///
    /// `CRIT` caps at `F`; `WARN` at `C` for TLS 1.0/1.1, at `A-` for the "modern best practice" warnings (no
    /// TLS 1.3, no post-quantum key exchange, no `TLS_FALLBACK_SCSV`, missing, invalid or short HSTS) and at `B` otherwise; a failed
    /// HSTS request at `A` (no `A+` without a policy); `OK` and other `INFO` findings do not cap. The engine
    /// may waive a cap depending on the report (`dane.insecure` with an indeterminate DNSSEC status).
    pub fn grade_cap(&self, severity: Severity) -> Option<Grade> {
        match (severity, self.id) {
            (Severity::Crit, _) => Some(Grade::F),
            (Severity::Info, Id::HstsRequestFailed) => Some(Grade::A),
            (Severity::Ok | Severity::Info, _) => None,
            (Severity::Warn, Id::ProtoLegacyTls) => Some(Grade::C),
            (
                Severity::Warn,
                Id::ProtoNoTls13
                | Id::KxNoPq
                | Id::ProtoNoFallbackScsv
                | Id::HstsShortMaxAge
                | Id::HstsMissing
                | Id::HstsInvalid,
            ) => Some(Grade::AMinus),
            (Severity::Warn, _) => Some(Grade::B),
        }
    }

    /// The grade caps of the severities the finding can have.
    pub fn grade_caps(&self) -> impl Iterator<Item = (Severity, Grade)> + '_ {
        self.severities.iter().filter_map(|&s| self.grade_cap(s).map(|g| (s, g)))
    }
}

/// The catalog as printed by `--list-checks --json`: the selected entries with their area, description and
/// grade caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Catalog {
    /// Version of the JSON format (`SCHEMA_VERSION` in the model, shared with the report).
    #[schemars(extend("const" = SCHEMA_VERSION))]
    pub schema_version: u32,
    /// The entries, in finding id order (as defined in the code, roughly by area).
    pub checks: Vec<CatalogEntry>,
}

impl Catalog {
    /// A catalog of the given entries (e.g. [`Check::all`] filtered by [`Check::runs_in`]).
    pub fn new(checks: impl IntoIterator<Item = Check>) -> Self {
        Catalog {
            schema_version: SCHEMA_VERSION,
            checks: checks.into_iter().map(CatalogEntry::from).collect(),
        }
    }

    /// Every entry.
    pub fn all() -> Self {
        Catalog::new(Check::all())
    }
}

/// One entry of [`Catalog`]: a [`Check`] with its derived properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CatalogEntry {
    pub id: FindingId,
    /// The id's prefix, e.g. `cert` for `cert.expired`.
    pub area: &'static str,
    /// Short title (the findings' titles may be more specific).
    pub title: &'static str,
    /// Severity and meaning (the finding id's description in the report schema).
    pub description: &'static str,
    /// The severities the finding can have, from harmless to critical.
    pub severities: &'static [Severity],
    /// The modes it can trigger in.
    pub modes: &'static [Mode],
    /// Whether it needs third-party lookups, i.e. never appears with `--offline`.
    pub online: bool,
    /// Further preconditions, all of which must hold.
    pub conditions: &'static [Condition],
    /// The best grade a full-mode report can get with the finding, per severity that caps (`OK` and most
    /// `INFO` findings do not).
    pub grade_caps: Vec<SeverityCap>,
}

/// A grade cap of a [`CatalogEntry`]: the finding at `severity` caps the grade at `grade`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SeverityCap {
    pub severity: Severity,
    pub grade: Grade,
}

impl From<Check> for CatalogEntry {
    fn from(check: Check) -> Self {
        CatalogEntry {
            id: check.id,
            area: check.area(),
            title: check.title,
            description: check.description(),
            severities: check.severities,
            modes: check.modes,
            online: check.online,
            conditions: check.conditions,
            grade_caps: check.grade_caps().map(|(severity, grade)| SeverityCap { severity, grade }).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const SEVERITIES: [(Severity, &str); 4] = [
        (Severity::Ok, "`OK`"),
        (Severity::Info, "`INFO`"),
        (Severity::Warn, "`WARN`"),
        (Severity::Crit, "`CRIT`"),
    ];

    #[test]
    fn every_id_has_its_own_entry() {
        let entries: Vec<_> = Check::all().collect();
        assert_eq!(entries.len(), FindingId::ALL.len());
        for (entry, &id) in entries.iter().zip(FindingId::ALL) {
            assert_eq!(entry.id, id);
            assert!(!entry.title.is_empty(), "{id}");
            assert!(!entry.title.ends_with('.'), "{id}");
            assert!(!entry.modes.is_empty(), "{id}");
        }
    }

    #[test]
    fn severities_and_modes_are_sorted_and_unique() {
        for entry in Check::all() {
            assert!(entry.severities.windows(2).all(|w| w[0] < w[1]), "{}", entry.id);
            assert!(entry.modes.windows(2).all(|w| w[0] < w[1]), "{}", entry.id);
            assert!(entry.conditions.windows(2).all(|w| w[0] < w[1]), "{}", entry.id);
            assert!(!entry.severities.is_empty(), "{}", entry.id);
        }
    }

    #[test]
    fn severities_match_the_description() {
        for entry in Check::all() {
            let described: BTreeSet<_> =
                SEVERITIES.iter().filter(|(_, s)| entry.description().contains(s)).map(|&(s, _)| s).collect();
            let listed: BTreeSet<_> = entry.severities.iter().copied().collect();
            assert_eq!(listed, described, "{}", entry.id);
        }
    }

    #[test]
    fn modes_online_and_http_match_the_description() {
        for entry in Check::all() {
            let description = entry.description();
            let id = entry.id;
            assert_eq!(!entry.modes.contains(&Mode::Quick), description.contains("full mode"), "{id}");
            assert_eq!(entry.online, description.contains("(online only)"), "{id}");
            assert_eq!(
                entry.conditions.contains(&Condition::HttpTarget),
                description.contains("HTTP targets"),
                "{id}"
            );
            if description.contains("--all-ips") || entry.area() == "ip" {
                assert!(entry.conditions.contains(&Condition::AllAddresses), "{id}");
            }
        }
    }

    #[test]
    fn known_entries() {
        let expired = Check::of(FindingId::CertExpired);
        assert_eq!(expired.area(), "cert");
        assert_eq!(expired.severities, [Severity::Crit]);
        assert_eq!(expired.modes, [Mode::Quick, Mode::Full]);
        assert!(!expired.online && expired.conditions.is_empty());
        assert_eq!(expired.description(), "`CRIT`: the leaf certificate has expired.");

        let hsts = Check::of(FindingId::HstsMissing);
        assert_eq!(hsts.modes, [Mode::Full]);
        assert_eq!(hsts.conditions, [Condition::HttpTarget]);

        let dane = Check::of(FindingId::DaneMismatch);
        assert!(dane.online);
        assert_eq!(dane.severities, [Severity::Warn, Severity::Crit]);
        assert_eq!(dane.conditions, [Condition::HostName]);

        let unreachable = Check::of(FindingId::TcpUnreachableAddress);
        assert_eq!(unreachable.modes, [Mode::Quick]);
        assert_eq!(unreachable.conditions, [Condition::HostName, Condition::FirstReachable]);
    }

    #[test]
    fn runs_in_filters_by_mode_and_network() {
        let hsts = Check::of(FindingId::HstsMissing);
        assert!(hsts.runs_in(Mode::Full, false));
        assert!(!hsts.runs_in(Mode::Quick, true));
        let caa = Check::of(FindingId::CaaNotPermitted);
        assert!(caa.runs_in(Mode::Quick, true));
        assert!(!caa.runs_in(Mode::Quick, false));
    }

    #[test]
    fn grade_caps() {
        let cap = |id, severity| Check::of(id).grade_cap(severity);
        assert_eq!(cap(FindingId::CertExpired, Severity::Crit), Some(Grade::F));
        assert_eq!(cap(FindingId::CertExpiresSoon, Severity::Ok), None);
        assert_eq!(cap(FindingId::OcspNotStapled, Severity::Info), None);
        assert_eq!(cap(FindingId::HstsRequestFailed, Severity::Info), Some(Grade::A));
        assert_eq!(cap(FindingId::ProtoLegacyTls, Severity::Warn), Some(Grade::C));
        for id in [
            FindingId::ProtoNoTls13,
            FindingId::KxNoPq,
            FindingId::ProtoNoFallbackScsv,
            FindingId::HstsShortMaxAge,
            FindingId::HstsMissing,
            FindingId::HstsInvalid,
        ] {
            assert_eq!(cap(id, Severity::Warn), Some(Grade::AMinus), "{id}");
        }
        assert_eq!(cap(FindingId::CertChainOrder, Severity::Warn), Some(Grade::B));
        assert_eq!(cap(FindingId::DaneInsecure, Severity::Warn), Some(Grade::B));
        assert_eq!(
            Check::of(FindingId::KxWeakDh).grade_caps().collect::<Vec<_>>(),
            [(Severity::Warn, Grade::B), (Severity::Crit, Grade::F)]
        );
        assert_eq!(Check::of(FindingId::OcspNotStapled).grade_caps().count(), 0);
    }

    #[test]
    fn json() {
        let json = serde_json::to_value(Check::of(FindingId::KxWeakDh)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "id": "kx.weak_dh",
                "title": "Weak DH parameters (Logjam)",
                "severities": ["warn", "crit"],
                "modes": ["full"],
                "online": false,
                "conditions": [],
            })
        );
        let json = serde_json::to_value(Condition::DefaultTrustStores).unwrap();
        assert_eq!(json, "default_trust_stores");
    }

    #[test]
    fn catalog_json_has_area_description_and_grade_caps() {
        let catalog = Catalog::new([Check::of(FindingId::KxWeakDh), Check::of(FindingId::HstsMissing)]);
        let json = serde_json::to_value(&catalog).unwrap();
        assert_eq!(json["schema_version"], SCHEMA_VERSION);
        assert_eq!(
            json["checks"][0],
            serde_json::json!({
                "id": "kx.weak_dh",
                "area": "kx",
                "title": "Weak DH parameters (Logjam)",
                "description": Check::of(FindingId::KxWeakDh).description(),
                "severities": ["warn", "crit"],
                "modes": ["full"],
                "online": false,
                "conditions": [],
                "grade_caps": [{"severity": "warn", "grade": "B"}, {"severity": "crit", "grade": "F"}],
            })
        );
        assert_eq!(json["checks"][1]["conditions"], serde_json::json!(["http_target"]));
        assert_eq!(json["checks"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn catalog_of_everything() {
        assert_eq!(Catalog::all().checks.len(), FindingId::ALL.len());
        assert_eq!(Catalog::all().checks[0].id, FindingId::ALL[0]);
    }
}

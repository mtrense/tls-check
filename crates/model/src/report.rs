//! Report, findings, severities and grades.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::finding_id::FindingId;
use crate::registry::{CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme, Ssl2CipherSpec};
use crate::target::Target;

/// Version of the JSON format, the `schema_version` field of [`Report`] and [`ErrorReport`].
///
/// Incremented on incompatible changes (fields removed, renamed or retyped); new fields and new finding ids
/// do not change it.
pub const SCHEMA_VERSION: u32 = 1;

/// Severity of a finding, ordered from harmless to critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Crit,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Severity::Ok => "OK",
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Crit => "CRIT",
        })
    }
}

/// Overall letter grade (full mode only), ordered from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Grade {
    #[serde(rename = "A+")]
    APlus,
    A,
    #[serde(rename = "A-")]
    AMinus,
    B,
    C,
    F,
}

/// A finding that caps the grade (full mode): the best grade the report can get because of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct GradeCap {
    /// The finding (by id; it may occur once per endpoint, e.g. `proto.legacy_tls`, but caps only once).
    pub id: FindingId,
    /// The grade it caps at, e.g. `C` for `proto.legacy_tls` or `F` for any `CRIT` finding.
    pub grade: Grade,
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Grade::APlus => "A+",
            Grade::A => "A",
            Grade::AMinus => "A-",
            Grade::B => "B",
            Grade::C => "C",
            Grade::F => "F",
        })
    }
}

/// A single check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Stable machine-readable identifier, serialized as e.g. `cert.expired`.
    pub id: FindingId,
    pub severity: Severity,
    /// One-line human-readable summary.
    pub title: String,
    /// Optional explanation or remediation hint.
    pub detail: Option<String>,
}

impl Finding {
    pub fn new(id: FindingId, severity: Severity, title: impl Into<String>) -> Self {
        Finding { id, severity, title: title.into(), detail: None }
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// A TLS registry value: IANA code point plus display name (hex code point if unregistered).
///
/// Displays as its name. Names come from the IANA registries; details such as a cipher suite's algorithms
/// are looked up by `id` (`registry::CipherSuite::from_id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct CodePoint {
    pub id: u16,
    pub name: String,
}

impl CodePoint {
    pub fn new(id: u16, name: impl Into<String>) -> Self {
        CodePoint { id, name: name.into() }
    }

    /// A protocol version, named by [`ProtocolVersion`](crate::registry::ProtocolVersion).
    pub fn version(id: u16) -> Self {
        Self::named(id, ProtocolVersion::from_id(id).map(ProtocolVersion::name))
    }

    /// A cipher suite, named by [`CipherSuite`](crate::registry::CipherSuite).
    pub fn cipher_suite(id: u16) -> Self {
        Self::named(id, CipherSuite::from_id(id).map(|s| s.name))
    }

    /// A key exchange group, named by [`NamedGroup`](crate::registry::NamedGroup).
    pub fn group(id: u16) -> Self {
        Self::named(id, NamedGroup::from_id(id).map(|g| g.name))
    }

    /// A signature scheme, named by [`SignatureScheme`](crate::registry::SignatureScheme).
    pub fn signature_scheme(id: u16) -> Self {
        Self::named(id, SignatureScheme::from_id(id).map(|s| s.name))
    }

    fn named(id: u16, name: Option<&str>) -> Self {
        CodePoint { id, name: name.map_or_else(|| format!("{id:#06x}"), str::to_owned) }
    }
}

/// An `SSLv2` cipher spec: a 3-byte code with its name (from [`Ssl2CipherSpec`], hex for unknown codes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct CipherSpec {
    pub id: u32,
    pub name: String,
}

impl CipherSpec {
    pub fn ssl2(id: u32) -> Self {
        CipherSpec {
            id,
            name: Ssl2CipherSpec::from_id(id).map_or_else(|| format!("{id:#08x}"), |s| s.name.to_owned()),
        }
    }
}

impl fmt::Display for CipherSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl fmt::Display for CodePoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Negotiated handshake parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Handshake {
    /// Server name sent in the SNI extension; `None` if none was sent (IP target or `--no-sni`).
    pub sni: Option<String>,
    /// Protocol version, e.g. `0x0304` `TLSv1.3`.
    pub version: CodePoint,
    /// IANA cipher suite, e.g. `0x1301` `TLS_AES_128_GCM_SHA256`.
    pub cipher_suite: CodePoint,
    /// Key exchange group, e.g. `0x11ec` `X25519MLKEM768`; `None` for TLS 1.2 RSA key exchange.
    pub key_exchange_group: Option<CodePoint>,
    pub alpn: Option<String>,
    pub ocsp_stapled: bool,
    /// The server's request for a client certificate (mutual TLS); `None` if it requested none.
    pub client_auth: Option<ClientAuthRequest>,
    /// Signed certificate timestamps seen; `None` while they are not counted.
    pub sct_count: Option<usize>,
    /// From sending the `ClientHello` to the completed handshake, in milliseconds.
    #[serde(rename = "handshake_time_ms", with = "millis")]
    #[schemars(rename = "handshake_time_ms", with = "millis::Millis")]
    pub handshake_time: Duration,
}

/// A server's request for a client certificate (`CertificateRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientAuthRequest {
    /// Distinguished names of the CAs whose client certificates the server accepts, as sent by the server
    /// (RFC 4514 style, hex if unparseable); empty if the server named none.
    pub acceptable_cas: Vec<String>,
    /// Whether a client certificate (`--client-cert`) was sent in response.
    pub sent: bool,
}

/// One entry of the presented chain: a parsed certificate or a placeholder for one that could not be
/// parsed, so positions in the chain match the order sent (`#i` in findings and output).
///
/// JSON: the certificate's fields plus `"status": "parsed"`, or `{"status": "unparseable", "error", "fingerprints"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "lowercase")]
#[expect(
    clippy::large_enum_variant,
    reason = "nearly every entry is parsed; boxing would only add indirection"
)]
pub enum ChainEntry {
    Parsed(Certificate),
    Unparseable(UnparseableCertificate),
}

impl ChainEntry {
    /// The parsed certificate, `None` for an unparseable entry.
    pub fn certificate(&self) -> Option<&Certificate> {
        match self {
            Self::Parsed(cert) => Some(cert),
            Self::Unparseable(_) => None,
        }
    }

    /// Digests of the DER as sent (available for unparseable entries too).
    pub fn fingerprints(&self) -> &Fingerprints {
        match self {
            Self::Parsed(cert) => &cert.fingerprints,
            Self::Unparseable(entry) => &entry.fingerprints,
        }
    }
}

/// A certificate of the presented chain that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnparseableCertificate {
    /// Parser message.
    pub error: String,
    pub fingerprints: Fingerprints,
}

/// One certificate of the presented chain, as parsed (not judged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Certificate {
    /// Distinguished name, RFC 4514 style (e.g. `CN=example.com, O=Example`).
    pub subject: String,
    pub subject_alt_names: Vec<AltName>,
    pub issuer: String,
    /// Issued by itself: subject and issuer are the same DER name and, if the certificate carries both key
    /// identifiers, the authority key identifier equals the subject key identifier (signature not verified).
    pub self_signed: bool,
    /// Serial number as colon-separated lowercase hex bytes (`04:a3:…`).
    pub serial: String,
    pub fingerprints: Fingerprints,
    pub public_key: PublicKey,
    /// Signature algorithm name (e.g. `sha256WithRSAEncryption`, `ecdsa-with-SHA256`), dotted OID if unknown.
    pub signature_algorithm: String,
    pub validity: Validity,
    /// Subject key identifier extension, colon-separated uppercase hex (`9F:2B:…`); `None` if absent.
    pub subject_key_id: Option<String>,
    /// Key identifier of the authority key identifier extension (the issuer's subject key identifier),
    /// colon-separated uppercase hex; `None` if absent.
    pub authority_key_id: Option<String>,
}

/// A subject alternative name entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum AltName {
    Dns(String),
    Ip(IpAddr),
    Email(String),
    Uri(String),
    /// Any other kind (directory name, other name, …), described as text.
    Other(String),
}

impl fmt::Display for AltName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AltName::Dns(name) => f.write_str(name),
            AltName::Ip(ip) => ip.fmt(f),
            AltName::Email(email) => write!(f, "email:{email}"),
            AltName::Uri(uri) => write!(f, "URI:{uri}"),
            AltName::Other(other) => f.write_str(other),
        }
    }
}

/// Digests of the DER encoding, colon-separated uppercase hex (`AB:CD:…`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Fingerprints {
    pub sha256: String,
    pub sha1: String,
}

/// Subject public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublicKey {
    /// `RSA`, `RSASSA-PSS`, `EC`, `Ed25519`, `Ed448`, `DSA`, or the dotted OID if unknown.
    pub algorithm: String,
    /// Key size in bits, `None` if unknown.
    pub bits: Option<u32>,
    /// Named curve for EC keys (e.g. `secp256r1`, dotted OID if unknown).
    pub curve: Option<String>,
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.algorithm)?;
        if let Some(curve) = &self.curve {
            write!(f, " {curve}")?;
        }
        if let Some(bits) = self.bits {
            write!(f, " ({bits} bit)")?;
        }
        Ok(())
    }
}

/// Validity period (UTC), serialized as RFC 3339.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Validity {
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "Rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "Rfc3339")]
    pub not_after: OffsetDateTime,
}

/// Revocation status of the leaf certificate, from a stapled OCSP response or (online) the OCSP responder,
/// else (online) the CRL.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Revocation {
    pub status: RevocationStatus,
    /// Where the status comes from; `None` if no usable answer was obtained.
    pub source: Option<RevocationSource>,
    /// OCSP responder named by the leaf certificate (Authority Information Access); `None` if it names none.
    pub ocsp_responder: Option<String>,
    /// CRL distribution point of the leaf certificate: the one the status comes from, else the first one named
    /// (full names only); `None` if it names none.
    pub crl_distribution_point: Option<String>,
    /// Time the status was known to be correct (`thisUpdate`).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<Rfc3339>")]
    pub this_update: Option<OffsetDateTime>,
    /// Time newer information will be available (`nextUpdate`); `None` if not given.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<Rfc3339>")]
    pub next_update: Option<OffsetDateTime>,
    /// Time of the revocation (status `revoked`).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<Rfc3339>")]
    pub revoked_at: Option<OffsetDateTime>,
    /// RFC 5280 `CRLReason` of the revocation (e.g. `keyCompromise`), if given.
    pub revocation_reason: Option<String>,
    /// Why the status is unknown (e.g. "not queried (--offline)"); `None` otherwise.
    pub detail: Option<String>,
}

/// Revocation status of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RevocationStatus {
    Good,
    Revoked,
    /// Not determined (see `detail`), or the responder does not know the certificate.
    #[default]
    Unknown,
}

impl fmt::Display for RevocationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            RevocationStatus::Good => "good",
            RevocationStatus::Revoked => "revoked",
            RevocationStatus::Unknown => "unknown",
        })
    }
}

/// Where a revocation status comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSource {
    /// The OCSP response stapled by the server.
    OcspStapled,
    /// The OCSP responder, queried by tls-check (online only).
    OcspResponder,
    /// The CRL, downloaded by tls-check when no OCSP answer was usable (online only).
    Crl,
}

impl fmt::Display for RevocationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            RevocationSource::OcspStapled => "stapled OCSP response",
            RevocationSource::OcspResponder => "OCSP responder",
            RevocationSource::Crl => "CRL",
        })
    }
}

/// Certificate Transparency (RFC 6962): the signed certificate timestamps (SCTs) delivered with the leaf
/// certificate and (online) the logs they come from, according to the CT log list.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Ct {
    /// SCTs embedded in the leaf certificate, then those of the stapled OCSP response, then those of the
    /// `signed_certificate_timestamp` TLS extension (requested by a separate raw handshake, counted only if
    /// it got the same leaf). Signatures are not verified.
    pub scts: Vec<Sct>,
    /// Whether the SCTs satisfy Chrome's CT policy (see `ct.policy_not_met`); `None` if the log list was not
    /// checked (see `detail`) or the leaf is not trusted by the Mozilla roots.
    pub policy_met: Option<bool>,
    /// Why the SCTs were not checked against the log list (e.g. "log list not checked (--offline)"), or why
    /// some could not be read; `None` otherwise.
    pub detail: Option<String>,
    /// Why the SCTs of the TLS extension are unknown (e.g. "TLS extension not read (TLS 1.3: …; TLS 1.2: …)"
    /// when the raw handshake failed, or not counted because it got another leaf); `None` if the extension
    /// was read, whether or not it held SCTs.
    pub extension_detail: Option<String>,
}

/// A signed certificate timestamp: a log's promise to publish the certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Sct {
    pub source: SctSource,
    /// Log id (SHA-256 hash of the log's public key), base64.
    pub log_id: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "Rfc3339")]
    pub timestamp: OffsetDateTime,
    /// The log according to the CT log list; `None` if it is not listed or the list was not checked.
    pub log: Option<CtLog>,
}

/// Where an SCT was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SctSource {
    /// Embedded in the certificate.
    Embedded,
    /// In the OCSP response stapled by the server.
    OcspStapled,
    /// In the `signed_certificate_timestamp` TLS extension (RFC 6962 §3.3.1).
    TlsExtension,
}

impl fmt::Display for SctSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            SctSource::Embedded => "embedded",
            SctSource::OcspStapled => "stapled OCSP response",
            SctSource::TlsExtension => "TLS extension",
        })
    }
}

/// A CT log as listed in the CT log list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CtLog {
    /// E.g. `Google 'Argon2026h2'`.
    pub description: String,
    /// E.g. `Google`.
    pub operator: String,
    pub state: CtLogState,
}

/// State of a CT log in the log list; SCTs count for the CT policy from `qualified`, `usable` and `readonly`
/// logs, and from `retired` logs if issued before the retirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CtLogState {
    Pending,
    Qualified,
    Usable,
    Readonly,
    Retired,
    Rejected,
}

impl fmt::Display for CtLogState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            CtLogState::Pending => "pending",
            CtLogState::Qualified => "qualified",
            CtLogState::Usable => "usable",
            CtLogState::Readonly => "readonly",
            CtLogState::Retired => "retired",
            CtLogState::Rejected => "rejected",
        })
    }
}

/// A set of trust anchors the presented chain is validated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TrustStoreKind {
    /// The operating system's trust store.
    System,
    /// The bundled Mozilla root set.
    Mozilla,
    /// The roots from `--ca-file` (replaces both others).
    Custom,
}

impl fmt::Display for TrustStoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            TrustStoreKind::System => "system store",
            TrustStoreKind::Mozilla => "Mozilla roots",
            TrustStoreKind::Custom => "--ca-file",
        })
    }
}

/// Outcome of validating the presented chain against one trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustResult {
    pub store: TrustStoreKind,
    pub trusted: bool,
    /// Subject of the trust anchor the validated path ends in (only when trusted).
    pub anchor: Option<String>,
    /// Why validation failed (only when not trusted).
    pub error: Option<String>,
}

/// One address of the target that was checked: either the full result of the handshake with it, or why
/// the check of that address failed.
///
/// JSON: the result's fields plus `"status": "checked"`, or `{"status": "failed", "peer", "error"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "lowercase")]
#[expect(clippy::large_enum_variant, reason = "a handful per report; failed endpoints are rare")]
pub enum Endpoint {
    Checked(CheckedEndpoint),
    Failed(FailedEndpoint),
}

impl Endpoint {
    /// Address and port of the endpoint.
    pub fn peer(&self) -> SocketAddr {
        match self {
            Self::Checked(endpoint) => endpoint.peer,
            Self::Failed(endpoint) => endpoint.peer,
        }
    }

    /// The checked result, `None` for a failed endpoint.
    pub fn checked(&self) -> Option<&CheckedEndpoint> {
        match self {
            Self::Checked(endpoint) => Some(endpoint),
            Self::Failed(_) => None,
        }
    }

    /// The full-mode scan: of a checked endpoint, or of a failed one whose handshake failed; `None` otherwise.
    pub fn scan(&self) -> Option<&Scan> {
        match self {
            Self::Checked(endpoint) => endpoint.scan.as_ref(),
            Self::Failed(endpoint) => endpoint.scan.as_ref(),
        }
    }

    /// Findings about this endpoint (none for a failed one; its failure is a finding of the report).
    pub fn findings(&self) -> &[Finding] {
        match self {
            Self::Checked(endpoint) => &endpoint.findings,
            Self::Failed(_) => &[],
        }
    }
}

/// A certificate downloaded via Authority Information Access to complete the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FetchedCertificate {
    /// The CA issuers URL it was downloaded from.
    pub url: String,
    pub subject: String,
}

/// Result of the handshake with one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckedEndpoint {
    /// Address and port connected to.
    pub peer: SocketAddr,
    /// Duration of the successful TCP connect, in milliseconds.
    #[serde(rename = "connect_time_ms", with = "millis")]
    #[schemars(rename = "connect_time_ms", with = "millis::Millis")]
    pub connect_time: Duration,
    pub handshake: Handshake,
    /// Presented chain in the order sent by the server (leaf first), unparseable certificates included.
    pub chain: Vec<ChainEntry>,
    /// One result per trust store used; empty if the chain was not validated (e.g. unparseable leaf).
    /// Validated with the certificates in `aia_fetched` appended if that is not empty.
    pub trust: Vec<TrustResult>,
    /// Certificates the server does not send that were downloaded via Authority Information Access
    /// (`caIssuers`, online only) and completed the chain; empty unless they made it trusted.
    pub aia_fetched: Vec<FetchedCertificate>,
    /// Revocation status of the leaf certificate.
    pub revocation: Revocation,
    /// Certificate Transparency: the SCTs delivered with the leaf certificate.
    pub ct: Ct,
    /// Whether the chain matches the target's TLSA records (DANE); `None` if not evaluated (no usable TLSA
    /// records, DNSSEC bogus, not looked up).
    pub dane: Option<DaneMatch>,
    /// Full mode only: protocol versions, cipher suites, groups, signature schemes and renegotiation as
    /// enumerated by the raw prober; `None` otherwise.
    pub scan: Option<Scan>,
    /// Full mode, HTTP targets only: the HSTS policy from the response to `HEAD /`; `None` otherwise.
    pub hsts: Option<Hsts>,
    /// Findings about this endpoint's handshake and certificate chain.
    pub findings: Vec<Finding>,
}

/// Full mode, HTTP targets: the `Strict-Transport-Security` header (RFC 6797) of the response to one
/// `HEAD /` request (redirects not followed).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Hsts {
    /// HTTP status of the response; `None` if the request failed (see `detail`).
    pub status: Option<u16>,
    /// The first `Strict-Transport-Security` header as sent; `None` if there is none.
    pub header: Option<String>,
    /// The policy's `max-age` in seconds; `None` without a valid header.
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
    /// Why there is no valid policy: the request failed or the header is invalid; `None` otherwise.
    pub detail: Option<String>,
}

impl fmt::Display for Hsts {
    /// E.g. `max-age=31536000 (365 days), includeSubDomains, preload`, `none (HTTP 200)`, or the detail.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.max_age, &self.detail) {
            (Some(max_age), _) => {
                write!(f, "max-age={max_age} ({} days)", max_age / 86_400)?;
                if self.include_subdomains {
                    f.write_str(", includeSubDomains")?;
                }
                if self.preload {
                    f.write_str(", preload")?;
                }
                Ok(())
            }
            (None, Some(detail)) => f.write_str(detail),
            (None, None) => match self.status {
                Some(status) => write!(f, "none (HTTP {status})"),
                None => f.write_str("none"),
            },
        }
    }
}

/// Full mode (`--full`): what the raw prober found out about one endpoint, beyond the one handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Scan {
    /// Every probed protocol version (`SSLv2` … TLS 1.3), oldest first.
    pub versions: Vec<VersionScan>,
    /// `TLS_FALLBACK_SCSV` downgrade protection (RFC 7507); `None` if not probed: fewer than two of
    /// `SSLv3` … TLS 1.3 supported (nothing to fall back to).
    pub fallback_scsv: Option<FallbackScsv>,
    /// Heartbleed (CVE-2014-0160), probed with the highest supported of TLS 1.0–1.2; `None` if not probed
    /// (none of them supported: the heartbeat extension does not exist for `SSLv3` and TLS 1.3).
    pub heartbleed: Option<Heartbleed>,
    /// ROBOT (Bleichenbacher oracle, CVE-2017-13099 and others), probed with the highest supported of
    /// TLS 1.0–1.2; `None` if not probed (none of them supported).
    pub robot: Option<Robot>,
    /// CCS injection (CVE-2014-0224), probed with the highest supported of TLS 1.0–1.2; `None` if not
    /// probed (none of them supported).
    pub ccs_injection: Option<CcsInjection>,
    /// Ticketbleed (CVE-2016-9244), probed with TLS 1.2; `None` if not probed (TLS 1.2 not supported).
    pub ticketbleed: Option<Ticketbleed>,
}

/// CCS injection (CVE-2014-0224): whether the server accepts a `ChangeCipherSpec` before the key exchange
/// (two are sent right after its `ServerHelloDone`; one that fails to decrypt the second accepted the first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CcsInjection {
    /// The version the probe used: the highest supported of TLS 1.0–1.2.
    pub version: CodePoint,
    /// Whether the server accepted the early `ChangeCipherSpec`; `None` if unknown (see `detail`).
    pub vulnerable: Option<bool>,
    /// The server's reaction to the early `ChangeCipherSpec` records, e.g.
    /// `fatal alert unexpected_message (10)` or `connection closed`; `None` if unknown.
    pub reaction: Option<String>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// Ticketbleed (CVE-2016-9244): whether the server, resuming a session from its ticket, echoes a 16-byte
/// session ID padded to 32 bytes from its memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Ticketbleed {
    /// The version the probe used: TLS 1.2.
    pub version: CodePoint,
    /// Whether the server echoed more than the session ID sent; `None` if unknown (see `detail`).
    pub vulnerable: Option<bool>,
    /// Whether the server issued a session ticket in a TLS 1.2 handshake (without, nothing was resumed);
    /// `None` if unknown.
    pub session_ticket: Option<bool>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// ROBOT: whether the server reacts differently to `ClientKeyExchange` messages carrying valid and invalid
/// `PKCS#1` v1.5 padding (an oracle that lets attackers decrypt recorded sessions or sign with its key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Robot {
    /// The version the probe used: the highest supported of TLS 1.0–1.2.
    pub version: CodePoint,
    /// Whether the server's reactions differed (twice in a row); `None` if unknown (see `detail`).
    pub vulnerable: Option<bool>,
    /// Whether the server accepted a cipher suite with RSA key transport (without, nothing was tested);
    /// `None` if unknown.
    pub rsa_key_exchange: Option<bool>,
    /// Whether the oracle is strong (it also tells invalid blocks starting with `00 02` apart) rather than
    /// weak (only nearly valid blocks stand out); `None` unless vulnerable.
    pub strong_oracle: Option<bool>,
    /// Whether the oracle only showed without `ChangeCipherSpec` and `Finished` after the
    /// `ClientKeyExchange`; `None` unless vulnerable.
    pub shortened_flow: Option<bool>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// Heartbleed (CVE-2014-0160): whether the server answers a heartbeat request (RFC 6520) claiming more
/// payload than it carries, sent after offering the `heartbeat` extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Heartbleed {
    /// The version the probe used: the highest supported of TLS 1.0–1.2.
    pub version: CodePoint,
    /// Whether the server answered the over-long request (it leaks memory); `None` if unknown (see
    /// `detail`).
    pub vulnerable: Option<bool>,
    /// Whether the server negotiated the `heartbeat` extension (without it, no request was sent); `None`
    /// if unknown.
    pub heartbeat: Option<bool>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// `TLS_FALLBACK_SCSV` (RFC 7507), from a hello offering a version below the server's highest one together
/// with the signalling suite `0x5600`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FallbackScsv {
    /// The (supported) version offered: the highest one below the server's highest version.
    pub version: CodePoint,
    /// Whether the server refused the fallback with an `inappropriate_fallback` alert; `None` if unknown
    /// (see `detail`).
    pub supported: Option<bool>,
    /// The server accepted the fallback, but its `ServerHello` random carries the TLS 1.3 downgrade sentinel
    /// (RFC 8446 §4.1.3), so clients supporting TLS 1.3 still detect the downgrade; `None` unless
    /// `supported` is `false`.
    pub downgrade_sentinel: Option<bool>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// One protocol version in full mode: whether the server accepts it and, if so, what it offers with it.
///
/// The enumerations are `None` where not probed: only for supported versions; groups for TLS 1.3 and the
/// highest supported of TLS 1.0–1.2 (curves and DH parameters rarely differ between those), signature
/// schemes for TLS 1.2 and 1.3, renegotiation and compression for the highest supported of TLS 1.0–1.2 and
/// for `SSLv3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VersionScan {
    pub version: CodePoint,
    pub support: Support,
    /// How the server turned the version down (not supported), or why it could not be probed (unknown);
    /// `None` if supported.
    pub detail: Option<String>,
    /// `SSLv2` only: the cipher specs the server offered in its `SERVER-HELLO` (3-byte codes, no TLS cipher
    /// suites); may be empty (CVE-2015-3197: the server accepts specs it does not offer). `None` for other
    /// versions and when not supported.
    pub cipher_specs: Option<Vec<CipherSpec>>,
    /// The accepted cipher suites (`None` for `SSLv2`, see `cipher_specs`).
    pub cipher_suites: Option<Enumeration>,
    /// The accepted key exchange groups: TLS 1.3 groups (elliptic curves, `ffdhe*`, ML-KEM and hybrids), or
    /// the ECDHE curves before TLS 1.3.
    pub groups: Option<Enumeration>,
    /// Size in bits of the DH prime used with DHE suites (probed with `groups`, before TLS 1.3); `None` if
    /// no DHE suite is accepted or not probed.
    pub dh_bits: Option<u32>,
    /// The signature schemes the server signs the handshake with.
    pub signature_schemes: Option<Enumeration>,
    pub renegotiation: Option<Renegotiation>,
}

/// Whether the server accepts a protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Supported,
    NotSupported,
    /// The probe failed (e.g. no connection): nothing is known.
    Unknown,
}

impl fmt::Display for Support {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Support::Supported => "supported",
            Support::NotSupported => "not supported",
            Support::Unknown => "unknown",
        })
    }
}

/// Values a server accepts (cipher suites, groups, signature schemes), found by offering them one by one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Enumeration {
    /// In the server's preference order with `preference` `server`, otherwise in the order found.
    pub values: Vec<CodePoint>,
    /// Whose order decides; `None` with fewer than two values or an incomplete enumeration.
    pub preference: Option<Preference>,
    /// Why the enumeration stopped early (connection failure, timeout, unexpected answer): `values` may then
    /// be incomplete; `None` if complete.
    pub incomplete: Option<String>,
}

/// Whose preference order decides what is negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// The server's: it chose the same value whatever the client's order.
    Server,
    /// The client's: it chose the client's first value.
    Client,
    /// Neither consistently (e.g. groups of equally preferred values, ordered by the client within a group).
    Mixed,
}

impl fmt::Display for Preference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Preference::Server => "server",
            Preference::Client => "client",
            Preference::Mixed => "mixed",
        })
    }
}

/// Secure renegotiation (RFC 5746) and TLS compression, from the `ServerHello` to a hello offering both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Renegotiation {
    /// Whether the server supports secure renegotiation (`false`: renegotiation, if allowed at all, is
    /// insecure); `None` if unknown (see `detail`).
    pub secure: Option<bool>,
    /// The compression method selected while `DEFLATE` (1) and `null` (0) were offered; anything but 0 is
    /// compression (CRIME); `None` if unknown.
    pub compression_method: Option<u8>,
    /// Why the probe failed; `None` if it succeeded.
    pub detail: Option<String>,
}

/// An address that could not be checked: with `--all-ips` (reported as an `ip.failed` finding too), a
/// server not offering STARTTLS (reported as a `starttls.not_offered` finding too, also without `--all-ips`),
/// or, in full mode, a failed handshake (reported as a `tls.handshake_failed` finding too).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FailedEndpoint {
    /// Address and port tried.
    pub peer: SocketAddr,
    pub error: ErrorInfo,
    /// Full mode, failed handshake: what the raw prober found the server to accept (e.g. only legacy
    /// versions or cipher suites); `None` otherwise.
    pub scan: Option<Scan>,
}

/// Complete result of a check run (the `--json` output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Report {
    /// Version of the JSON format (`SCHEMA_VERSION` in the model); incremented on incompatible changes.
    #[schemars(extend("const" = SCHEMA_VERSION))]
    pub schema_version: u32,
    pub target: Target,
    /// Addresses of the target: all the hostname resolved to (after `-4`/`-6`), the IP-literal target or the
    /// `--ip` address.
    pub addresses: Vec<IpAddr>,
    /// Checked addresses: the first reachable one, or every address with `--all-ips` (in `addresses` order);
    /// failed if the check of that address failed (`--all-ips`) or it does not offer STARTTLS.
    pub endpoints: Vec<Endpoint>,
    /// Findings not tied to a single endpoint: DNS, skipped addresses, trust stores, failed addresses (also
    /// STARTTLS not offered) and differences between addresses. Each endpoint's own findings are in its `findings`.
    pub findings: Vec<Finding>,
    /// Only set in full mode.
    pub grade: Option<Grade>,
    /// Why `grade` is not better (full mode): the findings that cap it, one per id, worst first; empty when
    /// not graded or nothing caps it.
    pub grade_caps: Vec<GradeCap>,
    /// The target's CAA records and whether they permit the issuers of the checked certificates; `None` for
    /// IP targets.
    pub caa: Option<Caa>,
    /// The TLSA records of the target's service (DANE); `None` for IP targets.
    pub dane: Option<Dane>,
}

/// CAA (RFC 8659): which certificate authorities the target's DNS permits to issue certificates for it,
/// looked up online and judged against the issuers of the publicly trusted leaf certificates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Caa {
    /// The name looked up (the target host).
    pub name: String,
    /// The name the relevant records were found at: the target or its closest ancestor with CAA records;
    /// `None` if there are none (any CA may issue) or they were not looked up (see `detail`).
    pub owner: Option<String>,
    /// The relevant CAA records (empty if there are none).
    pub records: Vec<CaaRecord>,
    /// One entry per distinct issuer of the publicly trusted leaf certificates checked (only when the
    /// records restrict issuance).
    pub issuers: Vec<CaaIssuer>,
    /// Why the records were not looked up or not judged (e.g. "not looked up (--offline)"); `None` otherwise.
    pub detail: Option<String>,
}

/// A CAA record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaaRecord {
    /// Issuer critical flag: a CA not understanding the tag must not issue.
    pub critical: bool,
    /// Property tag (`issue`, `issuewild`, `iodef`, …).
    pub tag: String,
    /// Property value as sent (e.g. `letsencrypt.org; validationmethods=dns-01`).
    pub value: String,
}

impl fmt::Display for CaaRecord {
    /// Presentation format: `<flags> <tag> "<value>"`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flags = if self.critical { 128 } else { 0 };
        write!(f, "{flags} {} \"{}\"", self.tag, self.value)
    }
}

/// The issuer of a leaf certificate judged against the CAA records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaaIssuer {
    /// The leaf's issuer (distinguished name).
    pub issuer: String,
    /// The leaf's authority key identifier, by which the issuer is looked up in CCADB.
    pub key_id: Option<String>,
    /// The leaf covers the target only with a wildcard name, so `issuewild` records apply (if any).
    pub wildcard: bool,
    /// The CAA issuer domains the CA has disclosed to CCADB for this issuer; empty if unknown.
    pub domains: Vec<String>,
    /// Whether the records permit the issuer; `None` if it could not be determined.
    pub permitted: Option<bool>,
    /// The issuer domain of the record permitting the issuer; `None` if not permitted, unknown, or permitted
    /// because no record restricts this kind of certificate.
    pub permitted_by: Option<String>,
}

/// DANE (RFC 6698, RFC 7671): the TLSA records of the target's service, looked up online with DNSSEC
/// validated locally; each checked endpoint's chain is matched against them (`CheckedEndpoint::dane`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Dane {
    /// The name looked up: `_<port>._tcp.<host>`.
    pub name: String,
    /// DNSSEC status of the answer; `None` if not looked up (see `detail`).
    pub dnssec: Option<DnssecStatus>,
    /// The TLSA records (empty if there are none; DANE does not apply then).
    pub records: Vec<TlsaRecord>,
    /// Why the records were not looked up or not used (e.g. "not looked up (--offline)"); `None` otherwise.
    pub detail: Option<String>,
}

/// DNSSEC validation result of a DNS answer (RFC 4035 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DnssecStatus {
    /// Validated from the root trust anchor.
    Secure,
    /// Provably unsigned (the zone or an ancestor is not signed).
    Insecure,
    /// Signed, but validation failed; validating resolvers answer SERVFAIL.
    Bogus,
    /// Could not be determined (e.g. the resolver strips DNSSEC records).
    Indeterminate,
}

impl fmt::Display for DnssecStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            DnssecStatus::Secure => "secure",
            DnssecStatus::Insecure => "insecure",
            DnssecStatus::Bogus => "bogus",
            DnssecStatus::Indeterminate => "indeterminate",
        })
    }
}

/// A TLSA record (RFC 6698 §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsaRecord {
    /// Certificate usage: 0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA, 3 DANE-EE.
    pub usage: u8,
    /// Selector: 0 full certificate, 1 subject public key info.
    pub selector: u8,
    /// Matching type: 0 exact, 1 SHA-256, 2 SHA-512.
    pub matching_type: u8,
    /// Certificate association data, lowercase hex.
    pub data: String,
}

impl fmt::Display for TlsaRecord {
    /// Presentation format: `<usage> <selector> <matching type> <hex data>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {} {}", self.usage, self.selector, self.matching_type, self.data)
    }
}

/// Result of matching an endpoint's chain against the usable TLSA records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DaneMatch {
    /// A usable record matches the chain (DANE clients accept it).
    pub matched: bool,
    /// The first matching record; `None` if none matches.
    pub record: Option<TlsaRecord>,
}

impl Report {
    /// Empty report for `target`.
    pub fn new(target: Target) -> Self {
        Report {
            schema_version: SCHEMA_VERSION,
            target,
            addresses: Vec::new(),
            endpoints: Vec::new(),
            findings: Vec::new(),
            grade: None,
            grade_caps: Vec::new(),
            caa: None,
            dane: None,
        }
    }

    /// The report's own findings followed by each endpoint's findings, in endpoint order.
    pub fn all_findings(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().chain(self.endpoints.iter().flat_map(Endpoint::findings))
    }

    /// Highest severity among all findings (endpoints included), `None` if there are none.
    pub fn worst_severity(&self) -> Option<Severity> {
        self.all_findings().map(|f| f.severity).max()
    }
}

/// Why a check could not be performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Internal: the async runtime could not be started.
    Runtime,
    /// The `--ca-file` trust store cannot be used.
    TrustStore,
    /// `--client-cert` / `--client-key` cannot be used.
    ClientCert,
    /// The hostname could not be resolved.
    Dns,
    /// No address could be connected to.
    Connect,
    /// The STARTTLS dialog before the handshake failed (a server not offering STARTTLS is a failed endpoint
    /// with this kind, not an error).
    #[serde(rename = "starttls")]
    StartTls,
    /// The TLS handshake failed.
    Handshake,
}

/// Why the check failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorInfo {
    pub kind: ErrorKind,
    /// Human-readable message (same as printed to stderr).
    pub message: String,
}

/// The `--json` output when the check could not be performed (exit code 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorReport {
    /// Version of the JSON format (`SCHEMA_VERSION` in the model).
    #[schemars(extend("const" = SCHEMA_VERSION))]
    pub schema_version: u32,
    pub target: Target,
    pub error: ErrorInfo,
}

impl ErrorReport {
    pub fn new(target: Target, kind: ErrorKind, message: impl Into<String>) -> Self {
        ErrorReport {
            schema_version: SCHEMA_VERSION,
            target,
            error: ErrorInfo { kind, message: message.into() },
        }
    }
}

/// Schema of an RFC 3339 timestamp string.
struct Rfc3339;

impl JsonSchema for Rfc3339 {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Rfc3339".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "string", "format": "date-time"})
    }
}

/// [`Duration`] as fractional milliseconds (`12.4`), exact to the nanosecond.
mod millis {
    use std::time::Duration;

    use schemars::JsonSchema;
    use serde::{Deserialize, Deserializer, Serializer, de};

    const NANOS_PER_MILLI: f64 = 1_000_000.0;

    #[allow(clippy::cast_precision_loss, reason = "exact below 2^53 ns (104 days)")]
    pub(super) fn serialize<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(duration.as_nanos() as f64 / NANOS_PER_MILLI)
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "range checked before the cast"
    )]
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
        let ms = f64::deserialize(deserializer)?;
        let nanos = (ms * NANOS_PER_MILLI).round();
        if !(0.0..=u64::MAX as f64).contains(&nanos) {
            return Err(de::Error::custom(format!("invalid duration {ms} ms")));
        }
        Ok(Duration::from_nanos(nanos as u64))
    }

    /// Schema of the milliseconds number.
    pub(super) struct Millis;

    impl JsonSchema for Millis {
        fn inline_schema() -> bool {
            true
        }

        fn schema_name() -> std::borrow::Cow<'static, str> {
            "Milliseconds".into()
        }

        fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
            schemars::json_schema!({"type": "number", "minimum": 0.0})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_with(severities: &[Severity]) -> Report {
        let mut report = Report::new("example.com".parse().unwrap());
        report.findings = severities.iter().map(|&s| Finding::new(FindingId::KxNoPq, s, "title")).collect();
        report
    }

    #[test]
    fn trust_store_kind_display_and_json() {
        let all = [TrustStoreKind::System, TrustStoreKind::Mozilla, TrustStoreKind::Custom];
        let shown: Vec<_> = all.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["system store", "Mozilla roots", "--ca-file"]);
        assert_eq!(serde_json::to_string(&all).unwrap(), r#"["system","mozilla","custom"]"#);
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Ok < Severity::Info);
        assert!(Severity::Info < Severity::Warn);
        assert!(Severity::Warn < Severity::Crit);
    }

    #[test]
    fn severity_display_and_json() {
        let all = [Severity::Ok, Severity::Info, Severity::Warn, Severity::Crit];
        let shown: Vec<_> = all.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["OK", "INFO", "WARN", "CRIT"]);
        assert_eq!(serde_json::to_string(&all).unwrap(), r#"["ok","info","warn","crit"]"#);
    }

    #[test]
    fn severity_and_grade_display_honor_width() {
        assert_eq!(format!("[{:<4}]", Severity::Ok), "[OK  ]");
        assert_eq!(format!("[{:>3}]", Grade::A), "[  A]");
    }

    #[test]
    fn grades_are_ordered_best_first() {
        let all = [Grade::APlus, Grade::A, Grade::AMinus, Grade::B, Grade::C, Grade::F];
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        let shown: Vec<_> = all.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["A+", "A", "A-", "B", "C", "F"]);
        assert_eq!(serde_json::to_string(&all).unwrap(), r#"["A+","A","A-","B","C","F"]"#);
    }

    #[test]
    fn worst_severity() {
        assert_eq!(report_with(&[]).worst_severity(), None);
        assert_eq!(report_with(&[Severity::Ok, Severity::Info]).worst_severity(), Some(Severity::Info));
        assert_eq!(
            report_with(&[Severity::Warn, Severity::Crit, Severity::Ok]).worst_severity(),
            Some(Severity::Crit)
        );
    }

    #[test]
    fn finding_builder() {
        let f = Finding::new(FindingId::KxNoPq, Severity::Warn, "No post-quantum key exchange")
            .with_detail("offer X25519MLKEM768");
        assert_eq!(f.id, "kx.no_pq");
        assert_eq!(f.severity, Severity::Warn);
        assert_eq!(f.detail.as_deref(), Some("offer X25519MLKEM768"));
    }

    #[test]
    fn code_point_displays_name_and_serializes_id_and_name() {
        let group = CodePoint::new(0x11ec, "X25519MLKEM768");
        assert_eq!(group.to_string(), "X25519MLKEM768");
        assert_eq!(serde_json::to_string(&group).unwrap(), r#"{"id":4588,"name":"X25519MLKEM768"}"#);
    }

    #[test]
    fn code_points_from_the_registries() {
        assert_eq!(CodePoint::version(0x0304), CodePoint::new(0x0304, "TLSv1.3"));
        assert_eq!(CodePoint::version(0x0300), CodePoint::new(0x0300, "SSLv3"));
        assert_eq!(
            CodePoint::cipher_suite(0xc02b),
            CodePoint::new(0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
        );
        assert_eq!(CodePoint::group(0x11ec), CodePoint::new(0x11ec, "X25519MLKEM768"));
        assert_eq!(CodePoint::group(0x001d), CodePoint::new(0x001d, "x25519"));
        assert_eq!(CodePoint::signature_scheme(0x0804), CodePoint::new(0x0804, "rsa_pss_rsae_sha256"));
        assert_eq!(CodePoint::signature_scheme(0x0202), CodePoint::new(0x0202, "dsa_sha1"));
    }

    #[test]
    fn unregistered_code_points_are_named_in_hex() {
        assert_eq!(CodePoint::version(0x7f1c), CodePoint::new(0x7f1c, "0x7f1c"));
        assert_eq!(
            CodePoint::cipher_suite(0x00ab),
            CodePoint::new(0x00ab, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384")
        );
        assert_eq!(CodePoint::cipher_suite(0xabcd), CodePoint::new(0xabcd, "0xabcd"));
        assert_eq!(CodePoint::group(0x0001 - 1), CodePoint::new(0, "0x0000"));
        assert_eq!(CodePoint::signature_scheme(0x0840), CodePoint::new(0x0840, "0x0840"));
    }

    #[test]
    fn ssl2_cipher_specs_are_named_from_the_registry_or_in_hex() {
        let spec = CipherSpec::ssl2(0x07_00c0);
        assert_eq!(spec.to_string(), "SSL_CK_DES_192_EDE3_CBC_WITH_MD5");
        assert_eq!(
            serde_json::to_string(&spec).unwrap(),
            r#"{"id":458944,"name":"SSL_CK_DES_192_EDE3_CBC_WITH_MD5"}"#
        );
        assert_eq!(CipherSpec::ssl2(0x08_0080).name, "0x080080");
    }

    fn certificate() -> Certificate {
        Certificate {
            subject: "CN=example.com".into(),
            subject_alt_names: vec![
                AltName::Dns("example.com".into()),
                AltName::Ip("192.0.2.1".parse().unwrap()),
            ],
            issuer: "CN=CA".into(),
            self_signed: false,
            serial: "01:02".into(),
            fingerprints: Fingerprints { sha256: "AB:CD".into(), sha1: "EF:01".into() },
            public_key: PublicKey {
                algorithm: "EC".into(),
                bits: Some(256),
                curve: Some("secp256r1".into()),
            },
            signature_algorithm: "ecdsa-with-SHA256".into(),
            validity: Validity {
                not_before: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
                not_after: OffsetDateTime::from_unix_timestamp(1_775_001_600).unwrap(),
            },
            subject_key_id: None,
            authority_key_id: None,
        }
    }

    #[test]
    fn alt_name_display_and_json() {
        let names = [
            AltName::Dns("*.example.com".into()),
            AltName::Ip("2001:db8::1".parse().unwrap()),
            AltName::Email("a@example.com".into()),
            AltName::Uri("https://example.com/".into()),
            AltName::Other("DirName:CN=x".into()),
        ];
        let shown: Vec<_> = names.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "*.example.com",
                "2001:db8::1",
                "email:a@example.com",
                "URI:https://example.com/",
                "DirName:CN=x"
            ]
        );
        assert_eq!(
            serde_json::to_string(&names[..2]).unwrap(),
            r#"[{"type":"dns","value":"*.example.com"},{"type":"ip","value":"2001:db8::1"}]"#
        );
    }

    #[test]
    fn public_key_display() {
        let ec = PublicKey { algorithm: "EC".into(), bits: Some(256), curve: Some("secp256r1".into()) };
        assert_eq!(ec.to_string(), "EC secp256r1 (256 bit)");
        let rsa = PublicKey { algorithm: "RSA".into(), bits: Some(2048), curve: None };
        assert_eq!(rsa.to_string(), "RSA (2048 bit)");
        let unknown = PublicKey { algorithm: "1.2.3.4".into(), bits: None, curve: None };
        assert_eq!(unknown.to_string(), "1.2.3.4");
    }

    #[test]
    fn validity_serializes_as_rfc3339() {
        let json = serde_json::to_value(certificate().validity).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"not_before": "2026-01-01T00:00:00Z", "not_after": "2026-04-01T00:00:00Z"})
        );
    }

    #[test]
    fn revocation_json() {
        let revoked = Revocation {
            status: RevocationStatus::Revoked,
            source: Some(RevocationSource::OcspStapled),
            ocsp_responder: Some("http://ocsp.example.test".into()),
            crl_distribution_point: Some("http://crl.example.test/1.crl".into()),
            this_update: OffsetDateTime::from_unix_timestamp(1_767_225_600).ok(),
            next_update: None,
            revoked_at: OffsetDateTime::from_unix_timestamp(1_767_225_600).ok(),
            revocation_reason: Some("keyCompromise".into()),
            detail: None,
        };
        let json = serde_json::to_value(&revoked).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "status": "revoked",
                "source": "ocsp_stapled",
                "ocsp_responder": "http://ocsp.example.test",
                "crl_distribution_point": "http://crl.example.test/1.crl",
                "this_update": "2026-01-01T00:00:00Z",
                "next_update": null,
                "revoked_at": "2026-01-01T00:00:00Z",
                "revocation_reason": "keyCompromise",
                "detail": null,
            })
        );
        assert_eq!(serde_json::from_value::<Revocation>(json).unwrap(), revoked);
        let unknown = serde_json::to_value(Revocation::default()).unwrap();
        assert_eq!(
            (&unknown["status"], &unknown["source"]),
            (&serde_json::json!("unknown"), &serde_json::Value::Null)
        );
        assert_eq!(serde_json::to_value(RevocationSource::OcspResponder).unwrap(), "ocsp_responder");
        assert_eq!(serde_json::to_value(RevocationSource::Crl).unwrap(), "crl");
    }

    #[test]
    fn revocation_display() {
        assert_eq!(format!("{:<8}|", RevocationStatus::Good), "good    |");
        assert_eq!(RevocationStatus::Revoked.to_string(), "revoked");
        assert_eq!(RevocationStatus::Unknown.to_string(), "unknown");
        assert_eq!(RevocationSource::OcspStapled.to_string(), "stapled OCSP response");
        assert_eq!(RevocationSource::OcspResponder.to_string(), "OCSP responder");
        assert_eq!(RevocationSource::Crl.to_string(), "CRL");
    }

    #[test]
    fn ct_display_and_json() {
        assert_eq!(SctSource::Embedded.to_string(), "embedded");
        assert_eq!(SctSource::OcspStapled.to_string(), "stapled OCSP response");
        assert_eq!(SctSource::TlsExtension.to_string(), "TLS extension");
        let states = [
            (CtLogState::Pending, "pending"),
            (CtLogState::Qualified, "qualified"),
            (CtLogState::Usable, "usable"),
            (CtLogState::Readonly, "readonly"),
            (CtLogState::Retired, "retired"),
            (CtLogState::Rejected, "rejected"),
        ];
        for (state, name) in states {
            assert_eq!(state.to_string(), name);
            assert_eq!(serde_json::to_value(state).unwrap(), name);
        }
        assert_eq!(serde_json::to_value(SctSource::OcspStapled).unwrap(), "ocsp_stapled");
        assert_eq!(serde_json::to_value(SctSource::TlsExtension).unwrap(), "tls_extension");
    }

    #[test]
    fn scan_json_and_display() {
        let scan = Scan {
            versions: vec![
                VersionScan {
                    version: CodePoint::version(0x0300),
                    support: Support::NotSupported,
                    detail: Some("connection closed without an answer".into()),
                    cipher_specs: None,
                    cipher_suites: None,
                    groups: None,
                    dh_bits: None,
                    signature_schemes: None,
                    renegotiation: None,
                },
                VersionScan {
                    version: CodePoint::version(0x0303),
                    support: Support::Supported,
                    detail: None,
                    cipher_specs: None,
                    cipher_suites: Some(Enumeration {
                        values: vec![CodePoint::cipher_suite(0xc02f), CodePoint::cipher_suite(0x0060)],
                        preference: Some(Preference::Server),
                        incomplete: None,
                    }),
                    groups: Some(Enumeration {
                        values: vec![CodePoint::group(0x001d)],
                        preference: None,
                        incomplete: Some("timeout".into()),
                    }),
                    dh_bits: Some(2048),
                    signature_schemes: None,
                    renegotiation: Some(Renegotiation {
                        secure: Some(true),
                        compression_method: Some(0),
                        detail: None,
                    }),
                },
            ],
            fallback_scsv: Some(FallbackScsv {
                version: CodePoint::version(0x0300),
                supported: Some(false),
                downgrade_sentinel: Some(true),
                detail: None,
            }),
            heartbleed: Some(Heartbleed {
                version: CodePoint::version(0x0303),
                vulnerable: Some(false),
                heartbeat: Some(true),
                detail: None,
            }),
            robot: Some(Robot {
                version: CodePoint::version(0x0303),
                vulnerable: Some(true),
                rsa_key_exchange: Some(true),
                strong_oracle: Some(false),
                shortened_flow: Some(true),
                detail: None,
            }),
            ccs_injection: None,
            ticketbleed: None,
        };
        let json = serde_json::to_value(&scan).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"versions": [
                {"version": {"id": 0x0300, "name": "SSLv3"}, "support": "not_supported",
                 "detail": "connection closed without an answer", "cipher_specs": null,
                 "cipher_suites": null, "groups": null, "dh_bits": null, "signature_schemes": null,
                 "renegotiation": null},
                {"version": {"id": 0x0303, "name": "TLSv1.2"}, "support": "supported", "detail": null,
                 "cipher_specs": null,
                 "cipher_suites": {"values": [
                     {"id": 0xc02f, "name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
                     {"id": 0x0060, "name": "0x0060"}], "preference": "server", "incomplete": null},
                 "groups": {"values": [{"id": 0x001d, "name": "x25519"}], "preference": null,
                            "incomplete": "timeout"},
                 "dh_bits": 2048, "signature_schemes": null,
                 "renegotiation": {"secure": true, "compression_method": 0, "detail": null}}
            ], "fallback_scsv": {"version": {"id": 0x0300, "name": "SSLv3"}, "supported": false,
                                 "downgrade_sentinel": true, "detail": null},
              "heartbleed": {"version": {"id": 0x0303, "name": "TLSv1.2"}, "vulnerable": false,
                             "heartbeat": true, "detail": null},
              "robot": {"version": {"id": 0x0303, "name": "TLSv1.2"}, "vulnerable": true,
                        "rsa_key_exchange": true, "strong_oracle": false, "shortened_flow": true,
                        "detail": null},
              "ccs_injection": null, "ticketbleed": null})
        );
        assert_eq!(serde_json::from_value::<Scan>(json.clone()).unwrap(), scan);
        let mut without = json;
        without.as_object_mut().unwrap().remove("fallback_scsv");
        without.as_object_mut().unwrap().remove("heartbleed");
        without.as_object_mut().unwrap().remove("robot");
        without.as_object_mut().unwrap().remove("ccs_injection");
        without.as_object_mut().unwrap().remove("ticketbleed");
        let older = serde_json::from_value::<Scan>(without).unwrap();
        assert_eq!((older.fallback_scsv, older.heartbleed, older.robot), (None, None, None), "older reports");
        assert_eq!((older.ccs_injection, older.ticketbleed), (None, None), "older reports");
    }

    #[test]
    fn ccs_injection_and_ticketbleed_json() {
        let ccs = CcsInjection {
            version: CodePoint::version(0x0303),
            vulnerable: Some(false),
            reaction: Some("fatal alert unexpected_message (10)".into()),
            detail: None,
        };
        let json = serde_json::to_value(&ccs).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"version": {"id": 0x0303, "name": "TLSv1.2"}, "vulnerable": false,
                               "reaction": "fatal alert unexpected_message (10)", "detail": null})
        );
        assert_eq!(serde_json::from_value::<CcsInjection>(json).unwrap(), ccs);
        let ticketbleed = Ticketbleed {
            version: CodePoint::version(0x0303),
            vulnerable: None,
            session_ticket: None,
            detail: Some("connection refused".into()),
        };
        let json = serde_json::to_value(&ticketbleed).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"version": {"id": 0x0303, "name": "TLSv1.2"}, "vulnerable": null,
                               "session_ticket": null, "detail": "connection refused"})
        );
        assert_eq!(serde_json::from_value::<Ticketbleed>(json).unwrap(), ticketbleed);
    }

    #[test]
    fn preference_and_support_display() {
        for (preference, name) in
            [(Preference::Server, "server"), (Preference::Client, "client"), (Preference::Mixed, "mixed")]
        {
            assert_eq!(preference.to_string(), name);
        }
        for (support, name) in [
            (Support::Supported, "supported"),
            (Support::NotSupported, "not supported"),
            (Support::Unknown, "unknown"),
        ] {
            assert_eq!(support.to_string(), name);
        }
        assert_eq!(serde_json::to_value(Support::Unknown).unwrap(), "unknown");
    }

    #[test]
    fn dane_json_and_display() {
        let record = TlsaRecord { usage: 3, selector: 1, matching_type: 1, data: "ab01".into() };
        assert_eq!(record.to_string(), "3 1 1 ab01");
        let dane = Dane {
            name: "_25._tcp.mail.example.com".into(),
            dnssec: Some(DnssecStatus::Secure),
            records: vec![record.clone()],
            detail: None,
        };
        assert_eq!(
            serde_json::to_value(&dane).unwrap(),
            serde_json::json!({
                "name": "_25._tcp.mail.example.com",
                "dnssec": "secure",
                "records": [{"usage": 3, "selector": 1, "matching_type": 1, "data": "ab01"}],
                "detail": null,
            })
        );
        for (status, name) in [
            (DnssecStatus::Secure, "secure"),
            (DnssecStatus::Insecure, "insecure"),
            (DnssecStatus::Bogus, "bogus"),
            (DnssecStatus::Indeterminate, "indeterminate"),
        ] {
            assert_eq!(serde_json::to_value(status).unwrap(), name);
            assert_eq!(status.to_string(), name);
        }
        let matched = DaneMatch { matched: true, record: Some(record) };
        assert_eq!(
            serde_json::to_value(&matched).unwrap(),
            serde_json::json!({"matched": true, "record": {"usage": 3, "selector": 1, "matching_type": 1, "data": "ab01"}})
        );
        let json = serde_json::to_value(checked("192.0.2.1:443", &[])).unwrap();
        assert_eq!(json["dane"], serde_json::Value::Null);
    }

    #[test]
    fn hsts_json_and_display() {
        let hsts = Hsts {
            status: Some(301),
            header: Some("max-age=31536000; includeSubDomains; preload".into()),
            max_age: Some(31_536_000),
            include_subdomains: true,
            preload: true,
            detail: None,
        };
        assert_eq!(hsts.to_string(), "max-age=31536000 (365 days), includeSubDomains, preload");
        assert_eq!(
            serde_json::to_value(&hsts).unwrap(),
            serde_json::json!({
                "status": 301,
                "header": "max-age=31536000; includeSubDomains; preload",
                "max_age": 31_536_000,
                "include_subdomains": true,
                "preload": true,
                "detail": null,
            })
        );
        let short = Hsts { max_age: Some(86_400), include_subdomains: false, preload: false, ..hsts };
        assert_eq!(short.to_string(), "max-age=86400 (1 days)");
        assert_eq!(Hsts { status: Some(200), ..Hsts::default() }.to_string(), "none (HTTP 200)");
        let failed = Hsts { detail: Some("HEAD /: connection closed".into()), ..Hsts::default() };
        assert_eq!(failed.to_string(), "HEAD /: connection closed");
        let json = serde_json::to_value(checked("192.0.2.1:443", &[])).unwrap();
        assert_eq!(json["hsts"], serde_json::Value::Null);
    }

    #[test]
    fn caa_json_and_display() {
        let caa = Caa {
            name: "www.example.com".into(),
            owner: Some("example.com".into()),
            records: vec![CaaRecord {
                critical: false,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            }],
            issuers: vec![CaaIssuer {
                issuer: "CN=R13, O=Let's Encrypt, C=US".into(),
                key_id: Some("E5:10".into()),
                wildcard: false,
                domains: vec!["letsencrypt.org".into()],
                permitted: Some(true),
                permitted_by: Some("letsencrypt.org".into()),
            }],
            detail: None,
        };
        let json = serde_json::to_value(&caa).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "name": "www.example.com",
                "owner": "example.com",
                "records": [{"critical": false, "tag": "issue", "value": "letsencrypt.org"}],
                "issuers": [{
                    "issuer": "CN=R13, O=Let's Encrypt, C=US",
                    "key_id": "E5:10",
                    "wildcard": false,
                    "domains": ["letsencrypt.org"],
                    "permitted": true,
                    "permitted_by": "letsencrypt.org",
                }],
                "detail": null,
            })
        );
        assert_eq!(serde_json::from_value::<Caa>(json).unwrap(), caa);
        assert_eq!(caa.records[0].to_string(), "0 issue \"letsencrypt.org\"");
        let critical = CaaRecord { critical: true, tag: "tbs".into(), value: "x".into() };
        assert_eq!(critical.to_string(), "128 tbs \"x\"");
        assert_eq!(
            serde_json::to_value(Report::new("example.com".parse().unwrap())).unwrap()["caa"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn chain_entry_accessors_and_json() {
        let parsed = ChainEntry::Parsed(certificate());
        assert_eq!(parsed.certificate(), Some(&certificate()));
        assert_eq!(parsed.fingerprints(), &certificate().fingerprints);
        let fingerprints = Fingerprints { sha256: "AB:CD".into(), sha1: "EF".into() };
        let unparseable = ChainEntry::Unparseable(UnparseableCertificate {
            error: "Parsing Error: junk".into(),
            fingerprints: fingerprints.clone(),
        });
        assert_eq!(unparseable.certificate(), None);
        assert_eq!(unparseable.fingerprints(), &fingerprints);
        assert_eq!(
            serde_json::to_value(&unparseable).unwrap(),
            serde_json::json!({
                "status": "unparseable",
                "error": "Parsing Error: junk",
                "fingerprints": {"sha256": "AB:CD", "sha1": "EF"}
            })
        );
        let json = serde_json::to_value(&parsed).unwrap();
        assert_eq!(json["status"], "parsed");
        assert_eq!(json["subject"], serde_json::to_value(certificate()).unwrap()["subject"]);
    }

    #[test]
    fn report_starts_with_schema_version() {
        let json = serde_json::to_string(&report_with(&[])).unwrap();
        assert!(json.starts_with(&format!(r#"{{"schema_version":{SCHEMA_VERSION},"#)), "{json}");
        assert_eq!(SCHEMA_VERSION, 1);
    }

    fn handshake() -> Handshake {
        Handshake {
            sni: Some("example.com".into()),
            version: CodePoint::new(0x0304, "TLSv1.3"),
            cipher_suite: CodePoint::new(0x1301, "TLS_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x11ec, "X25519MLKEM768")),
            alpn: Some("h2".into()),
            ocsp_stapled: false,
            client_auth: None,
            sct_count: Some(2),
            handshake_time: Duration::from_millis(30),
        }
    }

    #[test]
    fn client_auth_request_json() {
        let request = ClientAuthRequest { acceptable_cas: vec!["CN=Test Root".into()], sent: true };
        let hs = Handshake { client_auth: Some(request), ..handshake() };
        let json = serde_json::to_value(&hs).unwrap();
        assert_eq!(
            json["client_auth"],
            serde_json::json!({"acceptable_cas": ["CN=Test Root"], "sent": true})
        );
        assert_eq!(serde_json::from_value::<Handshake>(json).unwrap(), hs);
        assert_eq!(serde_json::to_value(handshake()).unwrap()["client_auth"], serde_json::Value::Null);
    }

    fn checked(peer: &str, severities: &[Severity]) -> CheckedEndpoint {
        CheckedEndpoint {
            peer: peer.parse().unwrap(),
            connect_time: Duration::from_micros(12_400),
            handshake: handshake(),
            chain: vec![ChainEntry::Parsed(certificate())],
            trust: Vec::new(),
            aia_fetched: Vec::new(),
            revocation: Revocation::default(),
            ct: Ct::default(),
            dane: None,
            scan: None,
            hsts: None,
            findings: severities.iter().map(|&s| Finding::new(FindingId::CertExpired, s, "title")).collect(),
        }
    }

    fn failed(peer: &str) -> FailedEndpoint {
        FailedEndpoint {
            peer: peer.parse().unwrap(),
            error: ErrorInfo { kind: ErrorKind::Connect, message: "connect: refused".into() },
            scan: None,
        }
    }

    #[test]
    fn durations_serialize_as_float_milliseconds() {
        let endpoint = checked("192.0.2.1:443", &[]);
        let json = serde_json::to_value(&endpoint).unwrap();
        assert_eq!(json["connect_time_ms"], 12.4);
        assert!(json.get("connect_time").is_none());
        let back: CheckedEndpoint = serde_json::from_value(json).unwrap();
        assert_eq!(back.connect_time, Duration::from_micros(12_400));

        let nanos = CheckedEndpoint { connect_time: Duration::new(3, 1), ..endpoint.clone() };
        let back: CheckedEndpoint = serde_json::from_value(serde_json::to_value(&nanos).unwrap()).unwrap();
        assert_eq!(back, nanos);

        for bad in [serde_json::json!(-1.0), serde_json::json!("12")] {
            let mut json = serde_json::to_value(&endpoint).unwrap();
            json["connect_time_ms"] = bad;
            assert!(serde_json::from_value::<CheckedEndpoint>(json).is_err());
        }
    }

    #[test]
    fn endpoint_accessors_and_json() {
        let ok = Endpoint::Checked(checked("192.0.2.1:443", &[Severity::Warn]));
        assert_eq!(ok.peer(), "192.0.2.1:443".parse().unwrap());
        assert_eq!(ok.checked(), Some(&checked("192.0.2.1:443", &[Severity::Warn])));
        assert_eq!(ok.findings().len(), 1);
        let json = serde_json::to_value(&ok).unwrap();
        assert_eq!(json["status"], "checked");
        assert_eq!(json["peer"], "192.0.2.1:443");
        assert_eq!(json["handshake"]["version"]["name"], "TLSv1.3");

        let bad = Endpoint::Failed(failed("[2001:db8::1]:443"));
        assert_eq!(bad.peer(), "[2001:db8::1]:443".parse().unwrap());
        assert_eq!(bad.checked(), None);
        assert_eq!(bad.findings(), []);
        assert_eq!(
            serde_json::to_value(&bad).unwrap(),
            serde_json::json!({
                "status": "failed",
                "peer": "[2001:db8::1]:443",
                "error": {"kind": "connect", "message": "connect: refused"},
                "scan": null
            })
        );
    }

    #[test]
    fn all_findings_and_worst_severity_include_endpoints() {
        let mut report = report_with(&[Severity::Info]);
        report.endpoints = vec![
            Endpoint::Checked(checked("192.0.2.1:443", &[Severity::Ok])),
            Endpoint::Failed(failed("192.0.2.2:443")),
            Endpoint::Checked(checked("192.0.2.3:443", &[Severity::Crit, Severity::Warn])),
        ];
        let severities: Vec<_> = report.all_findings().map(|f| f.severity).collect();
        assert_eq!(severities, [Severity::Info, Severity::Ok, Severity::Crit, Severity::Warn]);
        assert_eq!(report.worst_severity(), Some(Severity::Crit));

        let mut endpoint_only = report_with(&[]);
        endpoint_only.endpoints = vec![Endpoint::Checked(checked("192.0.2.1:443", &[Severity::Warn]))];
        assert_eq!(endpoint_only.worst_severity(), Some(Severity::Warn));
    }

    #[test]
    fn error_report_json() {
        let report = ErrorReport::new(
            "nope.example:8443".parse().unwrap(),
            ErrorKind::Dns,
            "DNS: 'nope.example' does not exist (NXDOMAIN)",
        );
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "target": {"host": {"type": "name", "value": "nope.example"}, "port": 8443},
                "error": {"kind": "dns", "message": "DNS: 'nope.example' does not exist (NXDOMAIN)"}
            })
        );
        let kinds = [
            ErrorKind::Runtime,
            ErrorKind::TrustStore,
            ErrorKind::ClientCert,
            ErrorKind::Dns,
            ErrorKind::Connect,
            ErrorKind::StartTls,
            ErrorKind::Handshake,
        ];
        assert_eq!(
            serde_json::to_string(&kinds).unwrap(),
            r#"["runtime","trust_store","client_cert","dns","connect","starttls","handshake"]"#
        );
    }

    #[test]
    fn report_serde_round_trip() {
        let mut report = report_with(&[Severity::Warn]);
        report.addresses = vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let mut endpoint = checked("192.0.2.1:443", &[Severity::Info]);
        endpoint.chain.push(ChainEntry::Unparseable(UnparseableCertificate {
            error: "Parsing Error: junk".into(),
            fingerprints: Fingerprints { sha256: "AB".into(), sha1: "CD".into() },
        }));
        report.endpoints = vec![Endpoint::Checked(endpoint), Endpoint::Failed(failed("[2001:db8::1]:443"))];
        report.grade = Some(Grade::AMinus);
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), report);
    }
}

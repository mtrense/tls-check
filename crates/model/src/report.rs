//! Report, findings, severities and grades.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::finding_id::FindingId;
use crate::target::Target;

/// Severity of a [`Finding`], ordered from harmless to critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// How the target was reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// All addresses the hostname resolved to.
    pub addresses: Vec<IpAddr>,
    /// Address actually connected to.
    pub peer: SocketAddr,
    pub connect_time: Duration,
}

/// A TLS registry value: IANA code point plus display name (hex code point if unnamed).
///
/// Displays as its name. Placeholder until the M7 registry types exist.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CodePoint {
    pub id: u16,
    pub name: String,
}

impl CodePoint {
    pub fn new(id: u16, name: impl Into<String>) -> Self {
        CodePoint { id, name: name.into() }
    }
}

impl fmt::Display for CodePoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Negotiated handshake parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    /// Protocol version, e.g. `0x0304` `TLSv1.3`.
    pub version: CodePoint,
    /// IANA cipher suite, e.g. `0x1301` `TLS_AES_128_GCM_SHA256`.
    pub cipher_suite: CodePoint,
    /// Key exchange group, e.g. `0x11ec` `X25519MLKEM768`; `None` for TLS 1.2 RSA key exchange.
    pub key_exchange_group: Option<CodePoint>,
    pub alpn: Option<String>,
    pub ocsp_stapled: bool,
    /// Signed certificate timestamps seen; `None` while they are not counted.
    pub sct_count: Option<usize>,
    pub handshake_time: Duration,
}

/// One entry of the presented chain: a parsed certificate or a placeholder for one that could not be
/// parsed, so positions in [`Report::chain`] match the order sent (`#i` in findings and output).
///
/// JSON: the certificate's fields plus `"status": "parsed"`, or `{"status": "unparseable", "error", "fingerprints"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnparseableCertificate {
    /// Parser message.
    pub error: String,
    pub fingerprints: Fingerprints,
}

/// One certificate of the presented chain, as parsed (not judged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// A subject alternative name entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprints {
    pub sha256: String,
    pub sha1: String,
}

/// Subject public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validity {
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

/// A set of trust anchors the presented chain is validated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustResult {
    pub store: TrustStoreKind,
    pub trusted: bool,
    /// Subject of the trust anchor the validated path ends in (only when trusted).
    pub anchor: Option<String>,
    /// Why validation failed (only when not trusted).
    pub error: Option<String>,
}

/// Complete result of a check run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub target: Target,
    pub connection: Option<Connection>,
    pub handshake: Option<Handshake>,
    /// Presented chain in the order sent by the server (leaf first), unparseable certificates included.
    pub chain: Vec<ChainEntry>,
    /// One result per trust store used; empty if the chain was not validated (e.g. unparseable leaf).
    pub trust: Vec<TrustResult>,
    pub findings: Vec<Finding>,
    /// Only set in full mode.
    pub grade: Option<Grade>,
}

impl Report {
    /// Empty report for `target`.
    pub fn new(target: Target) -> Self {
        Report {
            target,
            connection: None,
            handshake: None,
            chain: Vec::new(),
            trust: Vec::new(),
            findings: Vec::new(),
            grade: None,
        }
    }

    /// Highest severity among all findings, `None` if there are none.
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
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
    fn report_serde_round_trip() {
        let mut report = report_with(&[Severity::Warn]);
        report.connection = Some(Connection {
            addresses: vec!["192.0.2.1".parse().unwrap()],
            peer: "192.0.2.1:443".parse().unwrap(),
            connect_time: Duration::from_millis(12),
        });
        report.handshake = Some(Handshake {
            version: CodePoint::new(0x0304, "TLSv1.3"),
            cipher_suite: CodePoint::new(0x1301, "TLS_AES_128_GCM_SHA256"),
            key_exchange_group: Some(CodePoint::new(0x11ec, "X25519MLKEM768")),
            alpn: Some("h2".into()),
            ocsp_stapled: false,
            sct_count: Some(2),
            handshake_time: Duration::from_millis(30),
        });
        report.chain.push(ChainEntry::Parsed(certificate()));
        report.chain.push(ChainEntry::Unparseable(UnparseableCertificate {
            error: "Parsing Error: junk".into(),
            fingerprints: Fingerprints { sha256: "AB".into(), sha1: "CD".into() },
        }));
        report.grade = Some(Grade::AMinus);
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), report);
    }
}

//! Report, findings, severities and grades.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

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
    /// Stable machine-readable identifier, e.g. `cert.expired`.
    pub id: String,
    pub severity: Severity,
    /// One-line human-readable summary.
    pub title: String,
    /// Optional explanation or remediation hint.
    pub detail: Option<String>,
}

impl Finding {
    pub fn new(id: impl Into<String>, severity: Severity, title: impl Into<String>) -> Self {
        Finding { id: id.into(), severity, title: title.into(), detail: None }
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

/// One certificate of the presented chain (extended in M2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
}

/// Complete result of a check run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub target: Target,
    pub connection: Option<Connection>,
    pub handshake: Option<Handshake>,
    /// Presented chain in the order sent by the server (leaf first).
    pub chain: Vec<Certificate>,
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
        report.findings = severities.iter().map(|&s| Finding::new("test.id", s, "title")).collect();
        report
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
        let f = Finding::new("kx.no_pq", Severity::Warn, "No post-quantum key exchange")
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
        report.chain.push(Certificate { subject: "CN=example.com".into(), issuer: "CN=CA".into() });
        report.grade = Some(Grade::AMinus);
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), report);
    }
}

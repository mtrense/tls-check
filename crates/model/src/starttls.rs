//! STARTTLS protocols: the plaintext dialogs that upgrade a connection to TLS.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Protocol whose STARTTLS dialog upgrades the connection before the TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartTls {
    /// SMTP `EHLO` / `STARTTLS` (RFC 3207).
    Smtp,
    /// IMAP `STARTTLS` (RFC 3501).
    Imap,
    /// POP3 `STLS` (RFC 2595).
    Pop3,
    /// FTP `AUTH TLS` (RFC 4217).
    Ftp,
    /// XMPP client-to-server `<starttls/>` (RFC 6120).
    Xmpp,
    /// LDAP `StartTLS` extended operation (RFC 4511).
    Ldap,
    /// PostgreSQL `SSLRequest`.
    Postgres,
}

impl StartTls {
    /// Every protocol, in the order of `--help`.
    pub const ALL: [StartTls; 7] = [
        StartTls::Smtp,
        StartTls::Imap,
        StartTls::Pop3,
        StartTls::Ftp,
        StartTls::Xmpp,
        StartTls::Ldap,
        StartTls::Postgres,
    ];

    /// Lowercase name as used on the command line and in JSON.
    pub fn name(self) -> &'static str {
        match self {
            StartTls::Smtp => "smtp",
            StartTls::Imap => "imap",
            StartTls::Pop3 => "pop3",
            StartTls::Ftp => "ftp",
            StartTls::Xmpp => "xmpp",
            StartTls::Ldap => "ldap",
            StartTls::Postgres => "postgres",
        }
    }

    /// The protocol whose well-known plaintext port is `port` (25/587 SMTP, 143 IMAP, 110 POP3, 21 FTP,
    /// 5222 XMPP, 389 LDAP, 5432 PostgreSQL); `None` for every other port, including the direct-TLS ports
    /// 465, 993, 995 and 636.
    pub fn for_port(port: u16) -> Option<StartTls> {
        match port {
            25 | 587 => Some(StartTls::Smtp),
            143 => Some(StartTls::Imap),
            110 => Some(StartTls::Pop3),
            21 => Some(StartTls::Ftp),
            5222 => Some(StartTls::Xmpp),
            389 => Some(StartTls::Ldap),
            5432 => Some(StartTls::Postgres),
            _ => None,
        }
    }
}

impl fmt::Display for StartTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A name that is not a STARTTLS protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownStartTls(pub String);

impl fmt::Display for UnknownStartTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown STARTTLS protocol '{}'", self.0)
    }
}

impl std::error::Error for UnknownStartTls {}

impl FromStr for StartTls {
    type Err = UnknownStartTls;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        StartTls::ALL.into_iter().find(|p| p.name() == s).ok_or_else(|| UnknownStartTls(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for protocol in StartTls::ALL {
            assert_eq!(protocol.name().parse::<StartTls>(), Ok(protocol));
            assert_eq!(protocol.to_string(), protocol.name());
            assert_eq!(serde_json::to_value(protocol).unwrap(), protocol.name());
        }
        assert_eq!("http".parse::<StartTls>(), Err(UnknownStartTls("http".to_owned())));
        assert_eq!(UnknownStartTls("http".to_owned()).to_string(), "unknown STARTTLS protocol 'http'");
    }

    #[test]
    fn well_known_ports() {
        for (port, expected) in [
            (25, Some(StartTls::Smtp)),
            (587, Some(StartTls::Smtp)),
            (143, Some(StartTls::Imap)),
            (110, Some(StartTls::Pop3)),
            (21, Some(StartTls::Ftp)),
            (5222, Some(StartTls::Xmpp)),
            (389, Some(StartTls::Ldap)),
            (5432, Some(StartTls::Postgres)),
            (443, None),
            (465, None),
            (993, None),
            (995, None),
            (636, None),
            (8443, None),
        ] {
            assert_eq!(StartTls::for_port(port), expected, "{port}");
        }
    }
}

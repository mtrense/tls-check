//! Command-line interface definition.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{ArgAction, Parser};
use tls_check_engine::{ClientCertFiles, Family, Policy, StartTlsMode};
use tls_check_model::{Host, StartTls, Target};

use crate::duration::parse_duration;

// Doc comments on this struct double as `--help` text, so they must not contain markdown.
/// Inspect the TLS setup of live systems.
#[allow(clippy::struct_excessive_bools, reason = "independent CLI flags")]
#[allow(clippy::doc_markdown, reason = "doc comments are rendered as plain --help text")]
#[derive(Debug, Parser)]
#[command(
    name = "tls-check",
    version = env!("TLS_CHECK_VERSION"),
    about,
    max_term_width = 100,
    override_usage = "tls-check [OPTIONS] <TARGET>\n       tls-check --list-checks [--quick | --full] [--offline] [--json]"
)]
pub struct Args {
    /// Target to check: <hostname>[:<port>], <ip>[:<port>] or [<ipv6>]:<port> (port defaults to 443)
    #[arg(value_name = "TARGET", value_parser = parse_target, required_unless_present = "list_checks")]
    pub target: Option<Target>,

    /// One handshake, one IP (default)
    #[arg(long, conflicts_with = "full")]
    pub quick: bool,

    /// Full enumeration of versions, ciphers, groups; all IPs; HSTS; grade
    #[arg(long)]
    pub full: bool,

    /// Allow third-party lookups: OCSP, CRL, AIA, CT, CAA, DANE (default)
    #[arg(long, conflicts_with = "offline")]
    pub online: bool,

    /// Only contact the target host
    #[arg(long)]
    pub offline: bool,

    /// Machine-readable JSON output instead of human-readable text
    #[arg(long)]
    pub json: bool,

    /// Check all resolved IPs (implied by --full)
    #[arg(long)]
    pub all_ips: bool,

    /// Only use IPv4 addresses
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Only use IPv6 addresses
    #[arg(short = '6', long = "ipv6")]
    pub ipv6: bool,

    /// Connect to this IP instead of resolving the hostname (hostname is still used for SNI and validation)
    #[arg(long, value_name = "ADDR", conflicts_with_all = ["all_ips", "ipv4", "ipv6"])]
    pub ip: Option<IpAddr>,

    /// Send this server name instead of the hostname (the certificate is then verified against it)
    #[arg(long, value_name = "NAME", conflicts_with = "no_sni", value_parser = parse_sni)]
    pub sni: Option<String>,

    /// Do not send SNI (useful to see the default certificate; still verified against the hostname)
    #[arg(long)]
    pub no_sni: bool,

    /// Upgrade via STARTTLS (auto-selected for well-known ports: 25/587 smtp, 143 imap, 110 pop3, 21 ftp, 5222 xmpp, 389 ldap, 5432 postgres)
    #[arg(long, value_name = "PROTO", conflicts_with = "no_starttls", value_parser = starttls_parser())]
    pub starttls: Option<StartTls>,

    /// Force direct TLS even on well-known STARTTLS ports
    #[arg(long)]
    pub no_starttls: bool,

    /// Client name sent in the SMTP EHLO command
    #[arg(long, value_name = "NAME", default_value = "localhost", value_parser = parse_ehlo)]
    pub starttls_ehlo: String,

    /// Comma-separated ALPN protocols to offer, empty for none (default h2,http/1.1 for HTTPS ports)
    #[arg(long, value_name = "LIST", value_delimiter = ',', num_args = 1, value_parser = parse_alpn)]
    pub alpn: Option<Vec<String>>,

    /// Client certificate (chain) for mutual TLS
    #[arg(long, value_name = "PEM", requires = "client_key")]
    pub client_cert: Option<PathBuf>,

    /// Private key for --client-cert
    #[arg(long, value_name = "PEM", requires = "client_cert")]
    pub client_key: Option<PathBuf>,

    /// Validate against these roots only, instead of the system and Mozilla stores
    #[arg(long, value_name = "PEM")]
    pub ca_file: Option<PathBuf>,

    /// Timeout per DNS query, connection attempt and handshake, e.g. 5s, 500ms
    #[arg(long, value_name = "DUR", default_value = "10s", value_parser = parse_duration)]
    pub timeout: Duration,

    /// Connections open to the target at the same time, across all IPs and probes
    #[arg(long, value_name = "N", default_value_t = tls_check_engine::DEFAULT_MAX_CONNECTIONS)]
    pub max_connections: NonZeroUsize,

    /// Warn when the certificate expires in fewer than N days (overrides the relative default)
    #[arg(long, value_name = "N")]
    pub warn_days: Option<u32>,

    /// Critical when the certificate expires in fewer than N days [default: 3, less for short-lived certificates]
    #[arg(long, value_name = "N")]
    pub crit_days: Option<u32>,

    /// Disable colored output (also honors NO_COLOR and is automatic when not a terminal)
    #[arg(long, action = ArgAction::SetTrue)]
    pub no_color: bool,

    /// Show live progress on stderr, also when stderr is not a terminal (default: only on a terminal)
    #[arg(long, conflicts_with = "no_progress")]
    pub progress: bool,

    /// Never show live progress
    #[arg(long)]
    pub no_progress: bool,

    /// List the checks and their findings instead of checking a target (filtered by --quick/--full and --offline; --json for JSON)
    #[arg(long, conflicts_with = "target")]
    pub list_checks: bool,
}

/// Default `--crit-days`; the engine shortens it for short-lived certificates.
const DEFAULT_CRIT_DAYS: u32 = 3;

/// `--starttls`: one of the [`StartTls`] names.
fn starttls_parser() -> impl TypedValueParser<Value = StartTls> {
    PossibleValuesParser::new(StartTls::ALL.map(StartTls::name))
        .map(|name| name.parse::<StartTls>().expect("only possible values are passed"))
}

/// `--starttls-ehlo`: a DNS name (sent verbatim in the SMTP dialog, so CR/LF and spaces must be impossible).
fn parse_ehlo(s: &str) -> Result<String, String> {
    tls_check_model::parse_hostname(s).map_err(|e| e.to_string())
}

fn parse_target(s: &str) -> Result<Target, String> {
    s.parse().map_err(|e: tls_check_model::TargetError| e.to_string())
}

/// `--sni`: a DNS name, normalized like the target's hostname.
fn parse_sni(s: &str) -> Result<String, String> {
    if s.parse::<IpAddr>().is_ok() {
        return Err("SNI carries hostnames only, not IP addresses (RFC 6066)".into());
    }
    tls_check_model::parse_hostname(s).map_err(|e| e.to_string())
}

/// One `--alpn` protocol name; empty names are checked in [`Args::validate`], as `--alpn ''` means none.
fn parse_alpn(s: &str) -> Result<String, String> {
    if s.len() > 255 {
        return Err("ALPN protocol names cannot be longer than 255 bytes".into());
    }
    Ok(s.to_owned())
}

impl Args {
    /// Checks that clap cannot express declaratively.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message describing the invalid combination.
    pub fn validate(&self) -> Result<(), String> {
        // Without --crit-days, the default of 3 days is the upper bound of the critical threshold.
        let crit_days = self.crit_days.unwrap_or(DEFAULT_CRIT_DAYS);
        if let Some(warn) = self.warn_days
            && warn <= crit_days
        {
            return Err(format!("--warn-days ({warn}) must be greater than --crit-days ({crit_days})"));
        }
        if self.alpn.as_ref().is_some_and(|list| list.len() > 1 && list.iter().any(String::is_empty)) {
            return Err("--alpn: empty protocol name in the list".into());
        }
        // An IP-literal target is not resolved, so a filter excluding its family would leave nothing.
        if let (Some(family), Some(Target { host: Host::Ip(ip), .. })) = (self.family(), &self.target) {
            let target_family = if ip.is_ipv4() { Family::Ipv4 } else { Family::Ipv6 };
            if family != target_family {
                let flag = if family == Family::Ipv4 { "-4" } else { "-6" };
                return Err(format!("{flag} cannot be used with the {target_family} target {ip}"));
            }
        }
        Ok(())
    }

    /// `-4` / `-6`: the only address family to use.
    pub fn family(&self) -> Option<Family> {
        match (self.ipv4, self.ipv6) {
            (true, _) => Some(Family::Ipv4),
            (_, true) => Some(Family::Ipv6),
            _ => None,
        }
    }

    /// `--alpn`: the protocols to offer (`--alpn ''` offers none); `None` without the option.
    pub fn alpn_protocols(&self) -> Option<Vec<String>> {
        self.alpn.as_ref().map(|list| list.iter().filter(|p| !p.is_empty()).cloned().collect())
    }

    /// `--client-cert` and `--client-key` (clap requires both or neither).
    pub fn client_cert_files(&self) -> Option<ClientCertFiles> {
        self.client_cert.clone().zip(self.client_key.clone()).map(|(cert, key)| ClientCertFiles { cert, key })
    }

    /// `--starttls` / `--no-starttls`.
    pub fn starttls_mode(&self) -> StartTlsMode {
        match (self.starttls, self.no_starttls) {
            (Some(protocol), _) => StartTlsMode::Protocol(protocol),
            (None, true) => StartTlsMode::Off,
            (None, false) => StartTlsMode::Auto,
        }
    }

    /// `--online` (default) / `--offline`.
    pub fn policy(&self) -> Policy {
        if self.offline { Policy::Offline } else { Policy::Online }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(std::iter::once("tls-check").chain(args.iter().copied()))
    }

    fn kind(args: &[&str]) -> ErrorKind {
        parse(args).unwrap_err().kind()
    }

    #[test]
    fn definition_is_consistent() {
        Args::command().debug_assert();
    }

    #[test]
    fn defaults() {
        let a = parse(&["example.com"]).unwrap();
        assert_eq!(a.target, Some("example.com:443".parse().unwrap()));
        assert!(!a.list_checks);
        assert!(!a.full && !a.quick && !a.offline && !a.json && !a.all_ips && !a.no_color);
        assert!(!a.progress && !a.no_progress);
        assert_eq!(a.timeout, Duration::from_secs(10));
        assert_eq!(a.max_connections, tls_check_engine::DEFAULT_MAX_CONNECTIONS);
        assert_eq!(a.crit_days, None);
        assert_eq!(a.warn_days, None);
        assert_eq!(a.alpn, None);
        assert_eq!(a.starttls, None);
        assert_eq!(a.starttls_mode(), StartTlsMode::Auto);
        assert_eq!(a.starttls_ehlo, "localhost");
        assert!(a.validate().is_ok());
    }

    #[test]
    fn all_options() {
        let a = parse(&[
            "--full",
            "--offline",
            "--json",
            "-6",
            "--sni",
            "internal.example.com",
            "--starttls",
            "smtp",
            "--starttls-ehlo",
            "Client.Example",
            "--alpn",
            "h2,http/1.1",
            "--client-cert",
            "me.pem",
            "--client-key",
            "me.key",
            "--ca-file",
            "ca.pem",
            "--timeout",
            "500ms",
            "--warn-days",
            "30",
            "--crit-days",
            "7",
            "--no-color",
            "[2001:db8::1]:8443",
        ])
        .unwrap();
        assert!(a.full && a.offline && a.json && a.ipv6 && a.no_color);
        assert_eq!(a.sni.as_deref(), Some("internal.example.com"));
        assert_eq!(a.starttls, Some(StartTls::Smtp));
        assert_eq!(a.starttls_mode(), StartTlsMode::Protocol(StartTls::Smtp));
        assert_eq!(a.starttls_ehlo, "client.example");
        assert_eq!(a.alpn, Some(vec!["h2".to_owned(), "http/1.1".to_owned()]));
        assert_eq!(a.client_cert, Some(PathBuf::from("me.pem")));
        assert_eq!(a.client_key, Some(PathBuf::from("me.key")));
        assert_eq!(a.ca_file, Some(PathBuf::from("ca.pem")));
        assert_eq!(a.timeout, Duration::from_millis(500));
        assert_eq!((a.warn_days, a.crit_days), (Some(30), Some(7)));
        assert_eq!(a.target.as_ref().unwrap().port, 8443);
        assert!(a.validate().is_ok());
    }

    #[test]
    fn list_checks_needs_no_target_and_takes_none() {
        let a = parse(&["--list-checks"]).unwrap();
        assert!(a.list_checks);
        assert_eq!(a.target, None);
        let a = parse(&["--list-checks", "--full", "--offline", "--json"]).unwrap();
        assert!(a.list_checks && a.full && a.offline && a.json);
        assert_eq!(kind(&["--list-checks", "example.com"]), ErrorKind::ArgumentConflict);
        assert_eq!(kind(&[]), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn alpn_list() {
        for (args, expected) in [
            (&["x"][..], None),
            (&["--alpn", "h2", "x"], Some(vec!["h2"])),
            (&["--alpn", "h2,http/1.1", "x"], Some(vec!["h2", "http/1.1"])),
            (&["--alpn=acme-tls/1", "x"], Some(vec!["acme-tls/1"])),
            (&["--alpn", "", "x"], Some(vec![])),
            (&["--alpn=", "x"], Some(vec![])),
        ] {
            let a = parse(args).unwrap();
            assert_eq!(a.validate(), Ok(()), "{args:?}");
            let expected = expected.map(|list| list.into_iter().map(str::to_owned).collect::<Vec<_>>());
            assert_eq!(a.alpn_protocols(), expected, "{args:?}");
        }
    }

    #[test]
    fn invalid_alpn_lists_are_rejected() {
        for list in ["h2,", ",h2", "h2,,http/1.1"] {
            let a = parse(&["--alpn", list, "x"]).unwrap();
            assert_eq!(a.validate(), Err("--alpn: empty protocol name in the list".to_owned()), "{list}");
        }
        let too_long = "a".repeat(256);
        let err = parse(&["--alpn", &too_long, "x"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
        assert!(err.to_string().contains("longer than 255 bytes"), "{err}");
        assert!(parse(&["--alpn", &"a".repeat(255), "x"]).is_ok());
    }

    #[test]
    fn remaining_flags() {
        let a = parse(&["--quick", "--online", "--all-ips", "-4", "--no-sni", "--no-starttls", "x"]).unwrap();
        assert!(a.quick && a.online && a.all_ips && a.ipv4 && a.no_sni && a.no_starttls);
        assert!(parse(&["--progress", "x"]).unwrap().progress);
        assert!(parse(&["--no-progress", "x"]).unwrap().no_progress);
        assert_eq!(a.starttls_mode(), StartTlsMode::Off);
        let a = parse(&["--ip", "192.0.2.10", "example.com"]).unwrap();
        assert_eq!(a.ip, Some("192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn every_starttls_protocol() {
        for (name, proto) in [
            ("smtp", StartTls::Smtp),
            ("imap", StartTls::Imap),
            ("pop3", StartTls::Pop3),
            ("ftp", StartTls::Ftp),
            ("xmpp", StartTls::Xmpp),
            ("ldap", StartTls::Ldap),
            ("postgres", StartTls::Postgres),
        ] {
            assert_eq!(parse(&["--starttls", name, "x"]).unwrap().starttls, Some(proto));
        }
        assert_eq!(kind(&["--starttls", "http", "x"]), ErrorKind::InvalidValue);
    }

    #[test]
    fn ehlo_name_is_a_hostname() {
        for bad in ["a b", "a\r\nQUIT", "", "[192.0.2.1]"] {
            assert_eq!(kind(&["--starttls-ehlo", bad, "x"]), ErrorKind::ValueValidation, "{bad:?}");
        }
    }

    #[test]
    fn conflicting_options() {
        for args in [
            &["--quick", "--full", "x"][..],
            &["--online", "--offline", "x"],
            &["-4", "-6", "x"],
            &["--sni", "a", "--no-sni", "x"],
            &["--starttls", "smtp", "--no-starttls", "x"],
            &["--ip", "192.0.2.1", "--all-ips", "x"],
            &["--ip", "192.0.2.1", "-4", "x"],
            &["--progress", "--no-progress", "x"],
        ] {
            assert_eq!(kind(args), ErrorKind::ArgumentConflict, "{args:?}");
        }
    }

    #[test]
    fn client_cert_and_key_require_each_other() {
        assert_eq!(kind(&["--client-cert", "a.pem", "x"]), ErrorKind::MissingRequiredArgument);
        assert_eq!(kind(&["--client-key", "a.key", "x"]), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn invalid_values() {
        assert_eq!(kind(&["foo:bar"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--timeout", "soon", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--timeout", "0s", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--max-connections", "0", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--max-connections", "many", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--ip", "not-an-ip", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&["--warn-days", "-1", "x"]), ErrorKind::UnknownArgument);
        assert_eq!(kind(&["--crit-days", "many", "x"]), ErrorKind::ValueValidation);
        assert_eq!(kind(&[]), ErrorKind::MissingRequiredArgument);
        assert_eq!(kind(&["a", "b"]), ErrorKind::UnknownArgument);
    }

    #[test]
    fn sni_is_a_normalized_hostname() {
        assert_eq!(
            parse(&["--sni", "Internal.Example.", "x"]).unwrap().sni.as_deref(),
            Some("internal.example")
        );
        assert_eq!(parse(&["--sni", "Bücher.de", "x"]).unwrap().sni.as_deref(), Some("xn--bcher-kva.de"));
        for bad in ["bad name", "", "a..b", "ü-.de"] {
            assert_eq!(kind(&["--sni", bad, "x"]), ErrorKind::ValueValidation, "{bad:?}");
        }
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let msg = parse(&["--sni", ip, "x"]).unwrap_err().to_string();
            assert!(msg.contains("SNI carries hostnames only, not IP addresses"), "{msg}");
        }
    }

    #[test]
    fn invalid_target_message_is_clear() {
        let msg = parse(&["foo:bar"]).unwrap_err().to_string();
        assert!(msg.contains("invalid port 'bar'"), "{msg}");
    }

    #[test]
    fn warn_days_must_exceed_crit_days() {
        let a = parse(&["--warn-days", "3", "x"]).unwrap();
        assert_eq!(a.validate().unwrap_err(), "--warn-days (3) must be greater than --crit-days (3)");
        assert!(parse(&["--warn-days", "4", "x"]).unwrap().validate().is_ok());
        let a = parse(&["--warn-days", "2", "--crit-days", "1", "x"]).unwrap();
        assert!(a.validate().is_ok());
        let a = parse(&["--warn-days", "5", "--crit-days", "5", "x"]).unwrap();
        assert_eq!(a.validate().unwrap_err(), "--warn-days (5) must be greater than --crit-days (5)");
    }

    #[test]
    fn family_filter_must_match_an_ip_literal_target() {
        for args in [
            &["-4", "example.com"][..],
            &["-6", "example.com"],
            &["-4", "192.0.2.1"],
            &["-6", "[2001:db8::1]:8443"],
        ] {
            assert_eq!(parse(args).unwrap().validate(), Ok(()), "{args:?}");
        }
        assert_eq!(
            parse(&["-4", "2001:db8::1"]).unwrap().validate().unwrap_err(),
            "-4 cannot be used with the IPv6 target 2001:db8::1"
        );
        assert_eq!(
            parse(&["-6", "192.0.2.1:8443"]).unwrap().validate().unwrap_err(),
            "-6 cannot be used with the IPv4 target 192.0.2.1"
        );
    }

    #[test]
    fn family() {
        assert_eq!(parse(&["x"]).unwrap().family(), None);
        assert_eq!(parse(&["-4", "x"]).unwrap().family(), Some(Family::Ipv4));
        assert_eq!(parse(&["--ipv6", "x"]).unwrap().family(), Some(Family::Ipv6));
    }

    #[test]
    fn network_policy() {
        for (args, policy) in [
            (&["x"][..], Policy::Online),
            (&["--online", "x"], Policy::Online),
            (&["--offline", "x"], Policy::Offline),
        ] {
            assert_eq!(parse(args).unwrap().policy(), policy, "{args:?}");
        }
    }
}

//! Target specification: `host`, `host:port`, `[v6]:port`, bare IP literals.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Port used when the target does not specify one.
pub const DEFAULT_PORT: u16 = 443;

/// Maximum length of a DNS name in presentation format (without trailing dot).
const MAX_HOSTNAME_LEN: usize = 253;
/// Maximum length of a single DNS label.
const MAX_LABEL_LEN: usize = 63;

/// Host part of a target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Host {
    /// DNS name, normalized to lowercase without trailing dot.
    Name(String),
    /// IPv4 or IPv6 literal.
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// What to connect to: host and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            host => write!(f, "{host}:{}", self.port),
        }
    }
}

/// Reasons a target specification is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    Empty,
    InvalidPort(String),
    UnclosedBracket,
    InvalidIpv6(String),
    InvalidHostname { host: String, reason: &'static str },
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetError::Empty => f.write_str("target is empty"),
            TargetError::InvalidPort(port) => {
                write!(f, "invalid port '{port}': expected a number between 1 and 65535")
            }
            TargetError::UnclosedBracket => {
                f.write_str("unclosed '[': IPv6 literals are written as [2001:db8::1]:443")
            }
            TargetError::InvalidIpv6(addr) => write!(f, "'{addr}' is not a valid IPv6 address"),
            TargetError::InvalidHostname { host, reason } => {
                write!(f, "invalid hostname '{host}': {reason}")
            }
        }
    }
}

impl std::error::Error for TargetError {}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(TargetError::Empty);
        }

        if let Some(rest) = s.strip_prefix('[') {
            let (addr, after) = rest.split_once(']').ok_or(TargetError::UnclosedBracket)?;
            let ip = Ipv6Addr::from_str(addr).map_err(|_| TargetError::InvalidIpv6(addr.to_owned()))?;
            let port = match after {
                "" => DEFAULT_PORT,
                _ => match after.strip_prefix(':') {
                    Some(port) => parse_port(port)?,
                    None => return Err(TargetError::InvalidPort(after.to_owned())),
                },
            };
            return Ok(Target { host: Host::Ip(IpAddr::V6(ip)), port });
        }

        // More than one colon and no brackets: only a bare IPv6 literal is valid.
        if s.matches(':').count() > 1 {
            let ip = Ipv6Addr::from_str(s).map_err(|_| TargetError::InvalidIpv6(s.to_owned()))?;
            return Ok(Target { host: Host::Ip(IpAddr::V6(ip)), port: DEFAULT_PORT });
        }

        let (host, port) = match s.split_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (s, DEFAULT_PORT),
        };

        if let Ok(ip) = Ipv4Addr::from_str(host) {
            return Ok(Target { host: Host::Ip(IpAddr::V4(ip)), port });
        }

        Ok(Target { host: Host::Name(parse_hostname(host)?), port })
    }
}

fn parse_port(port: &str) -> Result<u16, TargetError> {
    match port.parse::<u16>() {
        Ok(p) if p != 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok(p),
        _ => Err(TargetError::InvalidPort(port.to_owned())),
    }
}

/// Validates a DNS name and normalizes it like the host part of a [`Target`] (lowercase, no trailing dot).
///
/// Internationalized names (U-labels, e.g. `bücher.de`) are converted to their ASCII form (A-labels,
/// `xn--bcher-kva.de`) by UTS 46 non-transitional processing; given A-labels must be valid punycode.
///
/// # Errors
///
/// [`TargetError::InvalidHostname`] if `host` is not a valid DNS name.
pub fn parse_hostname(host: &str) -> Result<String, TargetError> {
    let invalid = |reason| TargetError::InvalidHostname { host: host.to_owned(), reason };
    let ascii;
    let name = if is_internationalized(host) {
        ascii = to_ascii(host).map_err(|_| invalid("not a valid internationalized domain name"))?;
        &*ascii
    } else {
        host
    };
    let name = name.strip_suffix('.').unwrap_or(name);

    if name.is_empty() {
        return Err(invalid("empty name"));
    }
    if name.len() > MAX_HOSTNAME_LEN {
        return Err(invalid("longer than 253 characters"));
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(invalid("empty label"));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(invalid("label longer than 63 characters"));
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(invalid("only letters, digits, '-' and '_' are allowed"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid("labels must not start or end with '-'"));
        }
    }
    // A name consisting only of digits and dots would be a malformed IPv4 literal.
    if name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(invalid("looks like an IPv4 address but is not a valid one"));
    }
    Ok(name.to_ascii_lowercase())
}

/// UTS 46 `ToASCII`, non-transitional; hyphens checked like ASCII labels (not first or last), length and
/// characters checked by [`parse_hostname`] afterwards.
fn to_ascii(host: &str) -> Result<std::borrow::Cow<'_, str>, idna::Errors> {
    use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
    Uts46::new().to_ascii(host.as_bytes(), AsciiDenyList::URL, Hyphens::CheckFirstLast, DnsLength::Ignore)
}

/// Whether `host` needs IDNA processing: it contains non-ASCII characters or an A-label (`xn--…`).
fn is_internationalized(host: &str) -> bool {
    !host.is_ascii()
        || host
            .split('.')
            .any(|label| label.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Target {
        s.parse().unwrap_or_else(|e| panic!("{s:?} should parse: {e}"))
    }

    fn name(n: &str, port: u16) -> Target {
        Target { host: Host::Name(n.into()), port }
    }

    fn ip(ip: &str, port: u16) -> Target {
        Target { host: Host::Ip(ip.parse().unwrap()), port }
    }

    #[test]
    fn hostname_defaults_to_port_443() {
        assert_eq!(parse("example.com"), name("example.com", 443));
    }

    #[test]
    fn hostname_with_port() {
        assert_eq!(parse("mail.example.com:587"), name("mail.example.com", 587));
    }

    #[test]
    fn hostname_is_lowercased_and_trailing_dot_removed() {
        assert_eq!(parse("Example.COM.:8443"), name("example.com", 8443));
    }

    #[test]
    fn single_label_and_underscore_names_are_accepted() {
        assert_eq!(parse("localhost"), name("localhost", 443));
        assert_eq!(parse("_srv.example.com"), name("_srv.example.com", 443));
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(parse("  example.com  "), name("example.com", 443));
    }

    #[test]
    fn ipv4_literal() {
        assert_eq!(parse("10.0.0.5"), ip("10.0.0.5", 443));
        assert_eq!(parse("10.0.0.5:8443"), ip("10.0.0.5", 8443));
    }

    #[test]
    fn bracketed_ipv6_with_and_without_port() {
        assert_eq!(parse("[2001:db8::1]:8443"), ip("2001:db8::1", 8443));
        assert_eq!(parse("[2001:db8::1]"), ip("2001:db8::1", 443));
    }

    #[test]
    fn bare_ipv6_literal() {
        assert_eq!(parse("2001:db8::1"), ip("2001:db8::1", 443));
        assert_eq!(parse("::1"), ip("::1", 443));
    }

    #[test]
    fn invalid_ports() {
        for (input, port) in [
            ("foo:bar", "bar"),
            ("foo:", ""),
            ("foo:0", "0"),
            ("foo:65536", "65536"),
            ("foo:+1", "+1"),
            ("[::1]:x", "x"),
            ("[::1]x", "x"),
        ] {
            assert_eq!(input.parse::<Target>(), Err(TargetError::InvalidPort(port.into())), "{input}");
        }
    }

    #[test]
    fn empty_target() {
        assert_eq!("".parse::<Target>(), Err(TargetError::Empty));
        assert_eq!("  ".parse::<Target>(), Err(TargetError::Empty));
    }

    #[test]
    fn bad_ipv6() {
        assert_eq!("[::1".parse::<Target>(), Err(TargetError::UnclosedBracket));
        assert_eq!("[foo]:443".parse::<Target>(), Err(TargetError::InvalidIpv6("foo".into())));
        assert_eq!("1:2:3".parse::<Target>(), Err(TargetError::InvalidIpv6("1:2:3".into())));
    }

    #[test]
    fn bad_hostnames() {
        let long_label = "a".repeat(64);
        let long_name = ["a".repeat(63).as_str(); 5].join(".");
        for input in [
            ".",
            ":443",
            "foo..bar",
            "-foo.com",
            "foo-.com",
            "foo bar",
            "foo/bar",
            "\u{301}a.de",
            "xn--zz.de",
            "1.2.3.256",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(
                matches!(input.parse::<Target>(), Err(TargetError::InvalidHostname { .. })),
                "{input} should be rejected"
            );
        }
    }

    #[test]
    fn internationalized_names_are_converted_to_punycode() {
        assert_eq!(parse("bücher.de"), name("xn--bcher-kva.de", 443));
        assert_eq!(parse("Bücher.DE.:8443"), name("xn--bcher-kva.de", 8443));
        assert_eq!(parse("münchen.example"), name("xn--mnchen-3ya.example", 443));
        // non-transitional processing (IDNA2008): ß is kept, not mapped to "ss"
        assert_eq!(parse("straße.de"), name("xn--strae-oqa.de", 443));
        // ideographic full stop separates labels
        assert_eq!(parse("bücher\u{3002}de"), name("xn--bcher-kva.de", 443));
        // A-labels given directly are kept
        assert_eq!(parse("xn--bcher-kva.de"), name("xn--bcher-kva.de", 443));
    }

    #[test]
    fn parse_hostname_converts_internationalized_names() {
        assert_eq!(parse_hostname("bücher.de."), Ok("xn--bcher-kva.de".into()));
        assert_eq!(parse_hostname("_srv.bücher.de"), Ok("_srv.xn--bcher-kva.de".into()));
    }

    #[test]
    fn invalid_internationalized_names_are_rejected_with_the_original_name() {
        let long = format!("{}.de", "ü".repeat(60));
        for input in ["\u{301}a.de", "xn--zz.de", "ü..de", "-ü.de", "ü b.de", long.as_str()] {
            match input.parse::<Target>() {
                Err(TargetError::InvalidHostname { host, .. }) => assert_eq!(host, input),
                other => panic!("{input:?} should be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn errors_have_readable_messages() {
        assert_eq!(
            "foo:bar".parse::<Target>().unwrap_err().to_string(),
            "invalid port 'bar': expected a number between 1 and 65535"
        );
        assert!("".parse::<Target>().unwrap_err().to_string().contains("empty"));
        assert!("[::1".parse::<Target>().unwrap_err().to_string().contains("[2001:db8::1]:443"));
        assert!("[x]".parse::<Target>().unwrap_err().to_string().contains("IPv6"));
        assert!("a..b".parse::<Target>().unwrap_err().to_string().contains("empty label"));
    }

    #[test]
    fn display_round_trips() {
        for s in ["example.com:443", "10.0.0.5:8443", "[2001:db8::1]:443"] {
            assert_eq!(parse(s).to_string(), s);
            assert_eq!(parse(&parse(s).to_string()), parse(s));
        }
    }
}

//! Hostname verification of the leaf certificate (RFC 6125 / CA/Browser Forum rules, like browsers and webpki).

use tls_check_model::{AltName, Certificate, Finding, FindingId, Host, Severity};

/// `cert.hostname_mismatch` (`CRIT`) if `leaf` is not valid for `host`.
///
/// Only subject alternative names are considered (no fallback to the subject CN, which current browsers
/// and webpki ignore). DNS names match case-insensitively; a wildcard is only honored as the complete
/// leftmost label (`*.example.com`) of a name with at least two further labels, and it matches exactly one
/// non-empty label. IP targets match IP SANs only.
pub fn check_hostname(host: &Host, leaf: &Certificate) -> Option<Finding> {
    let matched = leaf.subject_alt_names.iter().any(|san| match (host, san) {
        (Host::Name(host), AltName::Dns(pattern)) => dns_name_matches(pattern, host),
        (Host::Ip(host), AltName::Ip(san)) => host == san,
        _ => false,
    });
    if matched {
        return None;
    }
    let names: Vec<String> = leaf
        .subject_alt_names
        .iter()
        .filter(|san| matches!(san, AltName::Dns(_) | AltName::Ip(_)))
        .map(ToString::to_string)
        .collect();
    let detail = if names.is_empty() {
        format!(
            "The certificate has no DNS or IP subject alternative names (subject: {}); \
             clients do not fall back to the subject common name",
            leaf.subject
        )
    } else {
        format!("The certificate is valid for: {}", names.join(", "))
    };
    Some(
        Finding::new(
            FindingId::CertHostnameMismatch,
            Severity::Crit,
            format!("Certificate is not valid for {host}"),
        )
        .with_detail(detail),
    )
}

/// `host` is normalized (lowercase ASCII, no trailing dot); `pattern` is taken from the certificate as is.
fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern).to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            // At least two labels below the wildcard (no `*.com`), and no further wildcards.
            suffix.contains('.')
                && !suffix.contains('*')
                && host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == suffix)
        }
        None => !pattern.contains('*') && pattern == host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    fn leaf(names: &[&str]) -> Certificate {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params =
            rcgen::CertificateParams::new(names.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap();
        parse(params.self_signed(&key).unwrap().der()).unwrap()
    }

    fn name(host: &str) -> Host {
        Host::Name(host.to_owned())
    }

    fn ip(addr: &str) -> Host {
        Host::Ip(addr.parse().unwrap())
    }

    fn matches(host: &Host, names: &[&str]) -> bool {
        check_hostname(host, &leaf(names)).is_none()
    }

    #[test]
    fn exact_dns_names_match_case_insensitively() {
        assert!(matches(&name("example.com"), &["example.com"]));
        assert!(matches(&name("www.example.com"), &["example.com", "WWW.Example.COM"]));
        assert!(matches(&name("example.com"), &["example.com."]));
        assert!(!matches(&name("example.com"), &["example.org"]));
        assert!(!matches(&name("www.example.com"), &["example.com"]));
        assert!(!matches(&name("example.com"), &["www.example.com"]));
    }

    #[test]
    fn wildcard_matches_exactly_one_leftmost_label() {
        assert!(matches(&name("www.example.com"), &["*.example.com"]));
        assert!(matches(&name("www.example.com"), &["*.EXAMPLE.com"]));
        assert!(!matches(&name("example.com"), &["*.example.com"]));
        assert!(!matches(&name("a.b.example.com"), &["*.example.com"]));
        assert!(!matches(&name("www.example.org"), &["*.example.com"]));
    }

    #[test]
    fn partial_nested_and_too_broad_wildcards_never_match() {
        assert!(!matches(&name("foo.example.com"), &["f*.example.com"]));
        assert!(!matches(&name("foo.example.com"), &["*oo.example.com"]));
        assert!(!matches(&name("a.b.example.com"), &["a.*.example.com"]));
        assert!(!matches(&name("a.b.example.com"), &["*.*.example.com"]));
        assert!(!matches(&name("example.com"), &["*.com"]));
        assert!(!matches(&name("com"), &["*"]));
    }

    #[test]
    fn ip_targets_match_ip_sans_only() {
        assert!(matches(&ip("192.0.2.1"), &["192.0.2.1"]));
        assert!(matches(&ip("2001:db8::1"), &["2001:db8:0::1"]));
        assert!(!matches(&ip("192.0.2.1"), &["192.0.2.2", "example.com"]));
        assert!(!matches(&ip("::ffff:192.0.2.1"), &["192.0.2.1"]));
        // A DNS name never matches an IP SAN with the same text, nor vice versa.
        assert!(!matches(&name("192.0.2.1"), &["192.0.2.1"]));
    }

    #[test]
    fn mismatch_is_critical_and_lists_the_certificate_names() {
        let finding =
            check_hostname(&name("example.org"), &leaf(&["example.com", "*.example.com", "192.0.2.1"]))
                .unwrap();
        assert_eq!(finding.id, "cert.hostname_mismatch");
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Certificate is not valid for example.org");
        assert_eq!(
            finding.detail.as_deref(),
            Some("The certificate is valid for: example.com, *.example.com, 192.0.2.1")
        );
    }

    #[test]
    fn certificate_without_sans_mentions_the_ignored_common_name() {
        let mut cert = leaf(&["example.com"]);
        cert.subject = "CN=example.com".into();
        cert.subject_alt_names = vec![AltName::Email("admin@example.com".into())];

        let finding = check_hostname(&name("example.com"), &cert).unwrap();

        assert_eq!(finding.id, "cert.hostname_mismatch");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "The certificate has no DNS or IP subject alternative names (subject: CN=example.com); \
                 clients do not fall back to the subject common name"
            )
        );
    }
}

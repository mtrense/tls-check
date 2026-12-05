//! HSTS (RFC 6797), full mode, HTTP targets: the `Strict-Transport-Security` header of the response to one
//! `HEAD /` request (see [`tls_check_net::hsts::head`]), judged into [`Hsts`] and at most one finding.

use tls_check_model::{Finding, FindingId, Hsts, Severity, StartTls};
use tls_check_net::ResponseHead;

use crate::HTTPS_PORTS;

/// Shortest `max-age` without `hsts.short_max_age`: 6 months (180 days), as in the README's grade table.
pub(crate) const MIN_MAX_AGE: u64 = 180 * 86_400;

/// Whether the endpoint speaks HTTP: no STARTTLS, and an HTTPS port or an HTTP protocol negotiated via ALPN.
pub(crate) fn is_http(port: u16, starttls: Option<StartTls>, alpn: Option<&str>) -> bool {
    starttls.is_none()
        && (HTTPS_PORTS.contains(&port) || alpn.is_some_and(|p| p == "h2" || p.starts_with("http/")))
}

/// A valid HSTS policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Policy {
    pub max_age: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

/// Parses a `Strict-Transport-Security` value (RFC 6797 §6.1); `Err` says why user agents ignore it.
pub(crate) fn parse(value: &str) -> Result<Policy, String> {
    let mut seen = Vec::new();
    let mut max_age = None;
    let (mut include_subdomains, mut preload) = (false, false);
    for directive in split_directives(value)? {
        let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if seen.contains(&name) {
            return Err(format!("repeated directive {name:?}"));
        }
        match name.as_str() {
            "max-age" => max_age = Some(delta_seconds(&unquote(value.trim()))?),
            "includesubdomains" => include_subdomains = true,
            "preload" => preload = true,
            // Unknown directives are ignored (RFC 6797 §6.1).
            _ => {}
        }
        seen.push(name);
    }
    let max_age = max_age.ok_or("no max-age directive")?;
    Ok(Policy { max_age, include_subdomains, preload })
}

/// `value` split at the `;` outside quoted strings.
fn split_directives(value: &str) -> Result<Vec<&str>, String> {
    let (mut directives, mut start, mut quoted, mut escaped) = (Vec::new(), 0, false, false);
    for (i, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                directives.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return Err("unterminated quoted string".to_owned());
    }
    directives.push(&value[start..]);
    Ok(directives)
}

/// A quoted string's content (backslash escapes resolved); other values as they are.
fn unquote(value: &str) -> String {
    let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return value.to_owned();
    };
    let (mut unquoted, mut escaped) = (String::new(), false);
    for c in inner.chars() {
        if c == '\\' && !escaped {
            escaped = true;
        } else {
            unquoted.push(c);
            escaped = false;
        }
    }
    unquoted
}

/// RFC 6797 `delta-seconds` (`1*DIGIT`); values beyond `u64` saturate.
fn delta_seconds(value: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid max-age value {value:?}"));
    }
    Ok(value.parse().unwrap_or(u64::MAX))
}

/// The HSTS result of an endpoint: from the response head, or from the request's error message.
pub(crate) fn evaluate(response: Result<&ResponseHead, String>) -> (Hsts, Option<Finding>) {
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            let finding = Finding::new(FindingId::HstsRequestFailed, Severity::Info, "HSTS not checked")
                .with_detail(error.clone());
            return (Hsts { detail: Some(error), ..Hsts::default() }, Some(finding));
        }
    };
    let status = response.status;
    // User agents process only the first header (RFC 6797 §8.1).
    let Some(header) = response.header("strict-transport-security") else {
        let finding = Finding::new(FindingId::HstsMissing, Severity::Warn, "No HSTS header").with_detail(
            format!(
                "HEAD / answered with HTTP {status} without Strict-Transport-Security; browsers do not enforce \
                 HTTPS for this host"
            ),
        );
        return (Hsts { status: Some(status), ..Hsts::default() }, Some(finding));
    };
    let hsts = Hsts { status: Some(status), header: Some(header.to_owned()), ..Hsts::default() };
    match parse(header) {
        Err(reason) => {
            let finding = Finding::new(FindingId::HstsInvalid, Severity::Warn, "Invalid HSTS header")
                .with_detail(format!("Strict-Transport-Security: {header:?}: {reason}; browsers ignore it"));
            (Hsts { detail: Some(format!("invalid header: {reason}")), ..hsts }, Some(finding))
        }
        Ok(policy) => {
            let finding = (policy.max_age < MIN_MAX_AGE).then(|| {
                let detail = if policy.max_age == 0 {
                    "max-age=0 tells browsers to remove the HSTS policy for this host".to_owned()
                } else {
                    format!(
                        "max-age={} ({} days); at least {MIN_MAX_AGE} ({} days) is recommended",
                        policy.max_age,
                        policy.max_age / 86_400,
                        MIN_MAX_AGE / 86_400
                    )
                };
                Finding::new(FindingId::HstsShortMaxAge, Severity::Warn, "HSTS max-age below 6 months")
                    .with_detail(detail)
            });
            let hsts = Hsts {
                max_age: Some(policy.max_age),
                include_subdomains: policy.include_subdomains,
                preload: policy.preload,
                ..hsts
            };
            (hsts, finding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(max_age: u64, include_subdomains: bool, preload: bool) -> Policy {
        Policy { max_age, include_subdomains, preload }
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> ResponseHead {
        ResponseHead {
            status,
            headers: headers.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect(),
        }
    }

    #[test]
    fn http_endpoints() {
        assert!(is_http(443, None, None));
        assert!(is_http(8443, None, Some("h2")));
        assert!(is_http(9000, None, Some("h2")));
        assert!(is_http(9000, None, Some("http/1.1")));
        assert!(!is_http(9000, None, None));
        assert!(!is_http(9000, None, Some("imap")));
        assert!(!is_http(443, Some(StartTls::Smtp), None));
    }

    #[test]
    fn parses_directives() {
        assert_eq!(parse("max-age=31536000"), Ok(policy(31_536_000, false, false)));
        assert_eq!(parse("max-age=63072000; includeSubDomains; preload"), Ok(policy(63_072_000, true, true)));
        // Case-insensitive names, quoted values, optional whitespace, empty directives, unknown directives.
        assert_eq!(parse(" MAX-AGE = \"600\" ;INCLUDESUBDOMAINS;; foo=bar ;"), Ok(policy(600, true, false)));
        assert_eq!(parse("max-age=0"), Ok(policy(0, false, false)));
    }

    #[test]
    fn rejects_invalid_values() {
        for (value, reason) in [
            ("", "no max-age directive"),
            ("includeSubDomains", "no max-age directive"),
            ("max-age", "invalid max-age value \"\""),
            ("max-age=", "invalid max-age value \"\""),
            ("max-age=-1", "invalid max-age value \"-1\""),
            ("max-age=1d", "invalid max-age value \"1d\""),
            ("max-age=1, includeSubDomains", "invalid max-age value \"1, includeSubDomains\""),
            ("max-age=1; max-age=2", "repeated directive \"max-age\""),
            ("max-age=1; includeSubDomains; includesubdomains", "repeated directive \"includesubdomains\""),
            ("max-age=\"1", "unterminated quoted string"),
        ] {
            assert_eq!(parse(value), Err(reason.to_owned()), "{value:?}");
        }
    }

    #[test]
    fn huge_max_age_saturates() {
        assert_eq!(parse("max-age=99999999999999999999999").map(|p| p.max_age), Ok(u64::MAX));
    }

    #[test]
    fn good_policy_has_no_finding() {
        let head = response(200, &[("strict-transport-security", "max-age=31536000; includeSubDomains")]);
        let (hsts, finding) = evaluate(Ok(&head));
        assert_eq!(
            hsts,
            Hsts {
                status: Some(200),
                header: Some("max-age=31536000; includeSubDomains".into()),
                max_age: Some(31_536_000),
                include_subdomains: true,
                preload: false,
                detail: None,
            }
        );
        assert_eq!(finding, None);
        let (_, finding) = evaluate(Ok(&response(301, &[("strict-transport-security", "max-age=15552000")])));
        assert_eq!(finding, None);
    }

    #[test]
    fn missing_header() {
        let (hsts, finding) = evaluate(Ok(&response(200, &[("server", "x")])));
        assert_eq!(hsts, Hsts { status: Some(200), ..Hsts::default() });
        let finding = finding.unwrap();
        assert_eq!((finding.id, finding.severity), (FindingId::HstsMissing, Severity::Warn));
        assert_eq!(finding.title, "No HSTS header");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "HEAD / answered with HTTP 200 without Strict-Transport-Security; browsers do not enforce HTTPS for this host"
            )
        );
    }

    #[test]
    fn invalid_header() {
        let (hsts, finding) =
            evaluate(Ok(&response(200, &[("strict-transport-security", "includeSubDomains")])));
        assert_eq!(hsts.header.as_deref(), Some("includeSubDomains"));
        assert_eq!(hsts.max_age, None);
        assert_eq!(hsts.detail.as_deref(), Some("invalid header: no max-age directive"));
        let finding = finding.unwrap();
        assert_eq!((finding.id, finding.severity), (FindingId::HstsInvalid, Severity::Warn));
        assert_eq!(finding.title, "Invalid HSTS header");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "Strict-Transport-Security: \"includeSubDomains\": no max-age directive; browsers ignore it"
            )
        );
    }

    #[test]
    fn short_max_age() {
        let (hsts, finding) = evaluate(Ok(&response(200, &[("strict-transport-security", "max-age=86400")])));
        assert_eq!(hsts.max_age, Some(86_400));
        let finding = finding.unwrap();
        assert_eq!((finding.id, finding.severity), (FindingId::HstsShortMaxAge, Severity::Warn));
        assert_eq!(finding.title, "HSTS max-age below 6 months");
        assert_eq!(
            finding.detail.as_deref(),
            Some("max-age=86400 (1 days); at least 15552000 (180 days) is recommended")
        );
        let (_, finding) = evaluate(Ok(&response(200, &[("strict-transport-security", "max-age=0")])));
        assert_eq!(
            finding.unwrap().detail.as_deref(),
            Some("max-age=0 tells browsers to remove the HSTS policy for this host")
        );
    }

    #[test]
    fn failed_request() {
        let (hsts, finding) = evaluate(Err("HEAD /: connection closed".into()));
        assert_eq!(hsts, Hsts { detail: Some("HEAD /: connection closed".into()), ..Hsts::default() });
        let finding = finding.unwrap();
        assert_eq!((finding.id, finding.severity), (FindingId::HstsRequestFailed, Severity::Info));
        assert_eq!(finding.title, "HSTS not checked");
        assert_eq!(finding.detail.as_deref(), Some("HEAD /: connection closed"));
    }
}

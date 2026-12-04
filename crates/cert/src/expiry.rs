//! Validity period rules: leaf expired, not yet valid, expiring soon; other certificates sent out of validity.

use time::{Duration, OffsetDateTime, UtcOffset};
use tls_check_model::{Certificate, Finding, FindingId, Severity};

use crate::ParsedChain;

/// Default absolute `CRIT` threshold; shortened to ⅙ of the lifetime for short-lived certificates.
const DEFAULT_CRIT: Duration = Duration::days(3);

/// User overrides of the expiry thresholds (`--warn-days`, `--crit-days`); `None` = relative default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpiryThresholds {
    /// `WARN` when fewer than this many days remain; default: less than ⅓ of the lifetime.
    pub warn_days: Option<u32>,
    /// `CRIT` when fewer than this many days remain; default: 3 days, or ⅙ of the lifetime if that is less.
    pub crit_days: Option<u32>,
}

/// Validity findings for `leaf` at `now`.
///
/// - `cert.expired` / `cert.not_yet_valid` (`CRIT`) outside the validity period (both bounds inclusive, as
///   in RFC 5280);
/// - `cert.expires_soon` (`CRIT`) below the critical threshold, else (`WARN`) below the warning threshold.
///
/// Without overrides the critical threshold is 3 days, capped at ⅙ of the lifetime so that short-lived
/// certificates (e.g. 6-day certificates) are not critical before their regular renewal at ⅓; the warning
/// threshold is ⅓ of the lifetime. Explicit `--crit-days`/`--warn-days` are always absolute.
pub fn check_expiry(
    leaf: &Certificate,
    thresholds: ExpiryThresholds,
    now: OffsetDateTime,
) -> Option<Finding> {
    let validity = leaf.validity;
    let period = format!("Valid from {} to {}", utc(validity.not_before), utc(validity.not_after));
    if now > validity.not_after {
        let ago = span(now - validity.not_after);
        return Some(
            Finding::new(FindingId::CertExpired, Severity::Crit, format!("Certificate expired {ago} ago"))
                .with_detail(period),
        );
    }
    if now < validity.not_before {
        let until = span(validity.not_before - now);
        return Some(
            Finding::new(
                FindingId::CertNotYetValid,
                Severity::Crit,
                format!("Certificate is not yet valid, starts in {until}"),
            )
            .with_detail(period),
        );
    }

    let remaining = validity.not_after - now;
    let lifetime = validity.not_after - validity.not_before;
    let (crit, crit_reason) = match thresholds.crit_days {
        Some(days) => (Duration::days(days.into()), format!("{} (--crit-days)", fewer_than(days))),
        None if lifetime / 6 < DEFAULT_CRIT => {
            (lifetime / 6, format!("less than ⅙ of its lifetime ({}) remains", span(lifetime)))
        }
        None => (DEFAULT_CRIT, "fewer than 3 days remain".to_owned()),
    };
    let (warn, warn_reason) = match thresholds.warn_days {
        Some(days) => (Duration::days(days.into()), format!("{} (--warn-days)", fewer_than(days))),
        None => (lifetime / 3, format!("less than ⅓ of its lifetime ({}) remains", span(lifetime))),
    };
    let (severity, reason) = if remaining < crit {
        (Severity::Crit, crit_reason)
    } else if remaining < warn {
        (Severity::Warn, warn_reason)
    } else {
        return None;
    };
    Some(
        Finding::new(
            FindingId::CertExpiresSoon,
            severity,
            format!("Certificate expires in {}", span(remaining)),
        )
        .with_detail(format!("Expires {}, {reason}", utc(validity.not_after))),
    )
}

/// Validity findings for the certificates sent after the leaf (intermediates and roots), at `now`:
/// `cert.intermediate_expired` / `cert.intermediate_not_yet_valid` (`CRIT`) per certificate outside its
/// validity period, even if a valid path exists without it. Titles name the role (`Root` for self-signed
/// certificates, else `Intermediate`); the leaf (`#0`, even if unparseable) is judged by
/// [`check_expiry`].
pub fn check_chain_validity(chain: &ParsedChain, now: OffsetDateTime) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (_, cert) in chain.certificates().filter(|&(i, _)| i > 0) {
        let role = if cert.self_signed { "Root" } else { "Intermediate" };
        let validity = cert.validity;
        let (id, title) = if now > validity.not_after {
            (
                FindingId::CertIntermediateExpired,
                format!("{role} certificate expired {} ago", span(now - validity.not_after)),
            )
        } else if now < validity.not_before {
            (
                FindingId::CertIntermediateNotYetValid,
                format!("{role} certificate is not yet valid, starts in {}", span(validity.not_before - now)),
            )
        } else {
            continue;
        };
        findings.push(Finding::new(id, Severity::Crit, title).with_detail(format!(
            "Subject: {}; valid from {} to {}",
            cert.subject,
            utc(validity.not_before),
            utc(validity.not_after)
        )));
    }
    findings
}

fn fewer_than(days: u32) -> String {
    if days == 1 { "less than 1 day remains".to_owned() } else { format!("fewer than {days} days remain") }
}

fn plural(n: i64, unit: &str) -> String {
    if n == 1 { format!("1 {unit}") } else { format!("{n} {unit}s") }
}

/// Coarse, rounded-down duration: whole days, else hours, else minutes.
fn span(d: Duration) -> String {
    if d.whole_days() > 0 {
        plural(d.whole_days(), "day")
    } else if d.whole_hours() > 0 {
        plural(d.whole_hours(), "hour")
    } else if d.whole_minutes() > 0 {
        plural(d.whole_minutes(), "minute")
    } else {
        "less than a minute".to_owned()
    }
}

/// `2026-01-01 00:00:00 UTC`, like the validity row of the human output.
fn utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_model::{ChainEntry, Validity};

    use super::*;
    use crate::parse;

    const NOT_BEFORE: OffsetDateTime = datetime!(2026-01-01 00:00 UTC);

    /// Leaf valid from [`NOT_BEFORE`] for `lifetime`.
    fn leaf(lifetime: Duration) -> Certificate {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        let mut cert = parse(params.self_signed(&key).unwrap().der()).unwrap();
        cert.validity = Validity { not_before: NOT_BEFORE, not_after: NOT_BEFORE + lifetime };
        cert
    }

    /// Finding for a leaf of `lifetime` with `remaining` time left.
    fn check(lifetime: Duration, remaining: Duration, thresholds: ExpiryThresholds) -> Option<Finding> {
        check_expiry(&leaf(lifetime), thresholds, NOT_BEFORE + lifetime - remaining)
    }

    fn severity(lifetime: Duration, remaining: Duration, thresholds: ExpiryThresholds) -> Option<Severity> {
        check(lifetime, remaining, thresholds).map(|f| f.severity)
    }

    fn default_severity(lifetime: Duration, remaining: Duration) -> Option<Severity> {
        severity(lifetime, remaining, ExpiryThresholds::default())
    }

    fn days(n: i64) -> Duration {
        Duration::days(n)
    }

    #[test]
    fn expired_is_critical() {
        let finding =
            check_expiry(&leaf(days(90)), ExpiryThresholds::default(), datetime!(2026-04-11 12:00 UTC))
                .unwrap();
        assert_eq!(finding.id, "cert.expired");
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Certificate expired 10 days ago");
        assert_eq!(
            finding.detail.as_deref(),
            Some("Valid from 2026-01-01 00:00:00 UTC to 2026-04-01 00:00:00 UTC")
        );
    }

    #[test]
    fn not_yet_valid_is_critical() {
        let finding =
            check_expiry(&leaf(days(90)), ExpiryThresholds::default(), datetime!(2025-12-31 22:30 UTC))
                .unwrap();
        assert_eq!(finding.id, "cert.not_yet_valid");
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Certificate is not yet valid, starts in 1 hour");
        assert_eq!(
            finding.detail.as_deref(),
            Some("Valid from 2026-01-01 00:00:00 UTC to 2026-04-01 00:00:00 UTC")
        );
    }

    #[test]
    fn validity_bounds_are_inclusive() {
        let cert = leaf(days(90));
        let t = ExpiryThresholds::default();
        assert_eq!(check_expiry(&cert, t, NOT_BEFORE), None);
        assert_eq!(check_expiry(&cert, t, NOT_BEFORE - Duration::SECOND).unwrap().id, "cert.not_yet_valid");
        let end = cert.validity.not_after;
        assert_eq!(check_expiry(&cert, t, end).unwrap().id, "cert.expires_soon");
        assert_eq!(check_expiry(&cert, t, end + Duration::SECOND).unwrap().id, "cert.expired");
    }

    #[test]
    fn default_warns_below_a_third_of_the_lifetime() {
        assert_eq!(default_severity(days(90), days(31)), None);
        assert_eq!(default_severity(days(90), days(30)), None);
        assert_eq!(default_severity(days(90), days(30) - Duration::SECOND), Some(Severity::Warn));
        assert_eq!(default_severity(days(90), days(3)), Some(Severity::Warn));
        assert_eq!(default_severity(days(398), days(133)), None);
        assert_eq!(default_severity(days(398), days(132)), Some(Severity::Warn));
    }

    #[test]
    fn default_is_critical_below_three_days() {
        assert_eq!(default_severity(days(90), days(3) - Duration::SECOND), Some(Severity::Crit));
        assert_eq!(default_severity(days(90), Duration::ZERO), Some(Severity::Crit));
    }

    #[test]
    fn short_lived_certificates_are_critical_only_below_a_sixth_of_the_lifetime() {
        // Let's Encrypt short-lived certificates: 160 hours; ⅙ ≈ 26.7 hours, ⅓ ≈ 53.3 hours.
        let lifetime = Duration::hours(160);
        assert_eq!(default_severity(lifetime, Duration::hours(54)), None);
        assert_eq!(default_severity(lifetime, Duration::hours(53)), Some(Severity::Warn));
        assert_eq!(default_severity(lifetime, Duration::hours(27)), Some(Severity::Warn));
        assert_eq!(default_severity(lifetime, Duration::hours(26)), Some(Severity::Crit));
        // At 18 days the capped and the absolute threshold coincide.
        assert_eq!(default_severity(days(18), days(3)), Some(Severity::Warn));
        assert_eq!(default_severity(days(18), days(3) - Duration::SECOND), Some(Severity::Crit));
    }

    #[test]
    fn explicit_thresholds_are_absolute() {
        let t = ExpiryThresholds { warn_days: Some(30), crit_days: Some(7) };
        assert_eq!(severity(days(398), days(30), t), None);
        assert_eq!(severity(days(398), days(29), t), Some(Severity::Warn));
        assert_eq!(severity(days(398), days(7), t), Some(Severity::Warn));
        assert_eq!(severity(days(398), days(6), t), Some(Severity::Crit));
        // No ⅙ cap for short-lived certificates once --crit-days is given.
        let t = ExpiryThresholds { warn_days: None, crit_days: Some(3) };
        assert_eq!(severity(Duration::hours(160), Duration::hours(71), t), Some(Severity::Crit));
        // --warn-days replaces the relative warning threshold, also downwards.
        let t = ExpiryThresholds { warn_days: Some(10), crit_days: None };
        assert_eq!(severity(days(90), days(20), t), None);
        assert_eq!(severity(days(90), days(9), t), Some(Severity::Warn));
        assert_eq!(severity(days(90), days(2), t), Some(Severity::Crit));
    }

    #[test]
    fn messages_name_the_threshold() {
        let cases = [
            (
                days(90),
                days(20),
                ExpiryThresholds::default(),
                "Certificate expires in 20 days",
                "Expires 2026-04-01 00:00:00 UTC, less than ⅓ of its lifetime (90 days) remains",
            ),
            (
                days(90),
                Duration::hours(30),
                ExpiryThresholds::default(),
                "Certificate expires in 1 day",
                "Expires 2026-04-01 00:00:00 UTC, fewer than 3 days remain",
            ),
            (
                Duration::hours(160),
                Duration::minutes(90),
                ExpiryThresholds::default(),
                "Certificate expires in 1 hour",
                "Expires 2026-01-07 16:00:00 UTC, less than ⅙ of its lifetime (6 days) remains",
            ),
            (
                days(90),
                Duration::minutes(5),
                ExpiryThresholds { warn_days: None, crit_days: Some(1) },
                "Certificate expires in 5 minutes",
                "Expires 2026-04-01 00:00:00 UTC, less than 1 day remains (--crit-days)",
            ),
            (
                days(90),
                Duration::SECOND,
                ExpiryThresholds { warn_days: None, crit_days: Some(2) },
                "Certificate expires in less than a minute",
                "Expires 2026-04-01 00:00:00 UTC, fewer than 2 days remain (--crit-days)",
            ),
            (
                days(398),
                days(29),
                ExpiryThresholds { warn_days: Some(30), crit_days: None },
                "Certificate expires in 29 days",
                "Expires 2027-02-03 00:00:00 UTC, fewer than 30 days remain (--warn-days)",
            ),
        ];
        for (lifetime, remaining, thresholds, title, detail) in cases {
            let finding = check(lifetime, remaining, thresholds).unwrap();
            assert_eq!(finding.id, "cert.expires_soon");
            assert_eq!((finding.title.as_str(), finding.detail.as_deref()), (title, Some(detail)));
        }
    }

    fn chain_cert(
        subject: &str,
        issuer: &str,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Certificate {
        let mut cert = leaf(days(1));
        cert.subject = subject.to_owned();
        cert.issuer = issuer.to_owned();
        cert.self_signed = subject == issuer;
        cert.validity = Validity { not_before, not_after };
        cert
    }

    fn chain(certificates: Vec<Certificate>, leaf_parsed: bool) -> ParsedChain {
        let mut entries: Vec<_> = certificates.into_iter().map(ChainEntry::Parsed).collect();
        if !leaf_parsed {
            entries.insert(0, crate::parse::unparseable());
        }
        ParsedChain { entries, findings: Vec::new() }
    }

    const NOW: OffsetDateTime = datetime!(2026-12-04 12:00 UTC);

    #[test]
    fn valid_chain_certificates_have_no_findings() {
        let valid = |s: &str, i: &str| {
            chain_cert(s, i, datetime!(2020-01-01 0:00 UTC), datetime!(2030-01-01 0:00 UTC))
        };
        let parsed = chain(
            vec![valid("CN=leaf", "CN=int"), valid("CN=int", "CN=root"), valid("CN=root", "CN=root")],
            true,
        );
        assert_eq!(check_chain_validity(&parsed, NOW), []);
    }

    #[test]
    fn expired_and_not_yet_valid_chain_certificates_are_critical() {
        let parsed = chain(
            vec![
                // The leaf is left to `check_expiry`.
                chain_cert(
                    "CN=leaf",
                    "CN=int",
                    datetime!(2020-01-01 0:00 UTC),
                    datetime!(2021-01-01 0:00 UTC),
                ),
                chain_cert(
                    "CN=int",
                    "CN=root",
                    datetime!(2020-01-01 0:00 UTC),
                    datetime!(2026-11-24 12:00 UTC),
                ),
                chain_cert(
                    "CN=root",
                    "CN=root",
                    datetime!(2026-12-06 12:00 UTC),
                    datetime!(2040-01-01 0:00 UTC),
                ),
            ],
            true,
        );

        let findings = check_chain_validity(&parsed, NOW);

        let summary: Vec<_> =
            findings.iter().map(|f| (f.id.as_str(), f.severity, f.title.as_str())).collect();
        assert_eq!(
            summary,
            [
                ("cert.intermediate_expired", Severity::Crit, "Intermediate certificate expired 10 days ago"),
                (
                    "cert.intermediate_not_yet_valid",
                    Severity::Crit,
                    "Root certificate is not yet valid, starts in 2 days"
                ),
            ]
        );
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("Subject: CN=int; valid from 2020-01-01 00:00:00 UTC to 2026-11-24 12:00:00 UTC")
        );
    }

    #[test]
    fn without_a_parsed_leaf_every_certificate_is_judged() {
        let expired =
            chain_cert("CN=int", "CN=root", datetime!(2020-01-01 0:00 UTC), datetime!(2021-01-01 0:00 UTC));
        assert_eq!(check_chain_validity(&chain(vec![expired.clone()], true), NOW), []);
        let findings = check_chain_validity(&chain(vec![expired], false), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "cert.intermediate_expired");
    }
}

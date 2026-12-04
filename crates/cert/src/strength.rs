//! Key and signature strength rules for the certificates sent by the server.

use std::sync::LazyLock;

use tls_check_model::{Certificate, Finding, FindingId, PublicKey, Severity};
use x509_parser::der_parser::oid::Oid;
use x509_parser::oid_registry;

use crate::ParsedChain;
use crate::parse::{OID_SIG_ECDSA_WITH_SHA1, oid_name};

/// Minimum size of RSA and DSA keys.
const MIN_RSA_BITS: u32 = 2048;
/// Minimum size of EC keys.
const MIN_EC_BITS: u32 = 256;
/// Curves accepted by common TLS clients (names as produced by [`parse`](crate::parse)).
const COMMON_CURVES: [&str; 3] = ["secp256r1", "secp384r1", "secp521r1"];

/// Key and signature findings for the certificates in `chain`, in chain order.
///
/// - `cert.weak_key` (`CRIT`): RSA, RSASSA-PSS or DSA key below 2048 bits, EC key below 256 bits;
/// - `cert.uncommon_curve` (`WARN`): EC key on a curve other than P-256/P-384/P-521, or without a named curve;
/// - `cert.weak_signature` (`CRIT`): signed with SHA-1, MD5 or MD2.
///
/// Self-signed certificates sent after the leaf (roots) are skipped: clients take roots from their trust
/// store, so neither their key nor their signature matters. The signature of a self-signed leaf is not
/// judged either (it proves nothing), only its key. Self-signed as in [`Certificate::self_signed`].
pub fn check_strength(chain: &ParsedChain) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (i, cert) in chain.certificates() {
        let is_leaf = i == 0;
        let self_signed = cert.self_signed;
        if self_signed && !is_leaf {
            continue;
        }
        let role = if is_leaf { "Leaf" } else { "Intermediate" };
        findings.extend(check_key(cert, role));
        if !self_signed {
            findings.extend(check_signature(cert, role));
        }
    }
    findings
}

/// Whether `key` is below the minimum size (RSA, RSASSA-PSS, DSA < 2048 bit, EC < 256 bit), the size rule
/// behind `cert.weak_key` in [`check_strength`]. Unknown sizes and algorithms are not weak.
pub fn is_weak_key(key: &PublicKey) -> bool {
    match (key.algorithm.as_str(), key.bits) {
        ("RSA" | "RSASSA-PSS" | "DSA", Some(bits)) => bits < MIN_RSA_BITS,
        ("EC", Some(bits)) => bits < MIN_EC_BITS,
        _ => false,
    }
}

fn check_key(cert: &Certificate, role: &str) -> Option<Finding> {
    let PublicKey { algorithm, bits, curve } = &cert.public_key;
    let subject = &cert.subject;
    match (algorithm.as_str(), *bits, curve.as_deref()) {
        ("RSA" | "RSASSA-PSS" | "DSA", Some(bits), _) if is_weak_key(&cert.public_key) => Some(weak_key(
            format!("{role} certificate has a weak {algorithm} key ({bits} bit)"),
            format!(
                "Subject: {subject}; {algorithm} keys need at least {MIN_RSA_BITS} bits, browsers reject smaller ones"
            ),
        )),
        ("EC", Some(bits), Some(curve)) if is_weak_key(&cert.public_key) => Some(weak_key(
            format!("{role} certificate has a weak EC key ({curve}, {bits} bit)"),
            format!(
                "Subject: {subject}; EC keys need at least {MIN_EC_BITS} bits, browsers reject smaller ones"
            ),
        )),
        ("EC", _, curve) if !curve.is_some_and(|curve| COMMON_CURVES.contains(&curve)) => {
            let title = match curve {
                Some(curve) => format!("{role} certificate uses the uncommon curve {curve}"),
                None => format!("{role} certificate uses an EC key without a named curve"),
            };
            Some(Finding::new(FindingId::CertUncommonCurve, Severity::Warn, title).with_detail(format!(
                "Subject: {subject}; most TLS clients only accept P-256, P-384 and P-521"
            )))
        }
        _ => None,
    }
}

fn weak_key(title: String, detail: String) -> Finding {
    Finding::new(FindingId::CertWeakKey, Severity::Crit, title).with_detail(detail)
}

fn check_signature(cert: &Certificate, role: &str) -> Option<Finding> {
    /// Signature algorithms with a broken hash, by the name `parse` gives them.
    static WEAK: LazyLock<Vec<(String, &'static str)>> = LazyLock::new(|| {
        let oids: [(Oid<'static>, &str); 7] = [
            (oid_registry::OID_PKCS1_SHA1WITHRSA, "SHA-1"),
            (oid_registry::OID_SHA1_WITH_RSA, "SHA-1"),
            (OID_SIG_ECDSA_WITH_SHA1, "SHA-1"),
            (oid_registry::OID_SIG_DSA_WITH_SHA1, "SHA-1"),
            (oid_registry::OID_PKCS1_MD5WITHRSAENC, "MD5"),
            (oid_registry::OID_MD5_WITH_RSA, "MD5"),
            (oid_registry::OID_PKCS1_MD2WITHRSAENC, "MD2"),
        ];
        oids.iter().map(|(oid, hash)| (oid_name(oid), *hash)).collect()
    });
    let algorithm = &cert.signature_algorithm;
    let (_, hash) = WEAK.iter().find(|(name, _)| name == algorithm)?;
    Some(
        Finding::new(
            FindingId::CertWeakSignature,
            Severity::Crit,
            format!("{role} certificate is signed with {hash} ({algorithm})"),
        )
        .with_detail(format!(
            "Subject: {}; {hash} signatures are vulnerable to collision attacks and rejected by browsers",
            cert.subject
        )),
    )
}

#[cfg(test)]
mod tests {
    use tls_check_model::{Certificate, ChainEntry, PublicKey, Severity};

    use super::*;
    use crate::parse;

    fn cert(subject: &str, issuer: &str) -> Certificate {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        let mut cert = parse(params.self_signed(&key).unwrap().der()).unwrap();
        cert.subject = subject.to_owned();
        cert.issuer = issuer.to_owned();
        cert.self_signed = subject == issuer;
        cert
    }

    fn leaf() -> Certificate {
        cert("CN=example.com", "CN=Example CA")
    }

    fn intermediate() -> Certificate {
        cert("CN=Example CA", "CN=Example Root")
    }

    fn root() -> Certificate {
        cert("CN=Example Root", "CN=Example Root")
    }

    fn key(algorithm: &str, bits: Option<u32>, curve: Option<&str>) -> PublicKey {
        PublicKey { algorithm: algorithm.to_owned(), bits, curve: curve.map(str::to_owned) }
    }

    fn with_key(mut cert: Certificate, key: PublicKey) -> Certificate {
        cert.public_key = key;
        cert
    }

    #[test]
    fn weak_key_sizes() {
        assert!(is_weak_key(&key("RSA", Some(1024), None)));
        assert!(is_weak_key(&key("RSASSA-PSS", Some(2047), None)));
        assert!(is_weak_key(&key("DSA", Some(1024), None)));
        assert!(is_weak_key(&key("EC", Some(224), Some("secp224r1"))));
        assert!(!is_weak_key(&key("RSA", Some(2048), None)));
        assert!(!is_weak_key(&key("EC", Some(256), Some("secp256k1"))));
        assert!(!is_weak_key(&key("RSA", None, None)));
        assert!(!is_weak_key(&key("Ed25519", Some(256), None)));
        assert!(!is_weak_key(&key("1.2.3.4", Some(512), None)));
    }

    fn with_signature(mut cert: Certificate, algorithm: &str) -> Certificate {
        cert.signature_algorithm = algorithm.to_owned();
        cert
    }

    fn chain(certificates: Vec<Certificate>) -> ParsedChain {
        ParsedChain {
            entries: certificates.into_iter().map(ChainEntry::Parsed).collect(),
            findings: Vec::new(),
        }
    }

    fn summary(findings: &[Finding]) -> Vec<(&str, Severity)> {
        findings.iter().map(|f| (f.id.as_str(), f.severity)).collect()
    }

    fn leaf_findings(cert: Certificate) -> Vec<Finding> {
        check_strength(&chain(vec![cert]))
    }

    #[test]
    fn strong_keys_and_signatures_have_no_findings() {
        let strong = [
            key("RSA", Some(2048), None),
            key("RSA", Some(4096), None),
            key("RSASSA-PSS", Some(3072), None),
            key("EC", Some(256), Some("secp256r1")),
            key("EC", Some(384), Some("secp384r1")),
            key("EC", Some(521), Some("secp521r1")),
            key("Ed25519", Some(256), None),
            key("Ed448", Some(456), None),
        ];
        for key in strong {
            assert_eq!(leaf_findings(with_key(leaf(), key.clone())), [], "{key}");
        }
        for signature in ["sha256WithRSAEncryption", "ecdsa-with-SHA384", "Ed25519", "rsassaPss"] {
            assert_eq!(leaf_findings(with_signature(leaf(), signature)), [], "{signature}");
        }
        assert_eq!(check_strength(&chain(vec![leaf(), intermediate(), root()])), []);
    }

    #[test]
    fn small_rsa_and_dsa_keys_are_critical() {
        for algorithm in ["RSA", "RSASSA-PSS", "DSA"] {
            let findings = leaf_findings(with_key(leaf(), key(algorithm, Some(2047), None)));
            assert_eq!(summary(&findings), [("cert.weak_key", Severity::Crit)], "{algorithm}");
        }
        let findings = leaf_findings(with_key(leaf(), key("RSA", Some(1024), None)));
        assert_eq!(findings[0].title, "Leaf certificate has a weak RSA key (1024 bit)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("Subject: CN=example.com; RSA keys need at least 2048 bits, browsers reject smaller ones")
        );
    }

    #[test]
    fn small_ec_keys_are_critical() {
        let findings = leaf_findings(with_key(leaf(), key("EC", Some(224), Some("secp224r1"))));
        assert_eq!(summary(&findings), [("cert.weak_key", Severity::Crit)]);
        assert_eq!(findings[0].title, "Leaf certificate has a weak EC key (secp224r1, 224 bit)");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("Subject: CN=example.com; EC keys need at least 256 bits, browsers reject smaller ones")
        );
    }

    #[test]
    fn uncommon_curves_warn() {
        for curve in ["secp256k1", "brainpoolP256r1", "1.2.3.4"] {
            let bits = (curve != "1.2.3.4").then_some(256);
            let findings = leaf_findings(with_key(leaf(), key("EC", bits, Some(curve))));
            assert_eq!(summary(&findings), [("cert.uncommon_curve", Severity::Warn)], "{curve}");
        }
        let findings = leaf_findings(with_key(leaf(), key("EC", Some(256), Some("secp256k1"))));
        assert_eq!(findings[0].title, "Leaf certificate uses the uncommon curve secp256k1");
        assert_eq!(
            findings[0].detail.as_deref(),
            Some("Subject: CN=example.com; most TLS clients only accept P-256, P-384 and P-521")
        );
        let explicit = leaf_findings(with_key(leaf(), key("EC", None, None)));
        assert_eq!(summary(&explicit), [("cert.uncommon_curve", Severity::Warn)]);
        assert_eq!(explicit[0].title, "Leaf certificate uses an EC key without a named curve");
    }

    #[test]
    fn unknown_key_sizes_are_not_judged() {
        assert_eq!(leaf_findings(with_key(leaf(), key("RSA", None, None))), []);
        assert_eq!(leaf_findings(with_key(leaf(), key("1.2.3.4", Some(512), None))), []);
    }

    #[test]
    fn weak_signature_hashes_are_critical() {
        let cases = [
            ("sha1WithRSAEncryption", "SHA-1"),
            ("ecdsa-with-SHA1", "SHA-1"),
            ("dsa-with-sha1", "SHA-1"),
            ("md5WithRSAEncryption", "MD5"),
            ("md5WithRSASignature", "MD5"),
            ("md2WithRSAEncryption", "MD2"),
        ];
        for (algorithm, hash) in cases {
            let findings = leaf_findings(with_signature(leaf(), algorithm));
            assert_eq!(summary(&findings), [("cert.weak_signature", Severity::Crit)], "{algorithm}");
            assert_eq!(findings[0].title, format!("Leaf certificate is signed with {hash} ({algorithm})"));
            assert_eq!(
                findings[0].detail.as_deref(),
                Some(
                    format!(
                        "Subject: CN=example.com; {hash} signatures are vulnerable to collision attacks \
                         and rejected by browsers"
                    )
                    .as_str()
                )
            );
        }
    }

    #[test]
    fn signature_names_are_derived_from_the_oids() {
        // The names compared against are the ones `parse` produces.
        let sha1 = x509_parser::oid_registry::OID_PKCS1_SHA1WITHRSA;
        assert_eq!(crate::parse::oid_name(&sha1), "sha1WithRSAEncryption");
        let ecdsa_sha1 = x509_parser::der_parser::oid::Oid::from(&[1, 2, 840, 10045, 4, 1]).unwrap();
        assert_eq!(crate::parse::oid_name(&ecdsa_sha1), "ecdsa-with-SHA1");
        assert_eq!(
            crate::parse::oid_name(&x509_parser::oid_registry::OID_SIG_DSA_WITH_SHA1),
            "dsa-with-sha1"
        );
    }

    #[test]
    fn intermediates_are_judged_and_named() {
        let weak =
            with_signature(with_key(intermediate(), key("RSA", Some(1024), None)), "sha1WithRSAEncryption");
        let findings = check_strength(&chain(vec![leaf(), weak]));
        assert_eq!(
            summary(&findings),
            [("cert.weak_key", Severity::Crit), ("cert.weak_signature", Severity::Crit)]
        );
        assert_eq!(findings[0].title, "Intermediate certificate has a weak RSA key (1024 bit)");
        assert_eq!(
            findings[1].title,
            "Intermediate certificate is signed with SHA-1 (sha1WithRSAEncryption)"
        );
        assert!(findings[1].detail.as_deref().unwrap().starts_with("Subject: CN=Example CA;"));
    }

    #[test]
    fn sent_roots_are_ignored() {
        let weak_root =
            with_signature(with_key(root(), key("RSA", Some(1024), None)), "sha1WithRSAEncryption");
        assert_eq!(check_strength(&chain(vec![leaf(), intermediate(), weak_root])), []);
    }

    #[test]
    fn self_signed_leaf_key_is_judged_but_not_its_signature() {
        let weak = with_signature(
            with_key(cert("CN=example.com", "CN=example.com"), key("RSA", Some(1024), None)),
            "sha1WithRSAEncryption",
        );
        assert_eq!(summary(&leaf_findings(weak)), [("cert.weak_key", Severity::Crit)]);
    }

    #[test]
    fn first_certificate_is_no_leaf_if_the_leaf_was_unparseable() {
        let mut parsed = chain(vec![with_key(intermediate(), key("RSA", Some(1024), None))]);
        parsed.entries.insert(0, crate::parse::unparseable());
        assert_eq!(
            check_strength(&parsed)[0].title,
            "Intermediate certificate has a weak RSA key (1024 bit)"
        );
    }
}

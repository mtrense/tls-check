//! Finding for a handshake signature that does not verify against the leaf certificate's key.
//!
//! Cross-cutting: the check result comes from the handshake (`net`), whether it is explained by a weak key
//! from the certificate analysis (`cert`).

use rustls::{CertificateError, Error};
use tls_check_cert::{ParsedChain, is_weak_key};
use tls_check_model::{Finding, FindingId, Severity};
use tls_check_net::SignatureCheck;

/// `tls.bad_signature` (`CRIT`) if the server's handshake signature (TLS 1.3 `CertificateVerify` / TLS 1.2
/// `ServerKeyExchange`) did not verify against the leaf's key.
///
/// Nothing is reported if the leaf could not be parsed (`cert.unparseable` covers it) or its key is too weak
/// to be verified at all (`cert.weak_key` covers it: the verifier rejects e.g. RSA < 2048 bit with the same
/// error as a wrong signature, so a valid signature by a weak key cannot be told apart).
pub(crate) fn check(signature: &SignatureCheck, chain: &ParsedChain) -> Option<Finding> {
    let SignatureCheck::Failed(error) = signature else { return None };
    let leaf = chain.leaf()?;
    if is_weak_key(&leaf.public_key) {
        return None;
    }
    let key = &leaf.public_key;
    let (title, detail) = match error {
        Error::InvalidCertificate(CertificateError::BadSignature) => (
            "Handshake signature does not verify against the leaf certificate's key",
            format!(
                "The server signed the handshake with a key that does not match the leaf's {key} key, probably \
                 a private key that does not belong to the certificate; clients abort the handshake"
            ),
        ),
        #[expect(deprecated, reason = "older rustls/webpki versions still report the context-free variant")]
        Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. }
            | CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            | CertificateError::UnsupportedSignatureAlgorithm,
        ) => (
            "Handshake signature cannot be verified with the leaf certificate's key",
            format!(
                "The signature scheme the server used is not supported for the leaf's {key} key (wrong key \
                 type or curve, or a key clients do not support); clients abort the handshake"
            ),
        ),
        other => ("Handshake signature check failed", format!("Leaf key {key}: {other}")),
    };
    Some(Finding::new(FindingId::TlsBadSignature, Severity::Crit, title).with_detail(detail))
}

#[cfg(test)]
mod tests {
    use rustls::{PeerMisbehaved, pki_types::CertificateDer};
    use tls_check_testkit as testkit;

    use super::*;

    fn chain(identity: &testkit::Identity) -> ParsedChain {
        tls_check_cert::parse_chain(&identity.chain)
    }

    fn failed(error: impl Into<Error>) -> SignatureCheck {
        SignatureCheck::Failed(error.into())
    }

    #[test]
    fn verified_or_absent_signature_is_fine() {
        let chain = chain(&testkit::self_signed(&["example.com"]));
        assert_eq!(check(&SignatureCheck::Verified, &chain), None);
        assert_eq!(check(&SignatureCheck::NotPresent, &chain), None);
    }

    #[test]
    fn bad_signature_is_critical() {
        let chain = chain(&testkit::self_signed(&["example.com"]));

        let finding = check(&failed(CertificateError::BadSignature), &chain).unwrap();

        assert_eq!(finding.id, "tls.bad_signature");
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Handshake signature does not verify against the leaf certificate's key");
        let detail = finding.detail.unwrap();
        assert!(detail.contains("leaf's EC secp256r1 (256 bit) key"), "{detail}");
        assert!(detail.contains("does not belong to the certificate"), "{detail}");
    }

    #[test]
    fn scheme_unusable_with_the_key_is_critical() {
        let chain = chain(&testkit::self_signed(&["example.com"]));
        let error = CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
            signature_algorithm_id: Vec::new(),
            public_key_algorithm_id: Vec::new(),
        };

        let finding = check(&failed(error), &chain).unwrap();

        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Handshake signature cannot be verified with the leaf certificate's key");
        assert!(finding.detail.unwrap().contains("not supported for the leaf's EC secp256r1 (256 bit) key"));
    }

    #[test]
    fn other_errors_carry_the_rustls_message() {
        let chain = chain(&testkit::self_signed(&["example.com"]));

        let finding =
            check(&failed(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme), &chain).unwrap();

        assert_eq!(finding.title, "Handshake signature check failed");
        let detail = finding.detail.unwrap();
        assert!(detail.starts_with("Leaf key EC secp256r1 (256 bit): peer misbehaved"), "{detail}");
    }

    #[test]
    fn weak_leaf_key_is_left_to_the_key_rule() {
        let chain = chain(&testkit::small_rsa_key(&["example.com"]));
        assert_eq!(check(&failed(CertificateError::BadSignature), &chain), None);
    }

    #[test]
    fn unparseable_leaf_is_left_to_the_parse_rule() {
        let mut identity = testkit::with_intermediate(&["example.com"]);
        identity.chain[0] = CertificateDer::from(b"junk".to_vec());
        assert_eq!(check(&failed(CertificateError::BadEncoding), &chain(&identity)), None);
    }
}

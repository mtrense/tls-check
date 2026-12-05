//! DANE (RFC 6698, RFC 7671): matching a presented chain against TLSA records.

use aws_lc_rs::digest;
use rustls_pki_types::CertificateDer;
use tls_check_model::TlsaRecord;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::ocsp::signed_by;

/// Longest chain walked from the leaf to a trust anchor.
const MAX_DEPTH: usize = 8;

/// Whether DANE clients can use `record` (RFC 7671 §4.1): a known certificate usage (0–3), selector (0, 1) and
/// matching type (0–2), and association data of the right length (32 bytes for SHA-256, 64 for SHA-512,
/// non-empty for exact matches). Clients ignore unusable records.
pub fn tlsa_usable(record: &TlsaRecord) -> bool {
    tlsa_data(record).is_some()
}

/// Whether `record` matches `chain` (DER, leaf first, as sent):
///
/// - DANE-EE (3): the leaf matches; PKIX validation and the name check do not apply (RFC 7671 §5.1).
/// - PKIX-EE (1): the leaf matches and `pkix_valid` (the chain validated against a trust store).
/// - DANE-TA (2): a certificate the leaf chains up to (verified signatures, via the certificates sent) matches;
///   with a full certificate as data (selector 0, matching type 0), it may be the record's own certificate
///   instead of one sent (RFC 7671 §5.2.2).
/// - PKIX-TA (0): as DANE-TA, and `pkix_valid`.
///
/// An unusable record (see [`tlsa_usable`]) matches nothing.
pub fn tlsa_matches(record: &TlsaRecord, chain: &[CertificateDer<'_>], pkix_valid: bool) -> bool {
    let Some(data) = tlsa_data(record) else {
        return false;
    };
    let Some((leaf, rest)) = chain.split_first() else {
        return false;
    };
    let selects = |cert: &[u8]| selected(record, cert).is_some_and(|content| content == data);
    match record.usage {
        3 => selects(leaf),
        1 => pkix_valid && selects(leaf),
        usage => {
            if usage == 0 && !pkix_valid {
                return false;
            }
            let mut pool: Vec<&[u8]> = rest.iter().map(AsRef::as_ref).collect();
            if record.selector == 0 && record.matching_type == 0 {
                pool.push(&data);
            }
            pool.iter().any(|ta| selects(ta) && chains_to(leaf, &pool, ta))
        }
    }
}

/// The record's association data, `None` if the record is unusable.
fn tlsa_data(record: &TlsaRecord) -> Option<Vec<u8>> {
    if record.usage > 3 || record.selector > 1 {
        return None;
    }
    let data = hex(&record.data)?;
    let length_ok = match record.matching_type {
        0 => !data.is_empty(),
        1 => data.len() == 32,
        2 => data.len() == 64,
        _ => false,
    };
    length_ok.then_some(data)
}

/// The selected content of `cert` (full certificate or SPKI), hashed per the matching type.
fn selected(record: &TlsaRecord, cert: &[u8]) -> Option<Vec<u8>> {
    let content = match record.selector {
        0 => cert.to_vec(),
        _ => X509Certificate::from_der(cert).ok()?.1.public_key().raw.to_vec(),
    };
    Some(match record.matching_type {
        1 => digest::digest(&digest::SHA256, &content).as_ref().to_vec(),
        2 => digest::digest(&digest::SHA512, &content).as_ref().to_vec(),
        _ => content,
    })
}

/// Whether `leaf` chains up to `anchor`: following issuers among `pool` (subject = issuer name, signature
/// verified) until a certificate signed by `anchor` is reached.
fn chains_to(leaf: &[u8], pool: &[&[u8]], anchor: &[u8]) -> bool {
    let issued_by = |cert: &[u8], issuer: &[u8]| {
        let names = X509Certificate::from_der(cert)
            .ok()
            .zip(X509Certificate::from_der(issuer).ok())
            .is_some_and(|((_, c), (_, i))| c.issuer().as_raw() == i.subject().as_raw());
        names && signed_by(cert, issuer)
    };
    let mut current = leaf;
    for _ in 0..MAX_DEPTH {
        if issued_by(current, anchor) {
            return true;
        }
        match pool.iter().find(|candidate| **candidate != current && issued_by(current, candidate)) {
            Some(next) => current = next,
            None => return false,
        }
    }
    false
}

/// Decodes hex (either case, no separators); `None` if malformed.
fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use tls_check_testkit::Pki;

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn spki(cert: &[u8]) -> Vec<u8> {
        X509Certificate::from_der(cert).unwrap().1.public_key().raw.to_vec()
    }

    /// A record of `usage` with selector/matching type over `cert`.
    fn tlsa(usage: u8, selector: u8, matching_type: u8, cert: &[u8]) -> TlsaRecord {
        let content = if selector == 0 { cert.to_vec() } else { spki(cert) };
        let data = match matching_type {
            1 => digest::digest(&digest::SHA256, &content).as_ref().to_vec(),
            2 => digest::digest(&digest::SHA512, &content).as_ref().to_vec(),
            _ => content,
        };
        TlsaRecord { usage, selector, matching_type, data: to_hex(&data) }
    }

    fn chain(pki: &Pki) -> Vec<CertificateDer<'static>> {
        vec![pki.leaf.clone(), pki.intermediate.clone()]
    }

    #[test]
    fn dane_ee_matches_the_leaf_with_every_selector_and_matching_type() {
        let pki = Pki::new(&["example.com"]);
        for selector in 0..=1 {
            for matching_type in 0..=2 {
                let leaf = tlsa(3, selector, matching_type, &pki.leaf);
                assert!(tlsa_usable(&leaf), "{leaf}");
                assert!(tlsa_matches(&leaf, &chain(&pki), false), "{leaf}");
                let other = Pki::new(&["example.com"]);
                assert!(!tlsa_matches(&leaf, &chain(&other), false), "{leaf}");
            }
        }
    }

    #[test]
    fn dane_ee_does_not_match_another_certificate_of_the_chain() {
        let pki = Pki::new(&["example.com"]);
        assert!(!tlsa_matches(&tlsa(3, 1, 1, &pki.intermediate), &chain(&pki), true));
    }

    #[test]
    fn hex_data_is_case_insensitive() {
        let pki = Pki::new(&["example.com"]);
        let mut upper = tlsa(3, 1, 1, &pki.leaf);
        upper.data = upper.data.to_uppercase();
        assert!(tlsa_matches(&upper, &chain(&pki), false));
    }

    #[test]
    fn pkix_ee_needs_a_valid_pkix_chain() {
        let pki = Pki::new(&["example.com"]);
        let record = tlsa(1, 1, 1, &pki.leaf);
        assert!(tlsa_matches(&record, &chain(&pki), true));
        assert!(!tlsa_matches(&record, &chain(&pki), false));
    }

    #[test]
    fn dane_ta_matches_a_certificate_the_leaf_chains_up_to() {
        let pki = Pki::new(&["example.com"]);
        let record = tlsa(2, 1, 1, &pki.intermediate);
        assert!(tlsa_matches(&record, &chain(&pki), false));
        // The root signs the intermediate, which signs the leaf: two levels up.
        let root = tlsa(2, 0, 1, &pki.root);
        let full = vec![pki.leaf.clone(), pki.intermediate.clone(), pki.root.clone()];
        assert!(tlsa_matches(&root, &full, false));
        // Not sent: a digest of the root cannot be matched.
        assert!(!tlsa_matches(&root, &chain(&pki), false));
    }

    #[test]
    fn dane_ta_does_not_match_the_leaf_itself_or_an_unrelated_ca() {
        let pki = Pki::new(&["example.com"]);
        assert!(!tlsa_matches(&tlsa(2, 1, 1, &pki.leaf), &chain(&pki), false));
        // An unrelated intermediate sent along does not sign the leaf.
        let other = Pki::new(&["example.com"]);
        let sent = vec![pki.leaf.clone(), other.intermediate.clone()];
        assert!(!tlsa_matches(&tlsa(2, 1, 1, &other.intermediate), &sent, false));
    }

    #[test]
    fn dane_ta_with_a_full_certificate_need_not_be_sent() {
        let pki = Pki::new(&["example.com"]);
        let root = tlsa(2, 0, 0, &pki.root);
        assert!(tlsa_matches(&root, &chain(&pki), false));
        let intermediate = tlsa(2, 0, 0, &pki.intermediate);
        assert!(tlsa_matches(&intermediate, std::slice::from_ref(&pki.leaf), false));
    }

    #[test]
    fn pkix_ta_needs_a_valid_pkix_chain() {
        let pki = Pki::new(&["example.com"]);
        let record = tlsa(0, 1, 2, &pki.intermediate);
        assert!(tlsa_matches(&record, &chain(&pki), true));
        assert!(!tlsa_matches(&record, &chain(&pki), false));
    }

    #[test]
    fn unusable_records_match_nothing() {
        let pki = Pki::new(&["example.com"]);
        let good = tlsa(3, 1, 1, &pki.leaf);
        let unusable = [
            TlsaRecord { usage: 4, ..good.clone() },
            TlsaRecord { selector: 2, ..good.clone() },
            TlsaRecord { matching_type: 3, ..good.clone() },
            TlsaRecord { matching_type: 2, ..good.clone() },
            TlsaRecord { data: good.data[2..].to_owned(), ..good.clone() },
            TlsaRecord { data: format!("{}0", good.data), ..good.clone() },
            TlsaRecord { data: format!("zz{}", &good.data[2..]), ..good.clone() },
            TlsaRecord { matching_type: 0, data: String::new(), ..good.clone() },
        ];
        for record in unusable {
            assert!(!tlsa_usable(&record), "{record}");
            assert!(!tlsa_matches(&record, &chain(&pki), true), "{record}");
        }
        assert!(!tlsa_matches(&good, &[], true));
    }
}

//! Signature schemes (`signature_algorithms`, RFC 8446 §4.2.3; TLS 1.2 hash/signature pairs, RFC 5246
//! §7.4.1.4.1).

use std::fmt;

/// A signature scheme: an entry of the IANA "TLS `SignatureScheme`" registry, or one of the TLS 1.2
/// hash/signature pairs that registry only reserves (`registered == false`, e.g. `dsa_sha256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureScheme {
    pub id: u16,
    /// IANA name, e.g. `ecdsa_secp256r1_sha256`; TLS 1.2 pairs named alike (`rsa_pkcs1_md5`, `dsa_sha1`).
    pub name: &'static str,
    /// Assigned in the IANA "TLS `SignatureScheme`" registry.
    pub registered: bool,
}

impl SignatureScheme {
    /// The scheme with this code point.
    pub fn from_id(id: u16) -> Option<&'static SignatureScheme> {
        SIGNATURE_SCHEMES.binary_search_by_key(&id, |s| s.id).ok().map(|i| &SIGNATURE_SCHEMES[i])
    }

    /// All schemes, ordered by code point.
    pub fn all() -> &'static [SignatureScheme] {
        SIGNATURE_SCHEMES
    }

    /// The hash if it is too weak for handshake signatures (collisions feasible or near: MD5, SHA-1,
    /// SHA-224); `None` otherwise. Only the TLS 1.2 hash/signature pairs (`0x01xx`–`0x03xx`) use them.
    pub fn weak_hash(&self) -> Option<&'static str> {
        let [hash, signature] = self.id.to_be_bytes();
        if !(1..=3).contains(&signature) {
            return None;
        }
        match hash {
            1 => Some("MD5"),
            2 => Some("SHA-1"),
            3 => Some("SHA-224"),
            _ => None,
        }
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

const fn iana(id: u16, name: &'static str) -> SignatureScheme {
    SignatureScheme { id, name, registered: true }
}

const fn pair(id: u16, name: &'static str) -> SignatureScheme {
    SignatureScheme { id, name, registered: false }
}

// IANA "TLS SignatureScheme" (tls-signaturescheme.csv, retrieved 2026-12-05), plus the TLS 1.2 pairs of the
// hashes md5 (1) … sha512 (6) with rsa (1), dsa (2), ecdsa (3) that are reserved there.
#[rustfmt::skip]
static SIGNATURE_SCHEMES: &[SignatureScheme] = &[
    pair(0x0101, "rsa_pkcs1_md5"),
    pair(0x0102, "dsa_md5"),
    pair(0x0103, "ecdsa_md5"),
    iana(0x0201, "rsa_pkcs1_sha1"),
    pair(0x0202, "dsa_sha1"),
    iana(0x0203, "ecdsa_sha1"),
    pair(0x0301, "rsa_pkcs1_sha224"),
    pair(0x0302, "dsa_sha224"),
    pair(0x0303, "ecdsa_sha224"),
    iana(0x0401, "rsa_pkcs1_sha256"),
    pair(0x0402, "dsa_sha256"),
    iana(0x0403, "ecdsa_secp256r1_sha256"),
    iana(0x0420, "rsa_pkcs1_sha256_legacy"),
    iana(0x0501, "rsa_pkcs1_sha384"),
    pair(0x0502, "dsa_sha384"),
    iana(0x0503, "ecdsa_secp384r1_sha384"),
    iana(0x0520, "rsa_pkcs1_sha384_legacy"),
    iana(0x0601, "rsa_pkcs1_sha512"),
    pair(0x0602, "dsa_sha512"),
    iana(0x0603, "ecdsa_secp521r1_sha512"),
    iana(0x0620, "rsa_pkcs1_sha512_legacy"),
    iana(0x0704, "eccsi_sha256"),
    iana(0x0705, "iso_ibs1"),
    iana(0x0706, "iso_ibs2"),
    iana(0x0707, "iso_chinese_ibs"),
    iana(0x0708, "sm2sig_sm3"),
    iana(0x0709, "gostr34102012_256a"),
    iana(0x070a, "gostr34102012_256b"),
    iana(0x070b, "gostr34102012_256c"),
    iana(0x070c, "gostr34102012_256d"),
    iana(0x070d, "gostr34102012_512a"),
    iana(0x070e, "gostr34102012_512b"),
    iana(0x070f, "gostr34102012_512c"),
    iana(0x0710, "bign-with-hbelt"),
    iana(0x0711, "bign-with-bash384"),
    iana(0x0712, "bign-with-bash512"),
    iana(0x0804, "rsa_pss_rsae_sha256"),
    iana(0x0805, "rsa_pss_rsae_sha384"),
    iana(0x0806, "rsa_pss_rsae_sha512"),
    iana(0x0807, "ed25519"),
    iana(0x0808, "ed448"),
    iana(0x0809, "rsa_pss_pss_sha256"),
    iana(0x080a, "rsa_pss_pss_sha384"),
    iana(0x080b, "rsa_pss_pss_sha512"),
    iana(0x081a, "ecdsa_brainpoolP256r1tls13_sha256"),
    iana(0x081b, "ecdsa_brainpoolP384r1tls13_sha384"),
    iana(0x081c, "ecdsa_brainpoolP512r1tls13_sha512"),
    iana(0x0904, "mldsa44"),
    iana(0x0905, "mldsa65"),
    iana(0x0906, "mldsa87"),
    iana(0x0911, "slhdsa_sha2_128s"),
    iana(0x0912, "slhdsa_sha2_128f"),
    iana(0x0913, "slhdsa_sha2_192s"),
    iana(0x0914, "slhdsa_sha2_192f"),
    iana(0x0915, "slhdsa_sha2_256s"),
    iana(0x0916, "slhdsa_sha2_256f"),
    iana(0x0917, "slhdsa_shake_128s"),
    iana(0x0918, "slhdsa_shake_128f"),
    iana(0x0919, "slhdsa_shake_192s"),
    iana(0x091a, "slhdsa_shake_192f"),
    iana(0x091b, "slhdsa_shake_256s"),
    iana(0x091c, "slhdsa_shake_256f"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_by_code_point() {
        let s = SignatureScheme::from_id(0x0804).unwrap();
        assert_eq!((s.name, s.registered), ("rsa_pss_rsae_sha256", true));
        assert_eq!(s.to_string(), "rsa_pss_rsae_sha256");
        assert_eq!(SignatureScheme::from_id(0x0403).unwrap().name, "ecdsa_secp256r1_sha256");
        assert_eq!(SignatureScheme::from_id(0x0807).unwrap().name, "ed25519");
        let dsa = SignatureScheme::from_id(0x0402).unwrap();
        assert_eq!((dsa.name, dsa.registered), ("dsa_sha256", false));
        assert_eq!(SignatureScheme::from_id(0x0840), None);
        assert_eq!(SignatureScheme::from_id(0x0104), None);
    }

    #[test]
    fn registry_is_sorted_and_complete() {
        let all = SignatureScheme::all();
        assert!(all.windows(2).all(|w| w[0].id < w[1].id));
        // IANA, retrieved 2026-12-05: 52 assigned values; plus 10 TLS 1.2 pairs.
        assert_eq!(all.iter().filter(|s| s.registered).count(), 52);
        assert_eq!(all.len(), 62);
        for s in all {
            assert_eq!(SignatureScheme::from_id(s.id), Some(s));
        }
    }

    #[test]
    fn tls12_pairs_are_hash_and_signature_bytes() {
        for s in SignatureScheme::all().iter().filter(|s| !s.registered) {
            let [hash, signature] = s.id.to_be_bytes();
            assert!((1..=6).contains(&hash) && (1..=3).contains(&signature), "{s:?}");
        }
    }

    #[test]
    fn weak_hashes_are_md5_sha1_and_sha224() {
        let weak: Vec<_> =
            SignatureScheme::all().iter().filter_map(|s| s.weak_hash().map(|h| (s.name, h))).collect();
        assert_eq!(
            weak,
            [
                ("rsa_pkcs1_md5", "MD5"),
                ("dsa_md5", "MD5"),
                ("ecdsa_md5", "MD5"),
                ("rsa_pkcs1_sha1", "SHA-1"),
                ("dsa_sha1", "SHA-1"),
                ("ecdsa_sha1", "SHA-1"),
                ("rsa_pkcs1_sha224", "SHA-224"),
                ("dsa_sha224", "SHA-224"),
                ("ecdsa_sha224", "SHA-224"),
            ]
        );
    }
}

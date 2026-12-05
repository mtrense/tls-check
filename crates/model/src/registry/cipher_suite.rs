//! Cipher suites: IANA code point, name and the algorithms the name stands for.

use std::fmt;

use super::cipher_suites::CIPHER_SUITES;

/// A registered cipher suite with the algorithms derived from its IANA name.
///
/// TLS 1.3 suites (and the TLS 1.3 GOST/SM/AEGIS/ASCON suites) name only the record protection; their key
/// exchange and authentication are negotiated separately ([`KeyExchange::Tls13`], [`Authentication::Tls13`]).
/// The signalling values `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` and `TLS_FALLBACK_SCSV` are listed too
/// ([`KeyExchange::Scsv`], see [`CipherSuite::is_signalling`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CipherSuite {
    pub id: u16,
    /// IANA name, e.g. `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    pub name: &'static str,
    pub kx: KeyExchange,
    pub auth: Authentication,
    pub enc: Encryption,
    pub mac: Mac,
    /// Export-grade suite (`*_EXPORT_*`): weakened key exchange and/or encryption.
    pub export: bool,
}

/// Key exchange of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyExchange {
    /// `TLS_NULL_WITH_NULL_NULL`.
    Null,
    /// RSA key transport.
    Rsa,
    /// Static Diffie-Hellman (`DH_DSS`, `DH_RSA`).
    Dh,
    /// Ephemeral Diffie-Hellman, including anonymous `DH_anon`.
    Dhe,
    /// Static elliptic-curve Diffie-Hellman (`ECDH_ECDSA`, `ECDH_RSA`).
    Ecdh,
    /// Ephemeral elliptic-curve Diffie-Hellman, including anonymous `ECDH_anon`.
    Ecdhe,
    Psk,
    DhePsk,
    EcdhePsk,
    RsaPsk,
    Srp,
    Krb5,
    /// `ECCPWD` (RFC 8492).
    EcCpwd,
    /// `GOSTR341112_256` (RFC 9189).
    Gost,
    /// Negotiated separately (TLS 1.3 `supported_groups`/`key_share`).
    Tls13,
    /// Signalling cipher suite value, not a real suite.
    Scsv,
}

/// Server authentication of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authentication {
    /// None at all (`TLS_NULL_WITH_NULL_NULL`, signalling values).
    Null,
    /// Anonymous key exchange (`DH_anon`, `ECDH_anon`): no server authentication.
    Anonymous,
    Rsa,
    Dss,
    Ecdsa,
    Psk,
    Srp,
    Krb5,
    EcCpwd,
    Gost,
    /// By the certificate and `signature_algorithms` (TLS 1.3).
    Tls13,
}

/// Bulk encryption of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(non_camel_case_types)]
pub enum Encryption {
    Null,
    Rc4_40,
    Rc4_128,
    Rc2Cbc40,
    DesCbc40,
    DesCbc,
    TripleDesEdeCbc,
    IdeaCbc,
    SeedCbc,
    Aes128Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes256Gcm,
    Aes128Ccm,
    Aes256Ccm,
    Aes128Ccm8,
    Aes256Ccm8,
    Camellia128Cbc,
    Camellia256Cbc,
    Camellia128Gcm,
    Camellia256Gcm,
    Aria128Cbc,
    Aria256Cbc,
    Aria128Gcm,
    Aria256Gcm,
    ChaCha20Poly1305,
    Gost28147Cnt,
    KuznyechikCtr,
    MagmaCtr,
    KuznyechikMgmL,
    KuznyechikMgmS,
    MagmaMgmL,
    MagmaMgmS,
    Aegis256,
    Aegis128L,
    AsconAead128,
    Sm4Gcm,
    Sm4Ccm,
    BeltChe256,
    BashPrgAe256,
}

/// Mode of operation of an [`Encryption`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherMode {
    Null,
    Stream,
    Cbc,
    Ctr,
    Aead,
}

/// Record integrity of a cipher suite: the HMAC hash, or [`Mac::Aead`] when the encryption authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mac {
    Null,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Gost28147Imit,
    Omac,
    Aead,
}

/// A reason a cipher suite is weak or insecure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weakness {
    /// No encryption (`NULL`, integrity-only TLS 1.3 suites).
    NullEncryption,
    /// No server authentication (`anon`, `TLS_NULL_WITH_NULL_NULL`).
    Anonymous,
    /// Export-grade (FREAK, Logjam).
    Export,
    Rc4,
    /// Single DES (56 or 40 bit keys).
    Des,
    /// 64-bit block cipher: 3DES, IDEA, RC2, GOST 28147/Magma (SWEET32).
    Block64,
    /// Static key exchange: a leaked server key decrypts recorded traffic.
    NoForwardSecrecy,
}

/// Classification of a cipher suite by its worst [`Weakness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CipherStrength {
    Secure,
    /// 64-bit block cipher or no forward secrecy (`WARN` in the README).
    Weak,
    /// NULL, anonymous, export, RC4 or DES (`CRIT` in the README).
    Insecure,
}

impl CipherSuite {
    pub(super) const fn new(
        id: u16,
        name: &'static str,
        kx: KeyExchange,
        auth: Authentication,
        enc: Encryption,
        mac: Mac,
        export: bool,
    ) -> Self {
        CipherSuite { id, name, kx, auth, enc, mac, export }
    }

    /// The registered suite with this code point.
    pub fn from_id(id: u16) -> Option<&'static CipherSuite> {
        CIPHER_SUITES.binary_search_by_key(&id, |s| s.id).ok().map(|i| &CIPHER_SUITES[i])
    }

    /// All registered suites, ordered by code point.
    pub fn all() -> &'static [CipherSuite] {
        CIPHER_SUITES
    }

    /// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` or `TLS_FALLBACK_SCSV`.
    pub fn is_signalling(&self) -> bool {
        self.kx == KeyExchange::Scsv
    }

    /// A TLS 1.3 suite (usable only with TLS 1.3, and the only ones TLS 1.3 accepts).
    pub fn is_tls13(&self) -> bool {
        self.kx == KeyExchange::Tls13
    }

    pub fn forward_secrecy(&self) -> bool {
        self.kx.forward_secrecy()
    }

    /// What makes the suite weak or insecure, in [`Weakness`] order; empty for strong suites and signalling
    /// values.
    pub fn weaknesses(&self) -> Vec<Weakness> {
        use Encryption as E;
        if self.is_signalling() {
            return Vec::new();
        }
        let des = matches!(self.enc, E::DesCbc | E::DesCbc40);
        [
            (Weakness::NullEncryption, self.enc == E::Null),
            (Weakness::Anonymous, matches!(self.auth, Authentication::Null | Authentication::Anonymous)),
            (Weakness::Export, self.export),
            (Weakness::Rc4, matches!(self.enc, E::Rc4_40 | E::Rc4_128)),
            (Weakness::Des, des),
            // DES is reported as such; its 64-bit block is the lesser problem.
            (Weakness::Block64, !des && self.enc.block_bits() == Some(64)),
            (Weakness::NoForwardSecrecy, self.kx != KeyExchange::Null && !self.forward_secrecy()),
        ]
        .into_iter()
        .filter_map(|(weakness, applies)| applies.then_some(weakness))
        .collect()
    }

    /// [`CipherStrength::Secure`] for signalling values.
    pub fn strength(&self) -> CipherStrength {
        self.weaknesses().into_iter().map(Weakness::strength).max().unwrap_or(CipherStrength::Secure)
    }
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl KeyExchange {
    /// Ephemeral key exchange (anonymous variants included).
    pub fn forward_secrecy(self) -> bool {
        use KeyExchange as K;
        match self {
            K::Dhe | K::Ecdhe | K::DhePsk | K::EcdhePsk | K::Srp | K::EcCpwd | K::Tls13 => true,
            K::Null | K::Rsa | K::Dh | K::Ecdh | K::Psk | K::RsaPsk | K::Krb5 | K::Gost | K::Scsv => false,
        }
    }
}

impl Encryption {
    /// Nominal key size (3DES: 168).
    pub fn key_bits(self) -> u16 {
        use Encryption as E;
        match self {
            E::Null => 0,
            E::Rc4_40 | E::Rc2Cbc40 | E::DesCbc40 => 40,
            E::DesCbc => 56,
            E::TripleDesEdeCbc => 168,
            E::Rc4_128
            | E::IdeaCbc
            | E::SeedCbc
            | E::Aes128Cbc
            | E::Aes128Gcm
            | E::Aes128Ccm
            | E::Aes128Ccm8
            | E::Camellia128Cbc
            | E::Camellia128Gcm
            | E::Aria128Cbc
            | E::Aria128Gcm
            | E::Aegis128L
            | E::AsconAead128
            | E::Sm4Gcm
            | E::Sm4Ccm => 128,
            E::Aes256Cbc
            | E::Aes256Gcm
            | E::Aes256Ccm
            | E::Aes256Ccm8
            | E::Camellia256Cbc
            | E::Camellia256Gcm
            | E::Aria256Cbc
            | E::Aria256Gcm
            | E::ChaCha20Poly1305
            | E::Gost28147Cnt
            | E::KuznyechikCtr
            | E::MagmaCtr
            | E::KuznyechikMgmL
            | E::KuznyechikMgmS
            | E::MagmaMgmL
            | E::MagmaMgmS
            | E::Aegis256
            | E::BeltChe256
            | E::BashPrgAe256 => 256,
        }
    }

    /// Block size of the underlying block cipher; `None` for `NULL` and stream ciphers.
    pub fn block_bits(self) -> Option<u16> {
        use Encryption as E;
        match self {
            E::Null
            | E::Rc4_40
            | E::Rc4_128
            | E::ChaCha20Poly1305
            | E::Aegis256
            | E::Aegis128L
            | E::AsconAead128
            | E::BashPrgAe256 => None,
            E::Rc2Cbc40
            | E::DesCbc40
            | E::DesCbc
            | E::TripleDesEdeCbc
            | E::IdeaCbc
            | E::Gost28147Cnt
            | E::MagmaCtr
            | E::MagmaMgmL
            | E::MagmaMgmS => Some(64),
            E::SeedCbc
            | E::Aes128Cbc
            | E::Aes256Cbc
            | E::Aes128Gcm
            | E::Aes256Gcm
            | E::Aes128Ccm
            | E::Aes256Ccm
            | E::Aes128Ccm8
            | E::Aes256Ccm8
            | E::Camellia128Cbc
            | E::Camellia256Cbc
            | E::Camellia128Gcm
            | E::Camellia256Gcm
            | E::Aria128Cbc
            | E::Aria256Cbc
            | E::Aria128Gcm
            | E::Aria256Gcm
            | E::KuznyechikCtr
            | E::KuznyechikMgmL
            | E::KuznyechikMgmS
            | E::Sm4Gcm
            | E::Sm4Ccm
            | E::BeltChe256 => Some(128),
        }
    }

    pub fn mode(self) -> CipherMode {
        use Encryption as E;
        match self {
            E::Null => CipherMode::Null,
            E::Rc4_40 | E::Rc4_128 => CipherMode::Stream,
            E::Rc2Cbc40
            | E::DesCbc40
            | E::DesCbc
            | E::TripleDesEdeCbc
            | E::IdeaCbc
            | E::SeedCbc
            | E::Aes128Cbc
            | E::Aes256Cbc
            | E::Camellia128Cbc
            | E::Camellia256Cbc
            | E::Aria128Cbc
            | E::Aria256Cbc => CipherMode::Cbc,
            E::Gost28147Cnt | E::KuznyechikCtr | E::MagmaCtr => CipherMode::Ctr,
            E::Aes128Gcm
            | E::Aes256Gcm
            | E::Aes128Ccm
            | E::Aes256Ccm
            | E::Aes128Ccm8
            | E::Aes256Ccm8
            | E::Camellia128Gcm
            | E::Camellia256Gcm
            | E::Aria128Gcm
            | E::Aria256Gcm
            | E::ChaCha20Poly1305
            | E::KuznyechikMgmL
            | E::KuznyechikMgmS
            | E::MagmaMgmL
            | E::MagmaMgmS
            | E::Aegis256
            | E::Aegis128L
            | E::AsconAead128
            | E::Sm4Gcm
            | E::Sm4Ccm
            | E::BeltChe256
            | E::BashPrgAe256 => CipherMode::Aead,
        }
    }
}

impl Weakness {
    /// Short description for findings, e.g. `64-bit block cipher (SWEET32)`.
    pub fn description(self) -> &'static str {
        match self {
            Weakness::NullEncryption => "no encryption (NULL)",
            Weakness::Anonymous => "no server authentication (anonymous)",
            Weakness::Export => "export-grade (FREAK, Logjam)",
            Weakness::Rc4 => "RC4",
            Weakness::Des => "single DES",
            Weakness::Block64 => "64-bit block cipher (SWEET32)",
            Weakness::NoForwardSecrecy => "no forward secrecy",
        }
    }

    pub fn strength(self) -> CipherStrength {
        match self {
            Weakness::NullEncryption
            | Weakness::Anonymous
            | Weakness::Export
            | Weakness::Rc4
            | Weakness::Des => CipherStrength::Insecure,
            Weakness::Block64 | Weakness::NoForwardSecrecy => CipherStrength::Weak,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn suite(id: u16) -> &'static CipherSuite {
        CipherSuite::from_id(id).unwrap()
    }

    fn by_name(name: &str) -> &'static CipherSuite {
        CipherSuite::all().iter().find(|s| s.name == name).unwrap()
    }

    #[test]
    fn looks_up_by_code_point() {
        let s = suite(0xc02b);
        assert_eq!(s.name, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(
            (s.kx, s.auth, s.enc, s.mac, s.export),
            (KeyExchange::Ecdhe, Authentication::Ecdsa, Encryption::Aes128Gcm, Mac::Aead, false)
        );
        assert_eq!(s.to_string(), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(suite(0x0000).name, "TLS_NULL_WITH_NULL_NULL");
        assert_eq!(suite(0x1301).name, "TLS_AES_128_GCM_SHA256");
        assert_eq!(suite(0xcca8).name, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256");
        assert_eq!(CipherSuite::from_id(0xabcd), None);
        assert_eq!(CipherSuite::from_id(0xffff), None);
    }

    #[test]
    fn registry_is_sorted_unique_and_complete() {
        let all = CipherSuite::all();
        assert!(all.windows(2).all(|w| w[0].id < w[1].id), "not strictly ordered by id");
        let names: HashSet<_> = all.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), all.len(), "duplicate names");
        assert!(all.iter().all(|s| s.name.starts_with("TLS_")));
        // IANA, retrieved 2026-12-05: 358 assigned values.
        assert_eq!(all.len(), 358);
        for s in all {
            assert_eq!(CipherSuite::from_id(s.id), Some(s));
        }
    }

    #[test]
    fn properties_are_consistent_with_the_names() {
        for s in CipherSuite::all() {
            assert_eq!(s.export, s.name.contains("_EXPORT"), "{s}");
            assert_eq!(s.auth == Authentication::Anonymous, s.name.contains("_anon_"), "{s}");
            if s.is_tls13() {
                assert!(!s.name.contains("_WITH_") || s.name.starts_with("TLS_GOSTR341112_256_WITH_"), "{s}");
                assert!(matches!(s.mac, Mac::Aead) || s.enc == Encryption::Null, "{s}");
            }
            if s.enc.mode() == CipherMode::Aead {
                assert_eq!(s.mac, Mac::Aead, "{s}");
            } else {
                assert_ne!(s.mac, Mac::Aead, "{s}");
            }
            let mac_suffix = match s.mac {
                Mac::Md5 => Some("_MD5"),
                Mac::Sha1 => Some("_SHA"),
                Mac::Sha256 => Some("_SHA256"),
                Mac::Sha384 => Some("_SHA384"),
                Mac::Gost28147Imit => Some("_IMIT"),
                Mac::Omac => Some("_OMAC"),
                Mac::Null | Mac::Aead => None,
            };
            if let Some(suffix) = mac_suffix {
                assert!(s.name.ends_with(suffix), "{s}");
            }
        }
    }

    #[test]
    fn tls13_suites() {
        let tls13: Vec<_> = CipherSuite::all().iter().filter(|s| s.is_tls13()).map(|s| s.id).collect();
        for id in [0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0x00c6, 0xc103, 0xc0b4] {
            assert!(tls13.contains(&id), "{id:#06x}");
        }
        assert!(!suite(0xc02f).is_tls13());
        assert!(!suite(0xc100).is_tls13(), "TLS 1.2 GOST suite");
        assert_eq!(suite(0x1303).kx, KeyExchange::Tls13);
        assert_eq!(suite(0x1303).auth, Authentication::Tls13);
    }

    #[test]
    fn signalling_values() {
        for id in [0x00ff, 0x5600] {
            let s = suite(id);
            assert!(s.is_signalling(), "{s}");
            assert!(!s.is_tls13());
            assert_eq!(s.weaknesses(), vec![]);
            assert_eq!(s.strength(), CipherStrength::Secure);
        }
        assert_eq!(suite(0x5600).name, "TLS_FALLBACK_SCSV");
        assert!(!suite(0x0000).is_signalling());
        assert!(!suite(0x1301).is_signalling());
    }

    #[test]
    fn forward_secrecy() {
        for name in [
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
            "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
            "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
            "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
        ] {
            assert!(by_name(name).forward_secrecy(), "{name}");
        }
        for name in [
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DH_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_PSK_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
            "TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
            "TLS_NULL_WITH_NULL_NULL",
            "TLS_FALLBACK_SCSV",
        ] {
            assert!(!by_name(name).forward_secrecy(), "{name}");
        }
    }

    #[test]
    fn encryption_properties() {
        use Encryption::*;
        assert_eq!((Null.key_bits(), Null.block_bits(), Null.mode()), (0, None, CipherMode::Null));
        assert_eq!((Rc4_40.key_bits(), Rc4_40.block_bits(), Rc4_40.mode()), (40, None, CipherMode::Stream));
        assert_eq!((Rc4_128.key_bits(), Rc4_128.mode()), (128, CipherMode::Stream));
        assert_eq!((Rc2Cbc40.key_bits(), Rc2Cbc40.block_bits()), (40, Some(64)));
        assert_eq!((DesCbc40.key_bits(), DesCbc.key_bits(), DesCbc.block_bits()), (40, 56, Some(64)));
        assert_eq!(
            (TripleDesEdeCbc.key_bits(), TripleDesEdeCbc.block_bits(), TripleDesEdeCbc.mode()),
            (168, Some(64), CipherMode::Cbc)
        );
        assert_eq!((IdeaCbc.key_bits(), IdeaCbc.block_bits()), (128, Some(64)));
        assert_eq!((SeedCbc.key_bits(), SeedCbc.block_bits()), (128, Some(128)));
        assert_eq!(
            (Aes128Cbc.key_bits(), Aes128Cbc.block_bits(), Aes128Cbc.mode()),
            (128, Some(128), CipherMode::Cbc)
        );
        assert_eq!(
            (Aes256Gcm.key_bits(), Aes256Gcm.block_bits(), Aes256Gcm.mode()),
            (256, Some(128), CipherMode::Aead)
        );
        assert_eq!((Aes128Ccm8.key_bits(), Aes128Ccm8.mode()), (128, CipherMode::Aead));
        assert_eq!((Camellia256Cbc.key_bits(), Aria128Gcm.key_bits()), (256, 128));
        assert_eq!(
            (ChaCha20Poly1305.key_bits(), ChaCha20Poly1305.block_bits(), ChaCha20Poly1305.mode()),
            (256, None, CipherMode::Aead)
        );
        assert_eq!(
            (Gost28147Cnt.key_bits(), Gost28147Cnt.block_bits(), Gost28147Cnt.mode()),
            (256, Some(64), CipherMode::Ctr)
        );
        assert_eq!((MagmaCtr.block_bits(), KuznyechikCtr.block_bits()), (Some(64), Some(128)));
        assert_eq!((MagmaMgmL.block_bits(), MagmaMgmL.mode()), (Some(64), CipherMode::Aead));
        assert_eq!(
            (Aegis128L.key_bits(), Aegis128L.block_bits(), Aegis128L.mode()),
            (128, None, CipherMode::Aead)
        );
        assert_eq!((AsconAead128.key_bits(), Sm4Gcm.key_bits(), BeltChe256.key_bits()), (128, 128, 256));
    }

    #[test]
    fn insecure_suites() {
        use Weakness::*;
        let cases: &[(&str, &[Weakness])] = &[
            ("TLS_NULL_WITH_NULL_NULL", &[NullEncryption, Anonymous]),
            ("TLS_RSA_WITH_NULL_SHA256", &[NullEncryption, NoForwardSecrecy]),
            ("TLS_ECDHE_ECDSA_WITH_NULL_SHA", &[NullEncryption]),
            ("TLS_SHA256_SHA256", &[NullEncryption]),
            ("TLS_DH_anon_WITH_AES_128_GCM_SHA256", &[Anonymous]),
            ("TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", &[Anonymous, Block64]),
            ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", &[Export, Rc4, NoForwardSecrecy]),
            ("TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", &[Export, Block64, NoForwardSecrecy]),
            ("TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", &[Export, Des]),
            ("TLS_RSA_WITH_RC4_128_SHA", &[Rc4, NoForwardSecrecy]),
            ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", &[Rc4]),
            ("TLS_DHE_RSA_WITH_DES_CBC_SHA", &[Des]),
        ];
        for (name, expected) in cases {
            let s = by_name(name);
            assert_eq!(s.weaknesses(), *expected, "{name}");
            assert_eq!(s.strength(), CipherStrength::Insecure, "{name}");
        }
    }

    #[test]
    fn weak_suites() {
        use Weakness::*;
        let cases: &[(&str, &[Weakness])] = &[
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", &[Block64, NoForwardSecrecy]),
            ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", &[Block64]),
            ("TLS_RSA_WITH_IDEA_CBC_SHA", &[Block64, NoForwardSecrecy]),
            ("TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC", &[Block64, NoForwardSecrecy]),
            ("TLS_RSA_WITH_AES_128_GCM_SHA256", &[NoForwardSecrecy]),
            ("TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", &[NoForwardSecrecy]),
            ("TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", &[NoForwardSecrecy]),
        ];
        for (name, expected) in cases {
            let s = by_name(name);
            assert_eq!(s.weaknesses(), *expected, "{name}");
            assert_eq!(s.strength(), CipherStrength::Weak, "{name}");
        }
    }

    #[test]
    fn secure_suites() {
        for name in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            // CBC is not classified as weak (README: only 64-bit blocks and missing forward secrecy are).
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
        ] {
            let s = by_name(name);
            assert_eq!(s.weaknesses(), vec![], "{name}");
            assert_eq!(s.strength(), CipherStrength::Secure, "{name}");
        }
    }

    #[test]
    fn strength_order_and_descriptions() {
        assert!(CipherStrength::Secure < CipherStrength::Weak);
        assert!(CipherStrength::Weak < CipherStrength::Insecure);
        assert_eq!(Weakness::Block64.description(), "64-bit block cipher (SWEET32)");
        assert_eq!(Weakness::NoForwardSecrecy.strength(), CipherStrength::Weak);
        assert_eq!(Weakness::Rc4.strength(), CipherStrength::Insecure);
        let all = [
            Weakness::NullEncryption,
            Weakness::Anonymous,
            Weakness::Export,
            Weakness::Rc4,
            Weakness::Des,
            Weakness::Block64,
            Weakness::NoForwardSecrecy,
        ];
        let descriptions: HashSet<_> = all.iter().map(|w| w.description()).collect();
        assert_eq!(descriptions.len(), all.len());
    }
}

//! `SSLv2` cipher specs (draft-hickman-netscape-ssl-00, appendix C): 3-byte codes, unlike the 2-byte TLS
//! cipher suites.

use std::fmt;

/// An `SSLv2` cipher spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ssl2CipherSpec {
    /// The 3-byte code, e.g. `0x010080`.
    pub id: u32,
    pub name: &'static str,
    /// 40-bit export cipher.
    pub export: bool,
}

const fn spec(id: u32, name: &'static str, export: bool) -> Ssl2CipherSpec {
    Ssl2CipherSpec { id, name, export }
}

const ALL: [Ssl2CipherSpec; 7] = [
    spec(0x01_0080, "SSL_CK_RC4_128_WITH_MD5", false),
    spec(0x02_0080, "SSL_CK_RC4_128_EXPORT40_WITH_MD5", true),
    spec(0x03_0080, "SSL_CK_RC2_128_CBC_WITH_MD5", false),
    spec(0x04_0080, "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5", true),
    spec(0x05_0080, "SSL_CK_IDEA_128_CBC_WITH_MD5", false),
    spec(0x06_0040, "SSL_CK_DES_64_CBC_WITH_MD5", false),
    spec(0x07_00c0, "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", false),
];

impl Ssl2CipherSpec {
    /// The specs defined for `SSLv2`, by code.
    pub fn all() -> &'static [Ssl2CipherSpec] {
        &ALL
    }

    pub fn from_id(id: u32) -> Option<&'static Ssl2CipherSpec> {
        ALL.iter().find(|s| s.id == id)
    }
}

impl fmt::Display for Ssl2CipherSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_are_sorted_unique_and_fit_three_bytes() {
        let ids: Vec<_> = Ssl2CipherSpec::all().iter().map(|s| s.id).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert!(ids.iter().all(|id| *id < 1 << 24));
    }

    #[test]
    fn lookup_and_export_flag() {
        let spec = Ssl2CipherSpec::from_id(0x02_0080).unwrap();
        assert_eq!(spec.to_string(), "SSL_CK_RC4_128_EXPORT40_WITH_MD5");
        assert!(spec.export);
        assert!(!Ssl2CipherSpec::from_id(0x07_00c0).unwrap().export);
        assert_eq!(Ssl2CipherSpec::from_id(0x08_0080), None);
    }
}

//! Named groups (`supported_groups`, `key_share`).

use std::fmt;

use super::groups::NAMED_GROUPS;

/// A registered key exchange group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NamedGroup {
    pub id: u16,
    /// IANA name, e.g. `x25519`, `X25519MLKEM768` (` (OBSOLETE)` dropped).
    pub name: &'static str,
    pub kind: GroupKind,
}

/// Family of a [`NamedGroup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKind {
    EllipticCurve,
    /// RFC 7919 `ffdhe*`.
    FiniteField,
    /// Pure ML-KEM.
    MlKem,
    /// ML-KEM combined with an elliptic curve, e.g. `X25519MLKEM768`.
    Hybrid,
    /// Pre-standard Kyber hybrids (obsolete, not counted as post-quantum).
    KyberDraft,
}

impl NamedGroup {
    pub(super) const fn new(id: u16, name: &'static str, kind: GroupKind) -> Self {
        NamedGroup { id, name, kind }
    }

    /// The registered group with this code point.
    pub fn from_id(id: u16) -> Option<&'static NamedGroup> {
        NAMED_GROUPS.binary_search_by_key(&id, |g| g.id).ok().map(|i| &NAMED_GROUPS[i])
    }

    /// All registered groups, ordered by code point.
    pub fn all() -> &'static [NamedGroup] {
        NAMED_GROUPS
    }

    /// ML-KEM based: pure ML-KEM or an ML-KEM hybrid.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self.kind, GroupKind::MlKem | GroupKind::Hybrid)
    }
}

impl fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_by_code_point() {
        let g = NamedGroup::from_id(0x11ec).unwrap();
        assert_eq!((g.name, g.kind), ("X25519MLKEM768", GroupKind::Hybrid));
        assert_eq!(g.to_string(), "X25519MLKEM768");
        assert_eq!(NamedGroup::from_id(0x001d).unwrap().name, "x25519");
        assert_eq!(NamedGroup::from_id(0x0017).unwrap().name, "secp256r1");
        assert_eq!(NamedGroup::from_id(0x0100).unwrap().kind, GroupKind::FiniteField);
        assert_eq!(NamedGroup::from_id(0x6399).unwrap().name, "X25519Kyber768Draft00");
        assert_eq!(NamedGroup::from_id(0x1234), None);
    }

    #[test]
    fn registry_is_sorted_and_complete() {
        let all = NamedGroup::all();
        assert!(all.windows(2).all(|w| w[0].id < w[1].id));
        // IANA, retrieved 2026-12-05: 63 assigned values.
        assert_eq!(all.len(), 63);
        for g in all {
            assert_eq!(NamedGroup::from_id(g.id), Some(g));
        }
    }

    #[test]
    fn post_quantum_groups() {
        let pq: Vec<_> = NamedGroup::all().iter().filter(|g| g.is_post_quantum()).map(|g| g.name).collect();
        assert_eq!(
            pq,
            [
                "MLKEM512",
                "MLKEM768",
                "MLKEM1024",
                "SecP256r1MLKEM512",
                "MLKEM512X25519",
                "SecP256r1MLKEM768",
                "X25519MLKEM768",
                "SecP384r1MLKEM1024",
                "curveSM2MLKEM768",
                "MLKEM1024X448",
            ]
        );
    }
}

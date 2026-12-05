//! Protocol versions.

use std::fmt;

/// SSL/TLS protocol versions, ordered from oldest to newest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl ProtocolVersion {
    /// All versions, oldest first.
    pub const ALL: [ProtocolVersion; 6] = [
        ProtocolVersion::Ssl2,
        ProtocolVersion::Ssl3,
        ProtocolVersion::Tls10,
        ProtocolVersion::Tls11,
        ProtocolVersion::Tls12,
        ProtocolVersion::Tls13,
    ];

    /// Wire code point, e.g. `0x0303` for TLS 1.2 (`0x0002` for SSL 2).
    pub fn id(self) -> u16 {
        match self {
            ProtocolVersion::Ssl2 => 0x0002,
            ProtocolVersion::Ssl3 => 0x0300,
            ProtocolVersion::Tls10 => 0x0301,
            ProtocolVersion::Tls11 => 0x0302,
            ProtocolVersion::Tls12 => 0x0303,
            ProtocolVersion::Tls13 => 0x0304,
        }
    }

    /// E.g. `TLSv1.2`.
    pub fn name(self) -> &'static str {
        match self {
            ProtocolVersion::Ssl2 => "SSLv2",
            ProtocolVersion::Ssl3 => "SSLv3",
            ProtocolVersion::Tls10 => "TLSv1.0",
            ProtocolVersion::Tls11 => "TLSv1.1",
            ProtocolVersion::Tls12 => "TLSv1.2",
            ProtocolVersion::Tls13 => "TLSv1.3",
        }
    }

    pub fn from_id(id: u16) -> Option<ProtocolVersion> {
        ProtocolVersion::ALL.into_iter().find(|v| v.id() == id)
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_names() {
        let table: Vec<_> = ProtocolVersion::ALL.iter().map(|v| (v.id(), v.name())).collect();
        assert_eq!(
            table,
            [
                (0x0002, "SSLv2"),
                (0x0300, "SSLv3"),
                (0x0301, "TLSv1.0"),
                (0x0302, "TLSv1.1"),
                (0x0303, "TLSv1.2"),
                (0x0304, "TLSv1.3"),
            ]
        );
        assert_eq!(ProtocolVersion::Tls13.to_string(), "TLSv1.3");
    }

    #[test]
    fn from_id_round_trips() {
        for v in ProtocolVersion::ALL {
            assert_eq!(ProtocolVersion::from_id(v.id()), Some(v));
        }
        assert_eq!(ProtocolVersion::from_id(0x7f1c), None);
        assert_eq!(ProtocolVersion::from_id(0x0305), None);
    }

    #[test]
    fn ordered_oldest_first() {
        assert!(ProtocolVersion::Ssl3 < ProtocolVersion::Tls10);
        assert!(ProtocolVersion::Tls12 < ProtocolVersion::Tls13);
    }
}

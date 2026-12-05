//! TLS registries: protocol versions, cipher suites (with algorithm properties and weakness
//! classification) and named groups, from the IANA TLS parameters.

mod cipher_suite;
mod cipher_suites;
mod group;
mod groups;
mod version;

pub use cipher_suite::{
    Authentication, CipherMode, CipherStrength, CipherSuite, Encryption, KeyExchange, Mac, Weakness,
};
pub use group::{GroupKind, NamedGroup};
pub use version::ProtocolVersion;

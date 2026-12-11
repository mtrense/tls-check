//! TLS registries: protocol versions, cipher suites (with algorithm properties and weakness
//! classification), named groups, signature schemes and `SSLv2` cipher specs, from the IANA TLS parameters.

mod cipher_suite;
mod cipher_suites;
mod group;
mod groups;
mod signature;
mod ssl2;
mod version;

pub use cipher_suite::{
    Authentication, CipherMode, CipherStrength, CipherSuite, Encryption, KeyExchange, Mac, Weakness,
};
pub use group::{GroupKind, NamedGroup};
pub use signature::SignatureScheme;
pub use ssl2::Ssl2CipherSpec;
pub use version::ProtocolVersion;

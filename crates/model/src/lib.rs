//! Shared data types for tls-check. No I/O.

pub mod report;
pub mod target;

pub use report::{
    AltName, Certificate, ChainEntry, CodePoint, Connection, Finding, Fingerprints, Grade, Handshake,
    PublicKey, Report, Severity, TrustResult, TrustStoreKind, UnparseableCertificate, Validity,
};
pub use target::{DEFAULT_PORT, Host, Target, TargetError};

//! Shared data types for tls-check. No I/O.

pub mod finding_id;
pub mod report;
pub mod target;

pub use finding_id::{FindingId, UnknownFindingId};
pub use report::{
    AltName, Certificate, ChainEntry, CodePoint, Connection, Finding, Fingerprints, Grade, Handshake,
    PublicKey, Report, Severity, TrustResult, TrustStoreKind, UnparseableCertificate, Validity,
};
pub use target::{DEFAULT_PORT, Host, Target, TargetError};

//! Shared data types for tls-check. No I/O.

pub mod finding_id;
pub mod registry;
pub mod report;
pub mod schema;
pub mod starttls;
pub mod target;

pub use finding_id::{FindingId, UnknownFindingId};
pub use report::{
    AltName, Caa, CaaIssuer, CaaRecord, Certificate, ChainEntry, CheckedEndpoint, ClientAuthRequest,
    CodePoint, Ct, CtLog, CtLogState, Dane, DaneMatch, DnssecStatus, Endpoint, ErrorInfo, ErrorKind,
    ErrorReport, FailedEndpoint, FetchedCertificate, Finding, Fingerprints, Grade, Handshake, PublicKey,
    Report, Revocation, RevocationSource, RevocationStatus, SCHEMA_VERSION, Sct, SctSource, Severity,
    TlsaRecord, TrustResult, TrustStoreKind, UnparseableCertificate, Validity,
};
pub use starttls::{StartTls, UnknownStartTls};
pub use target::{DEFAULT_PORT, Host, Target, TargetError, parse_hostname};

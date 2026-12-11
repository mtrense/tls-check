//! Shared data types for tls-check. No I/O.

pub mod catalog;
pub mod finding_id;
pub mod registry;
pub mod report;
pub mod schema;
pub mod starttls;
pub mod target;

pub use catalog::{Catalog, CatalogEntry, Check, Condition, Mode, SeverityCap};
pub use finding_id::{FindingId, UnknownFindingId};
pub use report::{
    AltName, Caa, CaaIssuer, CaaRecord, CcsInjection, Certificate, ChainEntry, CheckedEndpoint, CipherSpec,
    ClientAuthRequest, CodePoint, Ct, CtLog, CtLogState, Dane, DaneMatch, DnssecStatus, Endpoint,
    Enumeration, ErrorInfo, ErrorKind, ErrorReport, FailedEndpoint, FallbackScsv, FetchedCertificate,
    Finding, Fingerprints, Grade, GradeCap, Handshake, Heartbleed, Hsts, Preference, PublicKey,
    Renegotiation, Report, Revocation, RevocationSource, RevocationStatus, Robot, SCHEMA_VERSION, Scan, Sct,
    SctSource, Severity, Support, Ticketbleed, TlsaRecord, TrustResult, TrustStoreKind,
    UnparseableCertificate, Validity, VersionScan,
};
pub use starttls::{StartTls, UnknownStartTls};
pub use target::{DEFAULT_PORT, Host, Target, TargetError, parse_hostname};

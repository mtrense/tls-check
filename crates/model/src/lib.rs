//! Shared data types for tls-check. No I/O.

pub mod report;
pub mod target;

pub use report::{Certificate, CodePoint, Connection, Finding, Grade, Handshake, Report, Severity};
pub use target::{DEFAULT_PORT, Host, Target, TargetError};

//! Third-party lookups: OCSP, CRL, AIA, CT log list, CAA and DANE/TLSA.
//!
//! Every lookup takes a [`ThirdParty`] token — obtainable only from [`tls_check_net::Policy::third_party`],
//! which refuses under `--offline` — and connects through it. Opening sockets, resolving names or building
//! HTTP clients directly is barred by this crate's `clippy.toml`.
//!
//! Currently: querying OCSP responders, see [`OcspClient`], downloading CRLs, see [`CrlClient`],
//! downloading missing issuer certificates (AIA), see [`AiaClient`], the CT log list, see
//! [`LogListClient`], and CAA records, see [`relevant_records`], with CCADB's CAA identifiers, see
//! [`CaaIdentifiersClient`], and the TLSA records of DANE, see [`tlsa_name`] and [`TlsaLookup`].

mod aia;
mod caa;
mod crl;
mod ct;
mod dane;
mod ocsp;

pub use aia::{AiaClient, MAX_ISSUER};
pub use caa::{
    CAA_IDENTIFIERS_URL, CaaIdentifiers, CaaIdentifiersClient, CaaIdentifiersError, CaaLookupError,
    MAX_CAA_IDENTIFIERS, RelevantSet, relevant_records,
};
pub use crl::{CrlClient, MAX_CRL};
pub use ct::{LOG_LIST_URL, ListedLog, LogList, LogListClient, LogListError, MAX_LOG_LIST};
pub use dane::tlsa_name;
pub use ocsp::OcspClient;
pub use tls_check_net::{CaaLookup, Dns, HttpError, ThirdParty, TlsaAnswer, TlsaLookup};

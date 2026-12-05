//! Third-party lookups: OCSP, CRL, AIA, CT log list, CAA and DANE/TLSA.
//!
//! Every lookup takes a [`ThirdParty`] token — obtainable only from [`tls_check_net::Policy::third_party`],
//! which refuses under `--offline` — and connects through it. Opening sockets, resolving names or building
//! HTTP clients directly is barred by this crate's `clippy.toml`.
//!
//! Currently: querying OCSP responders, see [`OcspClient`], downloading CRLs, see [`CrlClient`], and
//! downloading missing issuer certificates (AIA), see [`AiaClient`]. The other lookups follow in later
//! milestones (see `PLAN.md`).

mod aia;
mod crl;
mod ocsp;

pub use aia::{AiaClient, MAX_ISSUER};
pub use crl::{CrlClient, MAX_CRL};
pub use ocsp::OcspClient;
pub use tls_check_net::{HttpError, ThirdParty};

//! Third-party lookups: OCSP, CRL, AIA, CT log list, CAA and DANE/TLSA.
//!
//! Every lookup takes a [`ThirdParty`] token — obtainable only from [`tls_check_net::Policy::third_party`],
//! which refuses under `--offline` — and connects through it. Opening sockets, resolving names or building
//! HTTP clients directly is barred by this crate's `clippy.toml`.
//!
//! Currently: querying OCSP responders, see [`OcspClient`]. The other lookups follow in later milestones
//! (see `PLAN.md`).

mod ocsp;

pub use ocsp::OcspClient;
pub use tls_check_net::{HttpError, ThirdParty};

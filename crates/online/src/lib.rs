//! Third-party lookups: OCSP, CRL, AIA, CT log list, CAA and DANE/TLSA.
//!
//! Every lookup takes a [`ThirdParty`] token — obtainable only from [`tls_check_net::Policy::third_party`],
//! which refuses under `--offline` — and connects through it. Opening sockets, resolving names or building
//! HTTP clients directly is barred by this crate's `clippy.toml`.
//!
//! Stub — the lookups are implemented in later milestones (see `PLAN.md`).

pub use tls_check_net::ThirdParty;

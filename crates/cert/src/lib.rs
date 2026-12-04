//! Pure certificate analysis: parsing, hostname match, expiry/key/signature rules, chain structure and trust validation.
//!
//! Currently: parsing of the presented chain into [`model::Certificate`](tls_check_model::Certificate)s, see
//! [`parse_chain`], hostname verification of the leaf, see [`check_hostname`], its validity period, see
//! [`check_expiry`], and key/signature strength of the certificates sent, see [`check_strength`].

mod expiry;
mod hostname;
mod parse;
mod strength;

pub use expiry::{ExpiryThresholds, check_expiry};
pub use hostname::check_hostname;
pub use parse::{ParseError, ParsedChain, parse, parse_chain};
pub use strength::check_strength;

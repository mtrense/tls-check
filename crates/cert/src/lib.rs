//! Pure certificate analysis: parsing, hostname match, expiry/key/signature rules, chain structure and trust validation.
//!
//! Currently: parsing of the presented chain into [`model::Certificate`](tls_check_model::Certificate)s, see
//! [`parse_chain`], hostname verification of the leaf, see [`check_hostname`], its validity period, see
//! [`check_expiry`], key/signature strength of the certificates sent, see [`check_strength`], and the
//! structure of the chain as sent, see [`check_structure`].

mod expiry;
mod hostname;
mod parse;
mod strength;
mod structure;

pub use expiry::{ExpiryThresholds, check_expiry};
pub use hostname::check_hostname;
pub use parse::{ParseError, ParsedChain, parse, parse_chain};
pub use strength::check_strength;
pub use structure::check_structure;

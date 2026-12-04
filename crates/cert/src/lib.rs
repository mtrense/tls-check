//! Pure certificate analysis: parsing, hostname match, expiry/key/signature rules, chain structure and trust validation.
//!
//! Currently: parsing of the presented chain into [`model::Certificate`](tls_check_model::Certificate)s, see
//! [`parse_chain`], hostname verification of the leaf, see [`check_hostname`], and its validity period, see
//! [`check_expiry`].

mod expiry;
mod hostname;
mod parse;

pub use expiry::{ExpiryThresholds, check_expiry};
pub use hostname::check_hostname;
pub use parse::{ParseError, ParsedChain, parse, parse_chain};

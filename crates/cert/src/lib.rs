//! Pure certificate analysis: parsing, hostname match, expiry/key/signature rules, chain structure and trust validation.
//!
//! Currently: parsing of the presented chain into [`model::Certificate`](tls_check_model::Certificate)s, see
//! [`parse_chain`], hostname verification of the leaf, see [`check_hostname`], its validity period, see
//! [`check_expiry`], key/signature strength of the certificates sent, see [`check_strength`], and the
//! structure of the chain as sent, see [`check_structure`], the validity of the other certificates sent, see
//! [`check_chain_validity`], and trust validation against the system store, the Mozilla roots or
//! `--ca-file`, see [`check_trust`], the evaluation of OCSP responses, see [`evaluate_ocsp`], and completing
//! the chain via AIA, see [`missing_issuer`] and [`check_trust_completed`], and matching it against DANE TLSA
//! records, see [`tlsa_matches`].

mod aia;
mod crl;
mod dane;
mod expiry;
mod hostname;
mod ocsp;
mod parse;
mod sct;
mod strength;
mod structure;
mod trust;

pub use aia::{AiaError, MissingIssuer, ca_issuers, missing_issuer};
pub use crl::{CrlError, CrlStatus, crl_distribution_points, evaluate_crl};
pub use dane::{tlsa_matches, tlsa_usable};
pub use expiry::{ExpiryThresholds, check_chain_validity, check_expiry};
pub use hostname::check_hostname;
pub use ocsp::{
    CertStatus, OcspError, OcspResponse, RevocationReason, evaluate_ocsp, find_issuer, ocsp_request,
    ocsp_responder,
};
pub use parse::{ParseError, ParsedChain, format_name, parse, parse_chain};
pub use sct::{Sct, SctError, embedded_scts, tls_extension_scts};
pub use strength::{check_strength, is_weak_key};
pub use structure::check_structure;
pub use trust::{
    Fetched, TrustCheck, TrustStore, TrustStoreError, TrustStores, check_trust, check_trust_completed,
    relax_self_signed,
};

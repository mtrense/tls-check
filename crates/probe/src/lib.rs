//! Raw TLS wire protocol: `ClientHello` builder, `ServerHello`/`HelloRetryRequest`/alert parser and version/cipher/group/sigalg enumeration, renegotiation/compression detection, TLS-extension SCTs.
//!
//! Currently: the [`ClientHello`] builder, which encodes arbitrary (also invalid or legacy) hellos into TLS
//! records, see [`ClientHello::encode`], and the parser of the server's answer, [`ServerResponse::parse`]
//! (`ServerHello`, `HelloRetryRequest` or alert), and protocol version enumeration over connections opened
//! by a [`Connect`] implementation, see [`enumerate`], and cipher suite enumeration with server preference
//! detection per version, see [`enumerate_suites`], supported groups, see [`enumerate_groups`], and
//! signature schemes (TLS 1.2 and 1.3; for TLS 1.3 the probe decrypts the server's handshake to read the
//! `CertificateVerify`), see [`enumerate_signature_schemes`], and secure renegotiation and compression
//! support, see [`probe_renegotiation_compression`], `TLS_FALLBACK_SCSV` support, see
//! [`probe_fallback_scsv`], Heartbleed (over-long heartbeat request), see [`probe_heartbleed`], CCS injection (early `ChangeCipherSpec`), see [`probe_ccs_injection`], Ticketbleed (session ID echo on ticket resumption), see [`probe_ticketbleed`], ROBOT (Bleichenbacher oracle), see
//! [`probe_robot`], and `SSLv2` support (`SSLv2`-format hello), see
//! [`probe_ssl2`], and SCTs from the TLS extension, which rustls does not
//! request, see [`fetch_extension_scts`].

mod ccs;
mod client_hello;
mod fallback;
mod groups;
mod heartbleed;
mod removal;
mod renegotiation;
mod robot;
mod sct;
mod server_hello;
mod signatures;
mod ssl2;
mod suites;
#[cfg(test)]
mod test_support;
mod ticketbleed;
mod tls13;
mod versions;

pub use ccs::{CcsInjection, probe_ccs_injection};
pub use client_hello::{ClientHello, EncodeError, Extension, KeyShareEntry, MAX_FRAGMENT_LEN};
pub use fallback::{FALLBACK_SCSV, FallbackScsv, probe_fallback_scsv};
pub use groups::{GroupEnumeration, enumerate_groups};
pub use heartbleed::{EXT_HEARTBEAT, Heartbleed, OVERLONG_PAYLOAD_LENGTH, probe_heartbleed};
pub use renegotiation::{
    COMPRESSION_DEFLATE, COMPRESSION_NULL, RenegotiationCompression, probe_renegotiation_compression,
};
pub use robot::{Robot, probe_robot};
pub use sct::{EXT_SIGNED_CERTIFICATE_TIMESTAMP, ExtensionScts, fetch_extension_scts};
pub use server_hello::{
    Alert, HELLO_RETRY_REQUEST_RANDOM, ParseError, RawExtension, ServerFlight, ServerHello,
    ServerKeyExchange, ServerResponse,
};
pub use signatures::{SignatureEnumeration, enumerate_signature_schemes};
pub use ssl2::{Ssl2Response, Ssl2Support, probe_ssl2};
pub use suites::{Preference, SuiteEnumeration, enumerate_suites};
pub use ticketbleed::{EXT_SESSION_TICKET, SESSION_ID, Ticketbleed, probe_ticketbleed};
pub use versions::{
    Connect, MAX_SUITES_PER_HELLO, PROBED_VERSIONS, ProbeOptions, Rejection, VersionSupport, enumerate,
    probe_version,
};

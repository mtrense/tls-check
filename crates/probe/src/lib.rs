//! Raw TLS wire protocol: `ClientHello` builder, `ServerHello`/`HelloRetryRequest`/alert parser and version/cipher/group/sigalg enumeration.
//!
//! Currently: the [`ClientHello`] builder, which encodes arbitrary (also invalid or legacy) hellos into TLS
//! records, see [`ClientHello::encode`], and the parser of the server's answer, [`ServerResponse::parse`]
//! (`ServerHello`, `HelloRetryRequest` or alert).

mod client_hello;
mod server_hello;

pub use client_hello::{ClientHello, EncodeError, Extension, KeyShareEntry, MAX_FRAGMENT_LEN};
pub use server_hello::{
    Alert, HELLO_RETRY_REQUEST_RANDOM, ParseError, RawExtension, ServerHello, ServerResponse,
};

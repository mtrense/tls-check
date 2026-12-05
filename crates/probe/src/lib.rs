//! Raw TLS wire protocol: `ClientHello` builder, `ServerHello`/`HelloRetryRequest`/alert parser and version/cipher/group/sigalg enumeration.
//!
//! Currently: the [`ClientHello`] builder, which encodes arbitrary (also invalid or legacy) hellos into TLS
//! records, see [`ClientHello::encode`].

mod client_hello;

pub use client_hello::{ClientHello, EncodeError, Extension, KeyShareEntry, MAX_FRAGMENT_LEN};

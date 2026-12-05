//! Target host I/O: DNS, TCP connect, STARTTLS dialogs, rustls handshake capture, HSTS request and the network policy gate enforcing `--offline`.

pub mod client_auth;
pub mod dns;
pub mod gate;
pub mod hsts;
pub mod http;
pub mod starttls;
pub mod tcp;
pub mod tls;

pub use client_auth::{ClientAuthRequest, ClientCertFiles, ClientIdentity, ClientIdentityError};
pub use dns::{
    CaaLookup, Dns, DnsError, Family, Lookup, LookupError, PartialFailure, Resolution, SystemResolver,
    TlsaAnswer, TlsaLookup, resolve,
};
pub use gate::{Offline, Policy, ThirdParty};
pub use hsts::{HeadError, ResponseHead};
pub use http::{Http, HttpError, Https};
pub use starttls::{Conversation, StartTlsError, upgrade};
pub use tcp::{AttemptError, ConnectError, Connected, FailedAttempt, connect};
pub use tls::{
    CipherSuite, HandshakeError, HandshakeOptions, Handshaken, NamedGroup, Negotiated, ProtocolVersion,
    SignatureCheck, handshake,
};

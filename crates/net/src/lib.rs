//! Target host I/O: DNS, TCP connect, STARTTLS dialogs, rustls handshake capture, HSTS request and the network policy gate enforcing `--offline`.

pub mod dns;

pub use dns::{DnsError, Family, Lookup, LookupError, PartialFailure, Resolution, SystemResolver, resolve};

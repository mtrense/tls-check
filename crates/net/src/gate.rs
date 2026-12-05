//! The network policy gate enforcing `--offline`.
//!
//! The target host (and the DNS resolver needed to find it) is always contacted, through [`crate::connect`]
//! and [`crate::resolve`]. Every other connection — OCSP, CRL, AIA, CT, CAA, DANE — needs a [`ThirdParty`]
//! token, and [`Policy::third_party`] is the only way to obtain one: it refuses under [`Policy::Offline`].
//! The `tls-check-online` crate takes the token for every lookup and is barred (by its `clippy.toml`) from
//! opening sockets or resolving names in any other way.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use crate::dns::{Dns, DnsError};
use crate::http::{Http, HttpError, Https};
use crate::tcp::{self, ConnectError, Connected};

/// `--online` (default) / `--offline`: whether hosts other than the target may be contacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Third-party lookups are allowed.
    #[default]
    Online,
    /// Only the target host (and the DNS resolver) is contacted.
    Offline,
}

impl Policy {
    /// The permission to contact third-party hosts.
    ///
    /// # Errors
    ///
    /// [`Offline`] under [`Policy::Offline`].
    pub fn third_party(self) -> Result<ThirdParty, Offline> {
        match self {
            Policy::Online => Ok(ThirdParty { _private: () }),
            Policy::Offline => Err(Offline),
        }
    }
}

/// Third-party lookups were skipped because of `--offline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offline;

impl fmt::Display for Offline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("third-party lookups are disabled by --offline")
    }
}

impl std::error::Error for Offline {}

/// Permission to contact hosts other than the target; only [`Policy::third_party`] creates it.
///
/// It cannot be constructed outside this crate:
///
/// ```compile_fail
/// let _ = tls_check_net::ThirdParty { _private: () };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThirdParty {
    _private: (),
}

impl ThirdParty {
    /// Connects to the first reachable of `addresses` (like [`crate::connect`] for the target).
    ///
    /// # Errors
    ///
    /// [`ConnectError`] if no address is reachable within `timeout` per attempt.
    pub async fn connect(
        self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> Result<Connected, ConnectError> {
        tcp::connect(addresses, port, timeout).await
    }

    /// An HTTP client for third-party hosts (OCSP responders, …); each request is limited by `timeout`.
    ///
    /// # Errors
    ///
    /// [`HttpError::Request`] if the client cannot be built.
    pub fn http(self, timeout: Duration) -> Result<Http, HttpError> {
        Http::new(timeout)
    }

    /// An HTTPS client for third-party hosts (the CT log list), validating servers against the bundled
    /// Mozilla roots; each request is limited by `timeout`.
    ///
    /// # Errors
    ///
    /// [`HttpError::Request`] if the client cannot be built.
    pub fn https(self, timeout: Duration) -> Result<Https, HttpError> {
        Https::new(timeout)
    }

    /// A DNS client for third-party lookups (CAA) using the system resolver configuration; each query is
    /// limited by `timeout`.
    ///
    /// # Errors
    ///
    /// [`DnsError::Config`] if the system resolver configuration cannot be loaded.
    pub fn dns(self, timeout: Duration) -> Result<Dns, DnsError> {
        Dns::new(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_is_the_default() {
        assert_eq!(Policy::default(), Policy::Online);
    }

    #[test]
    fn online_grants_third_party_access() {
        assert!(Policy::Online.third_party().is_ok());
    }

    #[test]
    fn offline_refuses_third_party_access() {
        let err = Policy::Offline.third_party().unwrap_err();
        assert_eq!(err, Offline);
        assert_eq!(err.to_string(), "third-party lookups are disabled by --offline");
    }

    #[tokio::test]
    async fn third_party_connect_without_addresses() {
        let third_party = Policy::Online.third_party().unwrap();
        let err = third_party.connect(&[], 80, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(err, ConnectError::NoAddresses);
    }

    /// Needs local port binding (not available in every sandbox).
    mod loopback {
        use std::net::SocketAddr;

        use tokio::net::TcpListener;

        use super::*;

        #[tokio::test]
        async fn third_party_connects() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let ip = IpAddr::from([127, 0, 0, 1]);
            let third_party = Policy::Online.third_party().unwrap();
            let c = third_party.connect(&[ip], port, Duration::from_secs(5)).await.unwrap();
            assert_eq!(c.peer, SocketAddr::new(ip, port));
        }
    }
}

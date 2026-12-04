//! TCP connection to the first reachable address of the target.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tls_check_model::{Finding, FindingId, Severity};
use tokio::net::TcpStream;
use tokio::time::{self, Instant};

/// Why a single connection attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptError {
    /// No connection was established within the timeout.
    Timeout(Duration),
    /// The connection was refused, the network unreachable, …
    Io { kind: io::ErrorKind, message: String },
}

impl From<io::Error> for AttemptError {
    fn from(error: io::Error) -> Self {
        AttemptError::Io { kind: error.kind(), message: error.to_string() }
    }
}

impl fmt::Display for AttemptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttemptError::Timeout(timeout) => write!(f, "timed out after {}", format_duration(*timeout)),
            AttemptError::Io { message, .. } => f.write_str(message),
        }
    }
}

/// A failed connection attempt to one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedAttempt {
    pub addr: SocketAddr,
    pub error: AttemptError,
}

/// No connection to the target could be established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// There was no address to connect to.
    NoAddresses,
    /// Every address failed, in the order tried.
    AllFailed(Vec<FailedAttempt>),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectError::NoAddresses => f.write_str("connect: no address to connect to"),
            ConnectError::AllFailed(attempts) => match attempts.as_slice() {
                [FailedAttempt { addr, error }] => write!(f, "connect: {addr}: {error}"),
                _ => write!(f, "connect: no address reachable ({})", Attempts(attempts)),
            },
        }
    }
}

impl std::error::Error for ConnectError {}

/// An established connection.
#[derive(Debug)]
pub struct Connected<S = TcpStream> {
    pub stream: S,
    /// Address the connection was established with.
    pub peer: SocketAddr,
    /// Duration of the successful attempt only.
    pub connect_time: Duration,
    /// Addresses tried before `peer`, in the order tried.
    pub failed_attempts: Vec<FailedAttempt>,
}

impl<S> Connected<S> {
    /// Findings about the connection: `tcp.unreachable_address` (`INFO`) if addresses had to be skipped.
    pub fn findings(&self) -> Vec<Finding> {
        if self.failed_attempts.is_empty() {
            return Vec::new();
        }
        let failed = self.failed_attempts.len();
        let detail = Attempts(&self.failed_attempts);
        vec![
            Finding::new(
                FindingId::TcpUnreachableAddress,
                Severity::Info,
                format!("{failed} of {} addresses unreachable", failed + 1),
            )
            .with_detail(format!("Connected to {} after failing on {detail}", self.peer)),
        ]
    }
}

/// Connects to `addresses` (in order) on `port`, returning the first successful connection.
///
/// Addresses are tried one after another, each with its own `timeout`; [`crate::resolve`] already
/// interleaves the families, so a broken IPv6 path falls back to IPv4 after one timeout.
///
/// # Errors
///
/// [`ConnectError`] if `addresses` is empty or no address was reachable.
pub async fn connect(addresses: &[IpAddr], port: u16, timeout: Duration) -> Result<Connected, ConnectError> {
    connect_with(addresses, port, timeout, TcpStream::connect).await
}

async fn connect_with<S, F, Fut>(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
    dial: F,
) -> Result<Connected<S>, ConnectError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    if addresses.is_empty() {
        return Err(ConnectError::NoAddresses);
    }
    let mut failed_attempts = Vec::new();
    for &ip in addresses {
        let addr = SocketAddr::new(ip, port);
        let start = Instant::now();
        let error = match time::timeout(timeout, dial(addr)).await {
            Ok(Ok(stream)) => {
                let connect_time = start.elapsed();
                return Ok(Connected { stream, peer: addr, connect_time, failed_attempts });
            }
            Ok(Err(e)) => e.into(),
            Err(_) => AttemptError::Timeout(timeout),
        };
        failed_attempts.push(FailedAttempt { addr, error });
    }
    Err(ConnectError::AllFailed(failed_attempts))
}

/// `addr: error; addr: error` list of failed attempts.
struct Attempts<'a>(&'a [FailedAttempt]);

impl fmt::Display for Attempts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, FailedAttempt { addr, error }) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{addr}: {error}")?;
        }
        Ok(())
    }
}

pub(crate) fn format_duration(d: Duration) -> String {
    if d.subsec_millis() == 0 { format!("{}s", d.as_secs()) } else { format!("{}ms", d.as_millis()) }
}

#[cfg(test)]
mod tests {
    use std::future;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn ips(addrs: &[&str]) -> Vec<IpAddr> {
        addrs.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn sock(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    fn refused() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionRefused, "Connection refused")
    }

    /// Dialer behaving per address: `"ok"` connects after `delay`, `"refused"` fails, `"hang"` never answers.
    fn fake(
        behavior: &'static [(&'static str, &'static str)],
        delay: Duration,
    ) -> impl Fn(SocketAddr) -> std::pin::Pin<Box<dyn Future<Output = io::Result<SocketAddr>>>> {
        move |addr| {
            let what = behavior.iter().find(|(a, _)| a.parse::<IpAddr>().unwrap() == addr.ip()).unwrap().1;
            Box::pin(async move {
                match what {
                    "ok" => {
                        time::sleep(delay).await;
                        Ok(addr)
                    }
                    "refused" => Err(refused()),
                    _ => future::pending().await,
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_address_succeeds() {
        let dial = fake(&[("2001:db8::1", "ok"), ("192.0.2.1", "ok")], Duration::from_millis(40));
        let c = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, TIMEOUT, dial).await.unwrap();
        assert_eq!(c.stream, sock("[2001:db8::1]:443"));
        assert_eq!(c.peer, sock("[2001:db8::1]:443"));
        assert_eq!(c.connect_time, Duration::from_millis(40));
        assert_eq!(c.failed_attempts, Vec::<FailedAttempt>::new());
        assert_eq!(c.findings(), Vec::<Finding>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn falls_back_after_refusal_and_timeout() {
        let dial = fake(
            &[("2001:db8::1", "hang"), ("192.0.2.1", "refused"), ("2001:db8::2", "ok")],
            Duration::from_millis(7),
        );
        let addrs = ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2"]);
        let c = connect_with(&addrs, 8443, TIMEOUT, dial).await.unwrap();
        assert_eq!(c.peer, sock("[2001:db8::2]:8443"));
        // Only the successful attempt is measured, not the 5 s spent on the hanging address.
        assert_eq!(c.connect_time, Duration::from_millis(7));
        assert_eq!(
            c.failed_attempts,
            [
                FailedAttempt { addr: sock("[2001:db8::1]:8443"), error: AttemptError::Timeout(TIMEOUT) },
                FailedAttempt { addr: sock("192.0.2.1:8443"), error: refused().into() },
            ]
        );
        assert_eq!(
            c.findings(),
            [Finding::new(FindingId::TcpUnreachableAddress, Severity::Info, "2 of 3 addresses unreachable")
                .with_detail(
                    "Connected to [2001:db8::2]:8443 after failing on [2001:db8::1]:8443: timed out after 5s; \
                     192.0.2.1:8443: Connection refused"
                )]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_addresses_fail() {
        let dial = fake(&[("2001:db8::1", "refused"), ("192.0.2.1", "hang")], Duration::ZERO);
        let timeout = Duration::from_millis(1500);
        let err = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, timeout, dial).await.unwrap_err();
        assert_eq!(
            err,
            ConnectError::AllFailed(vec![
                FailedAttempt { addr: sock("[2001:db8::1]:443"), error: refused().into() },
                FailedAttempt { addr: sock("192.0.2.1:443"), error: AttemptError::Timeout(timeout) },
            ])
        );
        assert_eq!(
            err.to_string(),
            "connect: no address reachable ([2001:db8::1]:443: Connection refused; \
             192.0.2.1:443: timed out after 1500ms)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn single_address_fails() {
        let dial = fake(&[("192.0.2.1", "hang")], Duration::ZERO);
        let err = connect_with(&ips(&["192.0.2.1"]), 443, TIMEOUT, dial).await.unwrap_err();
        assert_eq!(err.to_string(), "connect: 192.0.2.1:443: timed out after 5s");
    }

    #[tokio::test]
    async fn no_addresses() {
        let dial = fake(&[], Duration::ZERO);
        let err = connect_with(&[], 443, TIMEOUT, dial).await.unwrap_err();
        assert_eq!(err, ConnectError::NoAddresses);
        assert_eq!(err.to_string(), "connect: no address to connect to");
    }

    #[test]
    fn single_skipped_address_finding_title() {
        let c = Connected {
            stream: (),
            peer: sock("192.0.2.1:443"),
            connect_time: Duration::ZERO,
            failed_attempts: vec![FailedAttempt {
                addr: sock("[2001:db8::1]:443"),
                error: AttemptError::Timeout(TIMEOUT),
            }],
        };
        let findings = c.findings();
        assert_eq!(findings[0].title, "1 of 2 addresses unreachable");
    }

    /// Real sockets on the loopback interface.
    mod real {
        use tokio::net::TcpListener;

        use super::*;

        #[tokio::test]
        async fn connects_to_local_listener() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let c = connect(&ips(&["127.0.0.1"]), port, TIMEOUT).await.unwrap();
            assert_eq!(c.peer, SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port));
            assert_eq!(c.stream.peer_addr().unwrap(), c.peer);
            assert!(c.connect_time < TIMEOUT);
        }

        #[tokio::test]
        async fn closed_port_is_refused() {
            // Bind and drop to obtain a port that is (very likely) closed.
            let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
            let err = connect(&ips(&["127.0.0.1"]), port, TIMEOUT).await.unwrap_err();
            let ConnectError::AllFailed(attempts) = err else { panic!("{err:?}") };
            assert!(
                matches!(attempts[0].error, AttemptError::Io { kind: io::ErrorKind::ConnectionRefused, .. }),
                "{attempts:?}"
            );
        }
    }
}

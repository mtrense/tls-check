//! TCP connection to the first reachable address of the target.

use std::fmt;
use std::future::{self, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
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
    /// Still pending after this long when an address started later connected first (Happy Eyeballs).
    Abandoned(Duration),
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
            AttemptError::Abandoned(after) => {
                write!(f, "no connection after {}, another address connected first", format_duration(*after))
            }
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
        let slow = self.failed_attempts.iter().any(|a| matches!(a.error, AttemptError::Abandoned(_)));
        let what = if slow { "unreachable or slow" } else { "unreachable" };
        vec![
            Finding::new(
                FindingId::TcpUnreachableAddress,
                Severity::Info,
                format!("{failed} of {} addresses {what}", failed + 1),
            )
            .with_detail(format!("Connected to {} after failing on {detail}", self.peer)),
        ]
    }
}

/// Happy Eyeballs "Connection Attempt Delay" (RFC 8305, section 5): how long an attempt may stay
/// unanswered before the next address is tried in parallel.
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Connects to `addresses` on `port`, returning the first successful connection.
///
/// Happy Eyeballs (RFC 8305): addresses are started in the given order — [`crate::resolve`] already
/// interleaves the families —, the next one after [`ATTEMPT_DELAY`] or as soon as the running attempts
/// failed, whichever comes first. Each attempt has its own `timeout`; the first connection wins and
/// cancels the others.
///
/// # Errors
///
/// [`ConnectError`] if `addresses` is empty or no address was reachable.
pub async fn connect(addresses: &[IpAddr], port: u16, timeout: Duration) -> Result<Connected, ConnectError> {
    connect_with(addresses, port, timeout, ATTEMPT_DELAY, TcpStream::connect).await
}

async fn connect_with<S, F, Fut>(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
    attempt_delay: Duration,
    dial: F,
) -> Result<Connected<S>, ConnectError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    if addresses.is_empty() {
        return Err(ConnectError::NoAddresses);
    }
    let addrs: Vec<SocketAddr> = addresses.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
    let mut running = FuturesUnordered::new();
    // Per started attempt (index into `addrs`): start time and, once failed, the error.
    let mut started: Vec<Instant> = Vec::new();
    let mut errors: Vec<Option<AttemptError>> = Vec::new();
    let mut next_start = Instant::now();
    loop {
        let more = started.len() < addrs.len();
        if more && (running.is_empty() || Instant::now() >= next_start) {
            let index = started.len();
            let addr = addrs[index];
            let attempt = time::timeout(timeout, dial(addr));
            started.push(Instant::now());
            errors.push(None);
            running.push(async move { (index, attempt.await) });
            next_start = Instant::now() + attempt_delay;
            continue;
        }
        if running.is_empty() {
            break;
        }
        let delay = async {
            if more {
                time::sleep_until(next_start).await;
            } else {
                future::pending::<()>().await;
            }
        };
        tokio::select! {
            Some((index, result)) = running.next() => match result {
                Ok(Ok(stream)) => {
                    let now = Instant::now();
                    let connect_time = now - started[index];
                    let failed_attempts = errors
                        .into_iter()
                        .zip(started)
                        .enumerate()
                        .filter_map(|(i, (error, start))| match error {
                            Some(error) => Some(FailedAttempt { addr: addrs[i], error }),
                            // Started before the winner and still pending: the preferred address lost.
                            None if i < index => {
                                Some(FailedAttempt { addr: addrs[i], error: AttemptError::Abandoned(now - start) })
                            }
                            None => None,
                        })
                        .collect();
                    return Ok(Connected {
                        stream,
                        peer: addrs[index],
                        connect_time,
                        failed_attempts,
                    });
                }
                Ok(Err(e)) => {
                    errors[index] = Some(e.into());
                    next_start = Instant::now();
                }
                Err(_) => {
                    errors[index] = Some(AttemptError::Timeout(timeout));
                    next_start = Instant::now();
                }
            },
            () = delay => {}
        }
    }
    // Every address was started and has failed.
    let failed =
        addrs.into_iter().zip(errors).filter_map(|(addr, error)| Some(FailedAttempt { addr, error: error? }));
    Err(ConnectError::AllFailed(failed.collect()))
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

    /// Dialer behaving per address: `"ok"` connects after `delay` (`"ok@<ms>"` after `<ms>`), `"refused"`
    /// fails, `"hang"` never answers.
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
                    // `ok@<ms>`: connects after this address' own delay.
                    ok if ok.starts_with("ok@") => {
                        time::sleep(Duration::from_millis(ok[3..].parse().unwrap())).await;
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
        let c = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, TIMEOUT, ATTEMPT_DELAY, dial)
            .await
            .unwrap();
        assert_eq!(c.stream, sock("[2001:db8::1]:443"));
        assert_eq!(c.peer, sock("[2001:db8::1]:443"));
        assert_eq!(c.connect_time, Duration::from_millis(40));
        assert_eq!(c.failed_attempts, Vec::<FailedAttempt>::new());
        assert_eq!(c.findings(), Vec::<Finding>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn races_next_address_after_attempt_delay_and_on_refusal() {
        let dial = fake(
            &[("2001:db8::1", "hang"), ("192.0.2.1", "refused"), ("2001:db8::2", "ok")],
            Duration::from_millis(7),
        );
        let addrs = ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2"]);
        let start = Instant::now();
        let c = connect_with(&addrs, 8443, TIMEOUT, ATTEMPT_DELAY, dial).await.unwrap();
        // 192.0.2.1 starts after the 250 ms attempt delay, is refused at once, so 2001:db8::2 starts
        // immediately and connects 7 ms later — instead of waiting for the 5 s timeout of 2001:db8::1.
        assert_eq!(start.elapsed(), Duration::from_millis(257));
        assert_eq!(c.peer, sock("[2001:db8::2]:8443"));
        // Only the successful attempt is measured.
        assert_eq!(c.connect_time, Duration::from_millis(7));
        assert_eq!(
            c.failed_attempts,
            [
                FailedAttempt {
                    addr: sock("[2001:db8::1]:8443"),
                    error: AttemptError::Abandoned(Duration::from_millis(257)),
                },
                FailedAttempt { addr: sock("192.0.2.1:8443"), error: refused().into() },
            ]
        );
        assert_eq!(
            c.findings(),
            [Finding::new(
                FindingId::TcpUnreachableAddress,
                Severity::Info,
                "2 of 3 addresses unreachable or slow"
            )
            .with_detail(
                "Connected to [2001:db8::2]:8443 after failing on [2001:db8::1]:8443: no connection after \
                     257ms, another address connected first; 192.0.2.1:8443: Connection refused"
            )]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn earlier_address_still_wins_after_next_one_started() {
        let dial = fake(&[("2001:db8::1", "ok@300"), ("192.0.2.1", "ok@100")], Duration::ZERO);
        let c = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, TIMEOUT, ATTEMPT_DELAY, dial)
            .await
            .unwrap();
        // 192.0.2.1 started at 250 ms and would connect at 350 ms; it is dropped, not reported.
        assert_eq!(c.peer, sock("[2001:db8::1]:443"));
        assert_eq!(c.connect_time, Duration::from_millis(300));
        assert_eq!(c.failed_attempts, Vec::<FailedAttempt>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_shorter_than_attempt_delay_starts_next_address_on_timeout() {
        let dial = fake(&[("2001:db8::1", "hang"), ("192.0.2.1", "ok")], Duration::from_millis(7));
        let timeout = Duration::from_millis(100);
        let start = Instant::now();
        let c = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, timeout, ATTEMPT_DELAY, dial)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_millis(107));
        assert_eq!(c.peer, sock("192.0.2.1:443"));
        assert_eq!(
            c.failed_attempts,
            [FailedAttempt { addr: sock("[2001:db8::1]:443"), error: AttemptError::Timeout(timeout) }]
        );
        assert_eq!(c.findings()[0].title, "1 of 2 addresses unreachable");
    }

    #[tokio::test(start_paused = true)]
    async fn hanging_addresses_time_out_concurrently() {
        let dial =
            fake(&[("2001:db8::1", "hang"), ("192.0.2.1", "hang"), ("2001:db8::2", "hang")], Duration::ZERO);
        let addrs = ips(&["2001:db8::1", "192.0.2.1", "2001:db8::2"]);
        let timeout = Duration::from_millis(1500);
        let start = Instant::now();
        let err = connect_with(&addrs, 443, timeout, ATTEMPT_DELAY, dial).await.unwrap_err();
        // Started at 0, 250 and 500 ms, each with its own timeout: 2 s instead of 4.5 s sequentially.
        assert_eq!(start.elapsed(), Duration::from_millis(2000));
        assert_eq!(
            err,
            ConnectError::AllFailed(
                addrs
                    .iter()
                    .map(|&ip| FailedAttempt {
                        addr: SocketAddr::new(ip, 443),
                        error: AttemptError::Timeout(timeout)
                    })
                    .collect()
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_addresses_fail() {
        let dial = fake(&[("2001:db8::1", "refused"), ("192.0.2.1", "hang")], Duration::ZERO);
        let timeout = Duration::from_millis(1500);
        let err = connect_with(&ips(&["2001:db8::1", "192.0.2.1"]), 443, timeout, ATTEMPT_DELAY, dial)
            .await
            .unwrap_err();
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
        let err = connect_with(&ips(&["192.0.2.1"]), 443, TIMEOUT, ATTEMPT_DELAY, dial).await.unwrap_err();
        assert_eq!(err.to_string(), "connect: 192.0.2.1:443: timed out after 5s");
    }

    #[tokio::test]
    async fn no_addresses() {
        let dial = fake(&[], Duration::ZERO);
        let err = connect_with(&[], 443, TIMEOUT, ATTEMPT_DELAY, dial).await.unwrap_err();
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

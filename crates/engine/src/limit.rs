//! A limit on the connections open to the target at the same time (`--max-connections`), shared by every
//! connection of a run: the main handshakes (one per address with `--all-ips`) and the raw probes.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tls_check_net::{ConnectError, Connected};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::Connector;
use crate::progress::{Connection, Event, ProgressSink, Reporter};

/// Wraps a [`Connector`]: a connection waits for a permit before connecting and keeps it until its stream is
/// dropped. The wait does not count against the connect timeout, which starts only once the permit is held.
///
/// Holding a stream while opening another one deadlocks once the limit is reached: close a connection before
/// starting the next step that connects.
///
/// Reports every connection's [`Connection`] events to `progress`: for the single address asked for, or (several
/// addresses) without one until a connection is open.
pub(crate) struct Limited<'a, C> {
    inner: &'a C,
    permits: Arc<Semaphore>,
    progress: Option<&'a ProgressSink>,
}

impl<'a, C> Limited<'a, C> {
    pub(crate) fn new(
        inner: &'a C,
        max_connections: NonZeroUsize,
        progress: Option<&'a ProgressSink>,
    ) -> Self {
        Limited { inner, permits: Arc::new(Semaphore::new(max_connections.get())), progress }
    }
}

impl<C: Connector> Connector for Limited<'_, C> {
    type Stream = Permitted<C::Stream>;

    async fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        timeout: Duration,
    ) -> Result<Connected<Self::Stream>, ConnectError> {
        let asked = match addresses {
            [single] => Some(*single),
            _ => None,
        };
        let reporter = Reporter::new(self.progress, asked);
        reporter.emit(Event::Connection(Connection::Waiting));
        let permit = Arc::clone(&self.permits).acquire_owned().await.expect("the semaphore is never closed");
        reporter.emit(Event::Connection(Connection::Connecting));
        let connected = match self.inner.connect(addresses, port, timeout).await {
            Ok(connected) => connected,
            Err(error) => {
                reporter.emit(Event::Connection(Connection::Failed));
                return Err(error);
            }
        };
        let peer = connected.peer;
        Reporter::new(self.progress, Some(peer.ip())).emit(Event::Connection(Connection::Opened(peer)));
        Ok(Connected {
            stream: Permitted {
                stream: connected.stream,
                _permit: permit,
                closed: self.progress.map(|sink| (sink.clone(), peer)),
            },
            peer: connected.peer,
            connect_time: connected.connect_time,
            failed_attempts: connected.failed_attempts,
        })
    }
}

/// A stream holding its [`Limited`] permit; reports [`Connection::Closed`] when dropped.
pub(crate) struct Permitted<S> {
    stream: S,
    _permit: OwnedSemaphorePermit,
    closed: Option<(ProgressSink, SocketAddr)>,
}

impl<S> Drop for Permitted<S> {
    fn drop(&mut self) {
        if let Some((sink, peer)) = &self.closed {
            Reporter::new(Some(sink), Some(peer.ip())).emit(Event::Connection(Connection::Closed(*peer)));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Permitted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Permitted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use futures_util::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::progress::{Connection, Event, Progress};

    /// Connects every time, to a duplex stream whose other end it keeps; records the timeouts passed.
    #[derive(Default)]
    struct Always {
        servers: Mutex<Vec<DuplexStream>>,
        timeouts: Mutex<Vec<Duration>>,
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Connector for Always {
        type Stream = DuplexStream;

        async fn connect(
            &self,
            _addresses: &[IpAddr],
            port: u16,
            timeout: Duration,
        ) -> Result<Connected<DuplexStream>, ConnectError> {
            let (client, server) = duplex(64);
            self.servers.lock().unwrap().push(server);
            self.timeouts.lock().unwrap().push(timeout);
            Ok(Connected {
                stream: client,
                peer: SocketAddr::from(([192, 0, 2, 1], port)),
                connect_time: Duration::from_millis(4),
                failed_attempts: Vec::new(),
            })
        }
    }

    struct Failing;

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl Connector for Failing {
        type Stream = DuplexStream;

        async fn connect(
            &self,
            _addresses: &[IpAddr],
            _port: u16,
            _timeout: Duration,
        ) -> Result<Connected<DuplexStream>, ConnectError> {
            Err(ConnectError::NoAddresses)
        }
    }

    const TIMEOUT: Duration = Duration::from_secs(3);
    const ADDRESS: [IpAddr; 1] = [IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))];

    fn two() -> NonZeroUsize {
        NonZeroUsize::new(2).unwrap()
    }

    #[tokio::test]
    async fn waits_while_the_limit_is_reached_until_a_stream_is_dropped() {
        let inner = Always::default();
        let limited = Limited::new(&inner, two(), None);

        let first = limited.connect(&ADDRESS, 443, TIMEOUT).await.unwrap();
        let _second = limited.connect(&ADDRESS, 443, TIMEOUT).await.unwrap();
        let mut third = Box::pin(limited.connect(&ADDRESS, 443, TIMEOUT));
        assert!((&mut third).now_or_never().is_none(), "a third connection must wait");
        assert_eq!(inner.timeouts.lock().unwrap().len(), 2, "waiting connections do not connect yet");

        drop(first);
        let third = third.await.unwrap();
        assert_eq!(
            (third.peer, third.connect_time),
            (SocketAddr::from(([192, 0, 2, 1], 443)), Duration::from_millis(4))
        );
        assert_eq!(*inner.timeouts.lock().unwrap(), [TIMEOUT; 3]);
    }

    #[tokio::test]
    async fn a_failed_connection_returns_its_permit() {
        let limited = Limited::new(&Failing, NonZeroUsize::MIN, None);

        assert!(limited.connect(&ADDRESS, 443, TIMEOUT).await.is_err());
        let next = limited.connect(&ADDRESS, 443, TIMEOUT).now_or_never();
        assert!(matches!(next, Some(Err(ConnectError::NoAddresses))), "the permit is free again");
    }

    #[tokio::test]
    async fn reports_every_connection() {
        let (sink, events) = crate::progress::tests::collecting();
        let inner = Always::default();
        let limited = Limited::new(&inner, NonZeroUsize::MIN, Some(&sink));
        let two_addresses = [ADDRESS[0], IpAddr::from([192, 0, 2, 2])];

        let first = limited.connect(&ADDRESS, 443, TIMEOUT).await.unwrap();
        let mut second = Box::pin(limited.connect(&two_addresses, 443, TIMEOUT));
        assert!((&mut second).now_or_never().is_none(), "waits");
        drop(first);
        drop(second.await.unwrap());
        let failing = Limited::new(&Failing, NonZeroUsize::MIN, Some(&sink));
        assert!(failing.connect(&ADDRESS, 443, TIMEOUT).await.is_err());

        let peer = SocketAddr::from(([192, 0, 2, 1], 443));
        let at = |endpoint, connection| Progress { endpoint, event: Event::Connection(connection) };
        let ip = Some(ADDRESS[0]);
        assert_eq!(
            *events.lock().unwrap(),
            [
                at(ip, Connection::Waiting),
                at(ip, Connection::Connecting),
                at(ip, Connection::Opened(peer)),
                // several addresses: which one is not known before connecting
                at(None, Connection::Waiting),
                at(ip, Connection::Closed(peer)),
                at(None, Connection::Connecting),
                at(ip, Connection::Opened(peer)),
                at(ip, Connection::Closed(peer)),
                at(ip, Connection::Waiting),
                at(ip, Connection::Connecting),
                at(ip, Connection::Failed),
            ]
        );
    }

    #[tokio::test]
    async fn the_stream_passes_data_through() {
        let inner = Always::default();
        let limited = Limited::new(&inner, NonZeroUsize::MIN, None);
        let mut stream = limited.connect(&ADDRESS, 443, TIMEOUT).await.unwrap().stream;
        let mut server = inner.servers.lock().unwrap().pop().unwrap();

        assert_eq!(stream.is_write_vectored(), server.is_write_vectored());
        stream.write_all(b"hello").await.unwrap();
        assert_eq!(stream.write_vectored(&[io::IoSlice::new(b"!")]).await.unwrap(), 1);
        stream.flush().await.unwrap();
        let mut received = [0; 6];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello!");

        server.write_all(b"back").await.unwrap();
        let mut answer = [0; 4];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"back");

        stream.shutdown().await.unwrap();
        assert_eq!(server.read(&mut answer).await.unwrap(), 0, "shut down");
    }
}

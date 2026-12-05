//! A limit on the connections open to the target at the same time (`--max-connections`), shared by every
//! connection of a run: the main handshakes (one per address with `--all-ips`) and the raw probes.

use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tls_check_net::{ConnectError, Connected};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::Connector;

/// Wraps a [`Connector`]: a connection waits for a permit before connecting and keeps it until its stream is
/// dropped. The wait does not count against the connect timeout, which starts only once the permit is held.
///
/// Holding a stream while opening another one deadlocks once the limit is reached: close a connection before
/// starting the next step that connects.
pub(crate) struct Limited<'a, C> {
    inner: &'a C,
    permits: Arc<Semaphore>,
}

impl<'a, C> Limited<'a, C> {
    pub(crate) fn new(inner: &'a C, max_connections: NonZeroUsize) -> Self {
        Limited { inner, permits: Arc::new(Semaphore::new(max_connections.get())) }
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
        let permit = Arc::clone(&self.permits).acquire_owned().await.expect("the semaphore is never closed");
        let connected = self.inner.connect(addresses, port, timeout).await?;
        Ok(Connected {
            stream: Permitted { stream: connected.stream, _permit: permit },
            peer: connected.peer,
            connect_time: connected.connect_time,
            failed_attempts: connected.failed_attempts,
        })
    }
}

/// A stream holding its [`Limited`] permit.
pub(crate) struct Permitted<S> {
    stream: S,
    _permit: OwnedSemaphorePermit,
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
    use std::net::SocketAddr;
    use std::sync::Mutex;

    use futures_util::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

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
        let limited = Limited::new(&inner, two());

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
        let limited = Limited::new(&Failing, NonZeroUsize::MIN);

        assert!(limited.connect(&ADDRESS, 443, TIMEOUT).await.is_err());
        let next = limited.connect(&ADDRESS, 443, TIMEOUT).now_or_never();
        assert!(matches!(next, Some(Err(ConnectError::NoAddresses))), "the permit is free again");
    }

    #[tokio::test]
    async fn the_stream_passes_data_through() {
        let inner = Always::default();
        let limited = Limited::new(&inner, NonZeroUsize::MIN);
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

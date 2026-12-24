//! Tokio `AsyncRead`/`AsyncWrite` adaptation over blocking streams.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hvproxy_proto::guid::HvGuid;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::{HvListener, HvStream};

/// Size of the buffer used for each blocking `recv` call on the reader thread.
const READ_BUF_SIZE: usize = 32 * 1024;
/// Capacity of the reader thread -> async reader channel.
const READ_CHANNEL_CAPACITY: usize = 16;
/// Capacity of the async writer -> writer thread channel.
const WRITE_CHANNEL_CAPACITY: usize = 16;
/// Capacity of the accept thread -> async listener channel.
const ACCEPT_CHANNEL_CAPACITY: usize = 64;

/// Blocking stream operations needed by [`AsyncHvStream`].
pub trait BlockingStream: Send + Sync + 'static {
    /// Reads up to `buf.len()` bytes; `Ok(0)` means the peer closed the stream.
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// Writes all of `buf`.
    fn send_all(&self, buf: &[u8]) -> io::Result<()>;
    /// Shuts down the write half of the stream.
    fn shutdown_send(&self) -> io::Result<()>;
    /// Shuts down both directions of the stream.
    fn shutdown_both(&self) -> io::Result<()>;
}

impl BlockingStream for HvStream {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        HvStream::recv(self, buf)
    }

    fn send_all(&self, buf: &[u8]) -> io::Result<()> {
        HvStream::send_all(self, buf)
    }

    fn shutdown_send(&self) -> io::Result<()> {
        HvStream::shutdown_send(self)
    }

    fn shutdown_both(&self) -> io::Result<()> {
        HvStream::shutdown_both(self)
    }
}

enum WriteCmd {
    Data(Vec<u8>),
    Shutdown,
}

struct Segment {
    data: Vec<u8>,
    offset: usize,
}

/// Pending capacity reservation on the write channel; polled to completion
/// across calls (tokio's `Sender` has no public `poll_reserve`, but
/// `reserve_owned` yields a `'static` future we can keep alive between polls).
type ReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<WriteCmd>, mpsc::error::SendError<()>>> + Send,
    >,
>;

/// Async wrapper around a blocking Hyper-V stream.
///
/// A reader thread performs blocking `recv` calls and feeds chunks through a
/// bounded channel; a writer thread drains write commands and performs
/// blocking `send_all`/`shutdown_send` calls.
pub struct AsyncHvStream<S: BlockingStream = HvStream> {
    inner: Arc<S>,
    read_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    write_tx: mpsc::Sender<WriteCmd>,
    reserve: Option<ReserveFuture>,
    segment: Option<Segment>,
    eof: bool,
    shutdown_sent: bool,
}

impl<S: BlockingStream> AsyncHvStream<S> {
    /// Wraps a blocking stream, spawning dedicated reader and writer threads.
    pub fn new(stream: S) -> io::Result<Self> {
        let inner = Arc::new(stream);
        let (read_tx, read_rx) = mpsc::channel::<io::Result<Vec<u8>>>(READ_CHANNEL_CAPACITY);
        let (write_tx, mut write_rx) = mpsc::channel::<WriteCmd>(WRITE_CHANNEL_CAPACITY);

        let read_inner = Arc::clone(&inner);
        std::thread::Builder::new()
            .name("hvproxy-hvsock-read".into())
            .spawn(move || loop {
                let mut buf = vec![0u8; READ_BUF_SIZE];
                match read_inner.recv(&mut buf) {
                    Ok(0) => {
                        let _ = read_tx.blocking_send(Ok(Vec::new()));
                        break;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        if read_tx.blocking_send(Ok(buf)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = read_tx.blocking_send(Err(e));
                        break;
                    }
                }
            })?;

        let write_inner = Arc::clone(&inner);
        let write_spawned = std::thread::Builder::new()
            .name("hvproxy-hvsock-write".into())
            .spawn(move || {
                while let Some(cmd) = write_rx.blocking_recv() {
                    match cmd {
                        WriteCmd::Data(data) => {
                            if write_inner.send_all(&data).is_err() {
                                break;
                            }
                        }
                        WriteCmd::Shutdown => {
                            let _ = write_inner.shutdown_send();
                            break;
                        }
                    }
                }
            });
        if let Err(e) = write_spawned {
            let _ = inner.shutdown_both();
            return Err(e);
        }

        Ok(Self {
            inner,
            read_rx,
            write_tx,
            reserve: None,
            segment: None,
            eof: false,
            shutdown_sent: false,
        })
    }

    /// Invokes `f` with a reference to the wrapped blocking stream.
    pub fn with_inner<R>(&self, f: impl FnOnce(&S) -> R) -> R {
        f(&self.inner)
    }

    /// Polls for capacity on the write channel, keeping a pending reservation
    /// alive across polls so the waker is not lost when the channel is full.
    fn poll_reserve(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<mpsc::OwnedPermit<WriteCmd>, mpsc::error::SendError<()>>> {
        if self.reserve.is_none() {
            self.reserve = Some(Box::pin(self.write_tx.clone().reserve_owned()));
        }
        let poll = self
            .reserve
            .as_mut()
            .expect("reservation future is present")
            .as_mut()
            .poll(cx);
        match poll {
            Poll::Ready(result) => {
                self.reserve = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncHvStream<HvStream> {
    /// Returns the VM ID of the connected peer, if available.
    pub fn peer_vmid(&self) -> Option<HvGuid> {
        self.with_inner(|s| s.peer_vmid())
    }
}

// Compile-time check of the trait bounds required by the async adapter interface.
const _: fn() = || {
    fn assert_unpin_send<T: Unpin + Send>() {}
    assert_unpin_send::<AsyncHvStream>();
};

impl<S: BlockingStream> AsyncRead for AsyncHvStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(segment) = this.segment.as_mut() {
                let remaining = &segment.data[segment.offset..];
                if !remaining.is_empty() {
                    let n = remaining.len().min(buf.remaining());
                    buf.put_slice(&remaining[..n]);
                    segment.offset += n;
                    if segment.offset >= segment.data.len() {
                        this.segment = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                this.segment = None;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.read_rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.segment = Some(Segment { data, offset: 0 });
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: BlockingStream> AsyncWrite for AsyncHvStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_reserve(cx) {
            Poll::Ready(Ok(permit)) => {
                permit.send(WriteCmd::Data(buf.to_vec()));
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        match this.poll_reserve(cx) {
            Poll::Ready(Ok(permit)) => {
                permit.send(WriteCmd::Shutdown);
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: BlockingStream> Drop for AsyncHvStream<S> {
    fn drop(&mut self) {
        let _ = self.inner.shutdown_both();
    }
}

/// Async wrapper around a blocking Hyper-V listener.
pub struct AsyncHvListener {
    rx: mpsc::Receiver<io::Result<AsyncHvStream<HvStream>>>,
}

impl AsyncHvListener {
    /// Binds a listener for `service_guid` and starts accepting connections on a
    /// dedicated thread.
    ///
    /// Transient `accept` failures (for example a peer that resets while being
    /// accepted) must not tear down the listener: the thread retries with a
    /// backoff and keeps the bound socket alive, forwarding each failure to the
    /// caller as one `accept()` error.
    pub fn bind(service_guid: HvGuid) -> io::Result<Self> {
        let listener = Arc::new(HvListener::bind(service_guid)?);
        let (tx, rx) =
            mpsc::channel::<io::Result<AsyncHvStream<HvStream>>>(ACCEPT_CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name("hvproxy-hvsock-accept".into())
            .spawn(move || {
                const INITIAL_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);
                const MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);
                let mut backoff = INITIAL_BACKOFF;
                loop {
                    match listener.accept() {
                        Ok(stream) => {
                            backoff = INITIAL_BACKOFF;
                            match AsyncHvStream::new(stream) {
                                Ok(stream) => {
                                    if tx.blocking_send(Ok(stream)).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    if tx.blocking_send(Err(e)).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if tx.blocking_send(Err(e)).is_err() {
                                break;
                            }
                            std::thread::sleep(backoff);
                            backoff = (backoff * 2).min(MAX_BACKOFF);
                        }
                    }
                }
            })?;
        Ok(Self { rx })
    }

    /// Accepts the next incoming connection.
    pub async fn accept(&mut self) -> io::Result<AsyncHvStream<HvStream>> {
        self.rx.recv().await.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "listener accept thread terminated",
            )
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TcpBlocking(std::net::TcpStream);
    impl BlockingStream for TcpBlocking {
        fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            use std::io::Read;
            (&self.0).read(buf)
        }
        fn send_all(&self, buf: &[u8]) -> std::io::Result<()> {
            use std::io::Write;
            (&self.0).write_all(buf)
        }
        fn shutdown_send(&self) -> std::io::Result<()> {
            self.0.shutdown(std::net::Shutdown::Write)
        }
        fn shutdown_both(&self) -> std::io::Result<()> {
            self.0.shutdown(std::net::Shutdown::Both)
        }
    }
    fn tcp_pair() -> (TcpBlocking, TcpBlocking) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let t = std::thread::spawn(move || l.accept().unwrap().0);
        let c = std::net::TcpStream::connect(a).unwrap();
        (TcpBlocking(c), TcpBlocking(t.join().unwrap()))
    }

    #[tokio::test]
    async fn roundtrip_large_payload_and_half_close() {
        let (a, b) = tcp_pair();
        let client = AsyncHvStream::new(a).unwrap();
        let server = AsyncHvStream::new(b).unwrap();
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut sr, mut sw) = tokio::io::split(server);
        let sreader = tokio::spawn(async move {
            let mut v = Vec::new();
            sr.read_to_end(&mut v).await.unwrap();
            v
        });
        let creader = tokio::spawn(async move {
            let mut v = Vec::new();
            cr.read_to_end(&mut v).await.unwrap();
            v
        });
        cw.write_all(b"hello").await.unwrap();
        cw.shutdown().await.unwrap();
        sw.write_all(&vec![7u8; 200_000]).await.unwrap(); // 跨多个 8 KiB 块，验证背压
        sw.shutdown().await.unwrap();
        assert_eq!(sreader.await.unwrap(), b"hello");
        let got = creader.await.unwrap();
        assert_eq!(got.len(), 200_000);
        assert!(got.iter().all(|&x| x == 7));
    }

    #[tokio::test]
    async fn read_returns_zero_when_peer_closes() {
        let (a, b) = tcp_pair();
        let mut client = AsyncHvStream::new(a).unwrap();
        let server = AsyncHvStream::new(b).unwrap();
        drop(server); // shutdown_both → client 读到 EOF
        let mut buf = [0u8; 8];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
    }
}

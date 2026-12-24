//! Blocking `AF_HYPERV` socket wrapper.

#[cfg(not(windows))]
compile_error!("hvproxy-hvsock requires Windows (AF_HYPERV via WinSock)");

#[cfg(windows)]
pub mod async_io;
#[cfg(windows)]
pub mod raw;

#[cfg(windows)]
pub use async_io::{AsyncHvListener, AsyncHvStream, BlockingStream};

#[cfg(windows)]
use std::io;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use hvproxy_proto::guid::HvGuid;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{SD_BOTH, SD_SEND};

#[cfg(windows)]
use raw::RawSocket;

/// Blocking Hyper-V socket listener bound to a service GUID.
#[cfg(windows)]
pub struct HvListener {
    raw: Arc<RawSocket>,
}

#[cfg(windows)]
impl HvListener {
    /// Binds a listener for `service_guid` and starts accepting connections.
    pub fn bind(service_guid: HvGuid) -> io::Result<Self> {
        raw::ensure_wsa_started()?;
        let sock = RawSocket::socket()?;
        sock.bind(&HvGuid::ZERO, &service_guid)?;
        sock.listen(128)?;
        Ok(Self {
            raw: Arc::new(sock),
        })
    }

    /// Blocks until a peer connects, returning the connected stream.
    pub fn accept(&self) -> io::Result<HvStream> {
        let sock = self.raw.accept()?;
        Ok(HvStream {
            raw: Arc::new(sock),
        })
    }
}

/// Blocking Hyper-V socket stream.
#[cfg(windows)]
pub struct HvStream {
    raw: Arc<RawSocket>,
}

#[cfg(windows)]
impl HvStream {
    /// Connects to the service GUID on the given VM, with a connect timeout.
    pub fn connect(vmid: HvGuid, service_guid: HvGuid, timeout: Duration) -> io::Result<Self> {
        raw::ensure_wsa_started()?;
        let sock = RawSocket::socket()?;
        sock.connect(&vmid, &service_guid, timeout)?;
        Ok(Self {
            raw: Arc::new(sock),
        })
    }

    /// Returns the VM ID of the connected peer, if available.
    pub fn peer_vmid(&self) -> Option<HvGuid> {
        self.raw.peer_vmid()
    }

    /// Reads up to `buf.len()` bytes; `Ok(0)` means the peer closed the stream.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.raw.recv(buf)
    }

    /// Writes all of `buf`, looping until every byte has been sent.
    pub fn send_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut sent = 0;
        while sent < buf.len() {
            let n = self.raw.send(&buf[sent..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Hyper-V socket send returned 0",
                ));
            }
            sent += n;
        }
        Ok(())
    }

    /// Shuts down the write half of the stream.
    pub fn shutdown_send(&self) -> io::Result<()> {
        self.raw.shutdown(SD_SEND)
    }

    /// Shuts down both directions of the stream.
    pub fn shutdown_both(&self) -> io::Result<()> {
        self.raw.shutdown(SD_BOTH)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use hvproxy_proto::guid::HvGuid;

    #[test]
    #[ignore = "需要 AF_HYPERV 回环可用；用 cargo test -p hvproxy-hvsock -- --ignored 手动执行"]
    fn hvsock_loopback_echo() {
        let svc = hvproxy_proto::consts::default_service_guid();
        let listener = HvListener::bind(svc).expect("bind 失败（检查是否需要管理员权限）");
        let h = std::thread::spawn(move || {
            let s = listener.accept().unwrap();
            let mut buf = [0u8; 4];
            let mut n = 0;
            while n < 4 {
                let k = s.recv(&mut buf[n..]).unwrap();
                assert!(k > 0, "unexpected eof");
                n += k;
            }
            s.send_all(&buf).unwrap();
            s.shutdown_send().unwrap();
        });
        let c =
            HvStream::connect(HvGuid::LOOPBACK, svc, std::time::Duration::from_secs(5)).unwrap();
        c.send_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        let mut n = 0;
        while n < 4 {
            let k = c.recv(&mut buf[n..]).unwrap();
            assert!(k > 0, "unexpected eof");
            n += k;
        }
        assert_eq!(&buf, b"ping");
        h.join().unwrap();
    }
}

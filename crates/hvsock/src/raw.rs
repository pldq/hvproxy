//! Low-level WinSock FFI for `AF_HYPERV` sockets.

use std::io;
use std::mem;
use std::ptr;
use std::sync::OnceLock;
use std::time::Duration;

use hvproxy_proto::guid::HvGuid;
use windows_sys::Win32::Networking::WinSock as ws;

/// Hyper-V socket address family (`AF_HYPERV`), not defined by windows-sys.
pub const AF_HYPERV: i32 = 34;
/// Raw Hyper-V socket protocol (`HV_PROTOCOL_RAW`), not defined by windows-sys.
pub const HV_PROTOCOL_RAW: i32 = 1;
/// `HVSOCKET_CONNECT_TIMEOUT` socket option, not defined by windows-sys.
pub const HVSOCKET_CONNECT_TIMEOUT: i32 = 0x01;

/// Maximum connect timeout accepted by the Hyper-V socket provider (300 s).
const MAX_CONNECT_TIMEOUT_MS: u128 = 300_000;

/// Size of the `SOCKADDR_HV` wire layout: family, reserved, VmId, ServiceId.
const SOCKADDR_HV_LEN: i32 = 36;

static WSA: OnceLock<Result<(), i32>> = OnceLock::new();

/// Initializes WinSock once per process.
pub(crate) fn ensure_wsa_started() -> io::Result<()> {
    match WSA.get_or_init(|| {
        let mut wsadata: ws::WSADATA = unsafe { mem::zeroed() };
        let rc = unsafe { ws::WSAStartup(0x0202, &mut wsadata) };
        if rc != 0 {
            Err(unsafe { ws::WSAGetLastError() })
        } else {
            Ok(())
        }
    }) {
        Ok(()) => Ok(()),
        Err(code) => Err(io::Error::from_raw_os_error(*code)),
    }
}

/// Builds a `SOCKADDR_HV` layout for the given VM and service GUIDs.
pub fn sockaddr_hv(vmid: &HvGuid, service_id: &HvGuid) -> [u8; 36] {
    let mut buf = [0u8; 36];
    buf[0..2].copy_from_slice(&(AF_HYPERV as u16).to_le_bytes());
    // buf[2..4] is the reserved field and stays zero.
    buf[4..20].copy_from_slice(&vmid.to_bytes_le());
    buf[20..36].copy_from_slice(&service_id.to_bytes_le());
    buf
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
}

/// Owned WinSock socket handle. Always valid; closed on drop.
pub(crate) struct RawSocket {
    handle: ws::SOCKET,
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        unsafe {
            ws::closesocket(self.handle);
        }
    }
}

impl RawSocket {
    pub(crate) fn socket() -> io::Result<Self> {
        let handle = unsafe { ws::socket(AF_HYPERV, ws::SOCK_STREAM, HV_PROTOCOL_RAW) };
        if handle == ws::INVALID_SOCKET {
            return Err(last_error());
        }
        Ok(Self { handle })
    }

    pub(crate) fn bind(&self, vmid: &HvGuid, service_id: &HvGuid) -> io::Result<()> {
        let addr = sockaddr_hv(vmid, service_id);
        let rc = unsafe {
            ws::bind(
                self.handle,
                addr.as_ptr() as *const ws::SOCKADDR,
                SOCKADDR_HV_LEN,
            )
        };
        if rc == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    pub(crate) fn listen(&self, backlog: i32) -> io::Result<()> {
        let rc = unsafe { ws::listen(self.handle, backlog) };
        if rc == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    pub(crate) fn accept(&self) -> io::Result<Self> {
        let handle = unsafe { ws::accept(self.handle, ptr::null_mut(), ptr::null_mut()) };
        if handle == ws::INVALID_SOCKET {
            return Err(last_error());
        }
        Ok(Self { handle })
    }

    pub(crate) fn connect(
        &self,
        vmid: &HvGuid,
        service_id: &HvGuid,
        timeout: Duration,
    ) -> io::Result<()> {
        let timeout_ms: u32 = timeout
            .as_millis()
            .min(MAX_CONNECT_TIMEOUT_MS)
            .try_into()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Hyper-V socket connect timeout",
                )
            })?;
        let rc = unsafe {
            ws::setsockopt(
                self.handle,
                HV_PROTOCOL_RAW,
                HVSOCKET_CONNECT_TIMEOUT,
                &timeout_ms as *const u32 as *const u8,
                mem::size_of::<u32>() as i32,
            )
        };
        if rc == ws::SOCKET_ERROR {
            return Err(last_error());
        }

        let addr = sockaddr_hv(vmid, service_id);
        let rc = unsafe {
            ws::connect(
                self.handle,
                addr.as_ptr() as *const ws::SOCKADDR,
                SOCKADDR_HV_LEN,
            )
        };
        if rc == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    pub(crate) fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let len = i32::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "buffer too large"))?;
        let n = unsafe { ws::recv(self.handle, buf.as_mut_ptr(), len, 0) };
        if n == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(n as usize)
    }

    pub(crate) fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let len = i32::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "buffer too large"))?;
        let n = unsafe { ws::send(self.handle, buf.as_ptr(), len, 0) };
        if n == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(n as usize)
    }

    pub(crate) fn shutdown(&self, how: i32) -> io::Result<()> {
        let rc = unsafe { ws::shutdown(self.handle, how) };
        if rc == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    pub(crate) fn peer_vmid(&self) -> Option<HvGuid> {
        let mut buf = [0u8; 128];
        let mut addrlen = buf.len() as i32;
        let rc = unsafe {
            ws::getpeername(
                self.handle,
                buf.as_mut_ptr() as *mut ws::SOCKADDR,
                &mut addrlen,
            )
        };
        if rc == ws::SOCKET_ERROR || addrlen < SOCKADDR_HV_LEN {
            return None;
        }
        let family = u16::from_le_bytes([buf[0], buf[1]]);
        if i32::from(family) != AF_HYPERV {
            return None;
        }
        let vmid: [u8; 16] = buf[4..20].try_into().ok()?;
        Some(HvGuid::from_bytes_le(vmid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_hv_layout() {
        let vm = HvGuid::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let svc = HvGuid::parse("8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30").unwrap();
        let b = super::sockaddr_hv(&vm, &svc);
        assert_eq!(&b[0..2], &[34, 0]);
        assert_eq!(&b[2..4], &[0, 0]);
        assert_eq!(
            &b[4..20],
            &[
                0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(HvGuid::from_bytes_le(b[20..36].try_into().unwrap()), svc);
    }
}

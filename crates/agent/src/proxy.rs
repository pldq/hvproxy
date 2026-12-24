use std::io;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hvproxy_proto::consts::{
    MAX_HTTP_REQUEST_HEADER, STREAM_KIND_LOCAL_TUNNEL, TUNNEL_STATUS_TIMEOUT,
};
use hvproxy_proto::tunnel::{TunnelRequest, TunnelStatus};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::http::{find_header_end, parse_request_head, ProxyRequest};
use crate::logs::LogForwarder;

/// Overall budget for reading and parsing the client's HTTP request head.
pub const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Budget for opening a new yamux stream over the tunnel.
pub const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// Holds the yamux control handle of the currently active tunnel session.
#[derive(Default)]
pub struct TunnelOpener {
    control: Mutex<Option<tokio_yamux::Control>>,
}

impl TunnelOpener {
    pub fn new() -> Self {
        Self {
            control: Mutex::new(None),
        }
    }

    pub fn set(&self, control: Option<tokio_yamux::Control>) {
        let mut guard = self.control.lock().unwrap_or_else(|e| e.into_inner());
        *guard = control;
    }

    pub fn is_connected(&self) -> bool {
        self.control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub async fn open(&self) -> Option<tokio_yamux::StreamHandle> {
        // Clone the control handle under the lock; never hold the std guard across `.await`.
        let mut control = {
            let guard = self.control.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()?
        };
        match tokio::time::timeout(OPEN_STREAM_TIMEOUT, control.open_stream()).await {
            Ok(Ok(stream)) => Some(stream),
            _ => None,
        }
    }
}

/// Local-side connection counters for an agent listener.
pub struct LocalStats {
    pub started: Instant,
    pub active_local_conns: AtomicU32,
    pub total_local_conns: AtomicU64,
    pub total_errors: AtomicU64,
}

impl LocalStats {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            active_local_conns: AtomicU32::new(0),
            total_local_conns: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
        }
    }

    pub fn conn_guard(self: &Arc<Self>) -> ActiveGuard {
        self.active_local_conns.fetch_add(1, Ordering::Relaxed);
        self.total_local_conns.fetch_add(1, Ordering::Relaxed);
        ActiveGuard {
            stats: Arc::clone(self),
        }
    }

    pub fn error(&self) {
        self.total_errors.fetch_add(1, Ordering::Relaxed);
    }
}

impl Default for LocalStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Decrements `active_local_conns` when the client connection ends.
pub struct ActiveGuard {
    stats: Arc<LocalStats>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let counter = &self.stats.active_local_conns;
        let mut cur = counter.load(Ordering::Relaxed);
        while cur > 0 {
            match counter.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Shared state passed to each client connection handler.
#[derive(Clone)]
pub struct ProxyCtx {
    pub opener: Arc<TunnelOpener>,
    pub stats: Arc<LocalStats>,
    pub logs: LogForwarder,
}

/// Errors from reading the client's HTTP request head.
#[derive(Debug)]
pub enum HeadError {
    Timeout,
    TooLarge,
    Io(io::Error),
}

/// Reads from `r` until `\r\n\r\n` is seen, returning `(head_including_terminator, leftover)`.
pub async fn read_request_head<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    match tokio::time::timeout(HEAD_READ_TIMEOUT, read_request_head_inner(r)).await {
        Ok(result) => result,
        Err(_) => Err(HeadError::Timeout),
    }
}

async fn read_request_head_inner<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = r.read(&mut chunk).await.map_err(HeadError::Io)?;
        if n == 0 {
            return Err(HeadError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before request head completed",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            if pos + 4 > MAX_HTTP_REQUEST_HEADER {
                return Err(HeadError::TooLarge);
            }
            return Ok((buf[..pos + 4].to_vec(), buf[pos + 4..].to_vec()));
        }
        if buf.len() > MAX_HTTP_REQUEST_HEADER {
            return Err(HeadError::TooLarge);
        }
    }
}

/// Handles one local client connection: parse the request, open a tunnel stream,
/// negotiate the host-side status and proxy bytes bidirectionally.
pub async fn handle_client(mut stream: TcpStream, ctx: ProxyCtx, rule_id: String) {
    let _guard = ctx.stats.conn_guard();

    let (head, leftover) = match read_request_head(&mut stream).await {
        Ok(parts) => parts,
        Err(e) => {
            ctx.stats.error();
            ctx.logs.warn(format!("proxy 400: {e:?}"));
            write_400(&mut stream).await;
            return;
        }
    };

    let req = match parse_request_head(&head) {
        Ok(req) => req,
        Err(e) => {
            ctx.stats.error();
            ctx.logs.warn(format!("proxy 400: {e:?}"));
            write_400(&mut stream).await;
            return;
        }
    };

    let target = req.target().clone();
    let label = if matches!(req, ProxyRequest::Connect { .. }) {
        "CONNECT"
    } else {
        "HTTP"
    };

    let Some(mut tunnel) = ctx.opener.open().await else {
        ctx.stats.error();
        ctx.logs.warn(format!(
            "proxy 502 {label} {}: host offline",
            target.host_port_string()
        ));
        write_502(&mut stream, "no status").await;
        return;
    };

    let mut hdr = Vec::new();
    if let Err(e) = target.encode_header_with_kind_and_rule(
        hvproxy_proto::consts::STREAM_KIND_TUNNEL,
        Some(&rule_id),
        &mut hdr,
    ) {
        ctx.stats.error();
        ctx.logs.warn(format!("proxy 400: {e:?}"));
        write_400(&mut stream).await;
        return;
    }
    if let Err(e) = tunnel.write_all(&hdr).await {
        ctx.stats.error();
        ctx.logs.warn(format!(
            "proxy 502 {label} {}: no status: {e}",
            target.host_port_string()
        ));
        write_502(&mut stream, "no status").await;
        return;
    }

    let status = match tokio::time::timeout(TUNNEL_STATUS_TIMEOUT, tunnel.read_u8()).await {
        Ok(Ok(byte)) => TunnelStatus::from_byte(byte),
        _ => None,
    };
    if !matches!(status, Some(TunnelStatus::Ok)) {
        let status_text = status_text(status);
        ctx.stats.error();
        ctx.logs.warn(format!(
            "proxy 502 {label} {}: {status_text}",
            target.host_port_string()
        ));
        write_502(&mut stream, status_text).await;
        return;
    }

    match &req {
        ProxyRequest::Connect { .. } => {
            if stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: hvproxy\r\n\r\n")
                .await
                .is_err()
            {
                ctx.stats.error();
                return;
            }
        }
        ProxyRequest::Http { rewritten_head, .. } => {
            if tunnel.write_all(rewritten_head).await.is_err() {
                ctx.stats.error();
                return;
            }
        }
    }
    if !leftover.is_empty() && tunnel.write_all(&leftover).await.is_err() {
        ctx.stats.error();
        return;
    }

    if let Err(e) = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await {
        ctx.stats.error();
        ctx.logs
            .warn(format!("proxy {label} {}: {e}", target.host_port_string()));
    }
}

/// Handles one remote-port-forward connection: every accepted TCP connection
/// is forwarded as-is to the fixed `target` on the host side.
pub async fn handle_local_client(
    mut stream: TcpStream,
    ctx: ProxyCtx,
    target: TunnelRequest,
    rule_id: String,
) {
    let _guard = ctx.stats.conn_guard();
    let label = target.host_port_string();

    let Some(mut tunnel) = ctx.opener.open().await else {
        ctx.stats.error();
        ctx.logs
            .warn(format!("remote forward {label}: host offline"));
        let _ = stream.shutdown().await;
        return;
    };

    let mut hdr = Vec::new();
    if let Err(e) =
        target.encode_header_with_kind_and_rule(STREAM_KIND_LOCAL_TUNNEL, Some(&rule_id), &mut hdr)
    {
        ctx.stats.error();
        ctx.logs
            .warn(format!("remote forward {label}: invalid target: {e:?}"));
        let _ = tunnel.shutdown().await;
        let _ = stream.shutdown().await;
        return;
    }
    if let Err(e) = tunnel.write_all(&hdr).await {
        ctx.stats.error();
        ctx.logs
            .warn(format!("remote forward {label}: no status: {e}"));
        let _ = stream.shutdown().await;
        return;
    }

    let status = match tokio::time::timeout(TUNNEL_STATUS_TIMEOUT, tunnel.read_u8()).await {
        Ok(Ok(byte)) => TunnelStatus::from_byte(byte),
        _ => None,
    };
    if !matches!(status, Some(TunnelStatus::Ok)) {
        let status_text = status_text(status);
        ctx.stats.error();
        ctx.logs
            .warn(format!("remote forward {label}: {status_text}"));
        let _ = tunnel.shutdown().await;
        let _ = stream.shutdown().await;
        return;
    }

    if let Err(e) = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await {
        ctx.stats.error();
        ctx.logs.warn(format!("remote forward {label}: {e}"));
    }
}

fn status_text(status: Option<TunnelStatus>) -> &'static str {
    match status {
        Some(TunnelStatus::ConnectFailed) => "connect_failed",
        Some(TunnelStatus::InvalidRequest) => "invalid_request",
        Some(TunnelStatus::Timeout) => "timeout",
        Some(TunnelStatus::PolicyDenied) => "policy_denied",
        _ => "no status",
    }
}

async fn write_400(stream: &mut TcpStream) {
    let _ = stream
        .write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
        )
        .await;
    let _ = stream.shutdown().await;
}

async fn write_502(stream: &mut TcpStream, status_text: &str) {
    let body = format!("bad gateway: {status_text}");
    let response = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn offline_ctx() -> ProxyCtx {
        ProxyCtx {
            opener: Arc::new(TunnelOpener::new()),
            stats: Arc::new(LocalStats::new()),
            logs: LogForwarder::new(16).0,
        }
    }

    #[tokio::test]
    async fn read_request_head_handles_fragmentation_and_leftover() {
        let (mut w, mut r) = tokio::io::duplex(1024);
        let head = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut split = Vec::new();
        split.extend_from_slice(&head[..10]);
        split.extend_from_slice(&head[10..30]);
        split.extend_from_slice(&head[30..]);
        split.extend_from_slice(b"BODY");
        let writer = tokio::spawn(async move {
            w.write_all(&split[..10]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            w.write_all(&split[10..30]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            w.write_all(&split[30..]).await.unwrap();
            w
        });
        let (got_head, leftover) = read_request_head(&mut r).await.unwrap();
        assert_eq!(got_head, head);
        assert_eq!(leftover, b"BODY");
        let _w = writer.await.unwrap();
    }

    #[tokio::test]
    async fn read_request_head_rejects_oversize() {
        let (mut w, mut r) = tokio::io::duplex(16 * 1024);
        let writer = tokio::spawn(async move {
            let _ = w.write_all(&vec![b'a'; MAX_HTTP_REQUEST_HEADER + 1]).await;
            w
        });
        assert!(matches!(
            read_request_head(&mut r).await,
            Err(HeadError::TooLarge)
        ));
        writer.abort();
    }

    #[tokio::test]
    async fn read_request_head_rejects_oversize_terminated_head() {
        let (mut w, mut r) = tokio::io::duplex(MAX_HTTP_REQUEST_HEADER + 16);
        let writer = tokio::spawn(async move {
            let mut data = vec![b'a'; MAX_HTTP_REQUEST_HEADER - 1];
            data.extend_from_slice(b"\r\n\r\n");
            let _ = w.write_all(&data).await;
            w
        });
        assert!(matches!(
            read_request_head(&mut r).await,
            Err(HeadError::TooLarge)
        ));
        writer.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn read_request_head_times_out_when_silent() {
        let (_w, mut r) = tokio::io::duplex(64);
        assert!(matches!(
            read_request_head(&mut r).await,
            Err(HeadError::Timeout)
        ));
    }

    #[tokio::test]
    async fn offline_opener_gives_502_and_malformed_gives_400() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = offline_ctx();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let c = ctx.clone();
                tokio::spawn(async move {
                    handle_client(s, c, "default".into()).await;
                });
            }
        });

        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{}",
            String::from_utf8_lossy(&resp)
        );

        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }
}

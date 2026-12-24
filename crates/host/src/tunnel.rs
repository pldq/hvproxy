use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};

use hvproxy_proto::tunnel::{read_tunnel_request_with_rule, TunnelMode, TunnelStatus};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::outbound::{connect_target, ConnectError};
use crate::state::{AppState, NodeCounters};

/// Wraps the tunnel-side stream and accounts transferred bytes into tunnel,
/// node and host totals.
///
/// Bytes read from the tunnel stream are upstream traffic (`up`); bytes
/// written to the tunnel stream are downstream traffic (`down`).
pub struct CountingStream<S> {
    inner: S,
    tunnel: Arc<NodeCounters>,
    node: Arc<NodeCounters>,
    state: Arc<AppState>,
}

impl<S> CountingStream<S> {
    pub fn new(
        inner: S,
        tunnel: Arc<NodeCounters>,
        node: Arc<NodeCounters>,
        state: Arc<AppState>,
    ) -> Self {
        Self {
            inner,
            tunnel,
            node,
            state,
        }
    }

    fn count_up(&self, n: usize) {
        let n = n as u64;
        self.tunnel.up.fetch_add(n, Ordering::Relaxed);
        self.node.up.fetch_add(n, Ordering::Relaxed);
        self.state.totals.up.fetch_add(n, Ordering::Relaxed);
    }

    fn count_down(&self, n: usize) {
        let n = n as u64;
        self.tunnel.down.fetch_add(n, Ordering::Relaxed);
        self.node.down.fetch_add(n, Ordering::Relaxed);
        self.state.totals.down.fetch_add(n, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                this.count_up(n);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                this.count_down(*n);
            }
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                this.count_down(*n);
            }
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Handles a tunnel stream whose leading kind byte (0x02) has already been
/// consumed by the session layer.
pub async fn handle_tunnel_stream<S>(stream: S, node_id: String, state: Arc<AppState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    handle_tunnel_stream_for(stream, node_id, state, TunnelMode::Proxy).await;
}

/// Handles an agent-initiated tunnel stream in `mode` (`Proxy` or `Remote`).
///
/// The leading stream kind byte has already been consumed by the session
/// layer; the stream is positioned at the tunnel request header.
pub async fn handle_tunnel_stream_for<S>(
    mut stream: S,
    node_id: String,
    state: Arc<AppState>,
    mode: TunnelMode,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (req, rule_id) = match read_tunnel_request_with_rule(&mut stream).await {
        Ok(v) => v,
        Err(e) => {
            if let Err(we) = stream
                .write_all(&[TunnelStatus::InvalidRequest.to_byte()])
                .await
            {
                state.host_log(
                    "warn",
                    format!(
                        "tunnel for node {node_id}: failed to send invalid-request status: {we}"
                    ),
                );
            }
            let _ = stream.shutdown().await;
            state.host_log(
                "warn",
                format!("tunnel for node {node_id}: invalid tunnel request: {e}"),
            );
            return;
        }
    };

    // Look up the rule that carried this stream.
    let (rule, rule_name) = {
        let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
        let rt = agents.get(&node_id);
        let rule = rt.and_then(|rt| match rule_id.as_deref() {
            Some(id) => rt
                .config
                .rules
                .iter()
                .find(|r| r.id == id && r.enabled && r.mode == mode)
                .cloned(),
            None => rt
                .config
                .rules
                .iter()
                .find(|r| r.enabled && r.mode == mode)
                .cloned(),
        });
        let name = rule.as_ref().and_then(|r| r.name.clone());
        (rule, name)
    };

    // Remote mode (host-initiated local forward) and proxy mode must agree on
    // the target: for remote the agent connects to its own target, which the
    // host requested in the rule; for proxy accept any host the browser asked.
    if mode == TunnelMode::Remote {
        let matches_rule = rule
            .as_ref()
            .and_then(|r| r.target_addr.as_deref())
            .and_then(|t| hvproxy_proto::tunnel::parse_host_port(t).ok())
            .is_some_and(|t| t == req);
        if !matches_rule {
            state.host_log(
                "warn",
                format!(
                    "tunnel for node {node_id}: remote request {} does not match an active remote rule",
                    req.host_port_string()
                ),
            );
            let _ = stream
                .write_all(&[TunnelStatus::PolicyDenied.to_byte()])
                .await;
            let _ = stream.shutdown().await;
            return;
        }
    }

    // Upstream HTTP proxies belong to the direct-proxy mode; port forwards
    // connect directly to their fixed target instead.
    let (agent_upstream, host_default) = if mode == TunnelMode::Proxy {
        let agent_upstream = rule.as_ref().and_then(|r| r.upstream_proxy.clone());
        (agent_upstream, state.meta.default_upstream_proxy.clone())
    } else {
        (None, None)
    };
    let timeout = state.meta.connect_timeout;

    let mut target = match connect_target(
        &req,
        agent_upstream.as_deref(),
        host_default.as_deref(),
        timeout,
    )
    .await
    {
        Ok(target) => target,
        Err(ConnectError::Timeout) => {
            if let Err(we) = stream.write_all(&[TunnelStatus::Timeout.to_byte()]).await {
                state.host_log(
                    "warn",
                    format!("tunnel for node {node_id}: failed to send timeout status: {we}"),
                );
            }
            let _ = stream.shutdown().await;
            state.host_log(
                "warn",
                format!(
                    "tunnel for node {node_id} -> {}: connect timed out",
                    req.host_port_string()
                ),
            );
            return;
        }
        Err(ConnectError::Failed(msg)) => {
            if let Err(we) = stream
                .write_all(&[TunnelStatus::ConnectFailed.to_byte()])
                .await
            {
                state.host_log(
                    "warn",
                    format!(
                        "tunnel for node {node_id}: failed to send connect-failed status: {we}"
                    ),
                );
            }
            let _ = stream.shutdown().await;
            state.host_log(
                "warn",
                format!(
                    "tunnel for node {node_id} -> {}: connect failed: {msg}",
                    req.host_port_string()
                ),
            );
            return;
        }
    };

    let (id, tunnel_counters) = state.add_tunnel(
        &node_id,
        &req,
        mode,
        rule.as_ref().map(|r| r.id.as_str()),
        rule_name.as_deref(),
    );
    let node_counters = state.node_counters(&node_id);
    if let Err(e) = stream.write_all(&[TunnelStatus::Ok.to_byte()]).await {
        state.host_log(
            "warn",
            format!("tunnel #{id}: failed to send ok status: {e}"),
        );
        state.finish_tunnel(id);
        return;
    }

    let mut counted = CountingStream::new(stream, tunnel_counters, node_counters, state.clone());
    if let Err(e) = tokio::io::copy_bidirectional(&mut counted, &mut target).await {
        state.host_log("warn", format!("tunnel #{id}: copy error: {e}"));
    }
    state.finish_tunnel(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{make_runtime, test_meta, unix_ms, AppState, LogQuery, LogSource};
    use hvproxy_proto::tunnel::{TunnelAddr, TunnelRequest};
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_echo() -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn tunnel_forwards_and_counts_bytes() {
        let addr = spawn_echo().await;
        let st = AppState::new(test_meta());
        st.agents
            .write()
            .unwrap()
            .insert("vm-a".into(), make_runtime("vm-a"));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let h = tokio::spawn(handle_tunnel_stream(server, "vm-a".into(), st.clone()));
        let (mut cr, mut cw) = tokio::io::split(client);
        let mut hdr = Vec::new();
        TunnelRequest::new(TunnelAddr::Ipv4([127, 0, 0, 1]), addr.port())
            .unwrap()
            .encode_header(&mut hdr)
            .unwrap();
        cw.write_all(&hdr[1..]).await.unwrap();
        let mut status = [0u8; 1];
        cr.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], 0x00);
        cw.write_all(b"hello world").await.unwrap();
        cw.shutdown().await.unwrap();
        let mut got = Vec::new();
        cr.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello world");
        h.await.unwrap();
        assert_eq!(st.totals.up.load(Ordering::Relaxed), 11);
        assert_eq!(st.totals.down.load(Ordering::Relaxed), 11);
        assert_eq!(st.totals.finished_tunnels.load(Ordering::Relaxed), 1);
        let snap = st.sample_at(Instant::now(), unix_ms());
        assert_eq!(snap.agents[0].bytes_up_total, 11);
        assert_eq!(snap.agents[0].bytes_down_total, 11);
        assert_eq!(snap.tunnels.len(), 0);
        let logs = st.logs_query(&LogQuery::default());
        assert!(logs.iter().any(|l| l.source == LogSource::Host
            && l.message.contains("tunnel #")
            && l.message.contains("up=11")));
    }

    #[tokio::test]
    async fn invalid_request_and_connect_failure_statuses() {
        let st = AppState::new(test_meta());
        st.agents
            .write()
            .unwrap()
            .insert("vm-a".into(), make_runtime("vm-a"));

        // 非法头：version=0x02
        let (client, server) = tokio::io::duplex(1024);
        let h = tokio::spawn(handle_tunnel_stream(server, "vm-a".into(), st.clone()));
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(&[0x02, 0x01, 0x01, 0x00, 80, 127, 0, 0, 1])
            .await
            .unwrap();
        let mut status = [0u8; 1];
        cr.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], 0x02);
        h.await.unwrap();

        // 连接被拒绝：先绑定再释放得到空闲端口
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = l.local_addr().unwrap().port();
        drop(l);
        let (client, server) = tokio::io::duplex(1024);
        let h = tokio::spawn(handle_tunnel_stream(server, "vm-a".into(), st.clone()));
        let (mut cr, mut cw) = tokio::io::split(client);
        let mut hdr = Vec::new();
        TunnelRequest::new(TunnelAddr::Ipv4([127, 0, 0, 1]), dead_port)
            .unwrap()
            .encode_header(&mut hdr)
            .unwrap();
        cw.write_all(&hdr[1..]).await.unwrap();
        cr.read_exact(&mut status).await.unwrap();
        assert_eq!(status[0], 0x01);
        h.await.unwrap();
        assert_eq!(st.totals.finished_tunnels.load(Ordering::Relaxed), 0);
    }
}

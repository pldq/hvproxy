use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use hvproxy_hvsock::async_io::AsyncHvListener;
use hvproxy_proto::consts::{
    HELLO_TIMEOUT, PROTO_VERSION, STREAM_KIND_CONTROL, STREAM_KIND_LOCAL_TUNNEL, STREAM_KIND_TUNNEL,
};
use hvproxy_proto::control::{
    node_id_from_agent_id, node_id_from_vmid, read_control_frame, validate_agent_id,
    write_control_frame, ControlMessage, NodeConfig,
};
use hvproxy_proto::guid::HvGuid;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::timeout;

use crate::state::{unix_ms, AgentStats, AppState, IdSource, LogSource};
use crate::store::AgentConfig;
use crate::tunnel::handle_tunnel_stream_for;

pub fn yamux_config() -> tokio_yamux::Config {
    tokio_yamux::Config {
        enable_keepalive: true,
        keepalive_interval: Duration::from_secs(15),
        max_stream_window_size: 1024 * 1024,
        max_stream_count: 1024,
        ..Default::default()
    }
}

#[derive(Debug, Default)]
struct ContextInner {
    node_id: Option<String>,
    session_id: u64,
}

#[derive(Debug, Default)]
pub struct ConnectionContext {
    inner: Mutex<ContextInner>,
}

impl ConnectionContext {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn node_id(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .node_id
            .clone()
    }

    pub fn session_id(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .session_id
    }

    pub fn attach(&self, node_id: &str, session_id: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.node_id = Some(node_id.to_string());
        inner.session_id = session_id;
    }
}

pub fn spawn_connection<S>(
    stream: S,
    peer_vmid: HvGuid,
    state: Arc<AppState>,
) -> tokio::task::JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (abort_tx, abort_rx) = oneshot::channel::<AbortHandle>();
    let handle = tokio::spawn(async move {
        let Ok(abort) = abort_rx.await else {
            return;
        };
        handle_connection(stream, peer_vmid, state, abort).await;
    });
    let _ = abort_tx.send(handle.abort_handle());
    handle
}

pub async fn handle_connection<S>(
    stream: S,
    peer_vmid: HvGuid,
    state: Arc<AppState>,
    abort: AbortHandle,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut session = tokio_yamux::Session::new_server(stream, yamux_config());
    let control = session.control();
    let ctx = ConnectionContext::new();
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    while let Some(res) = session.next().await {
        match res {
            Ok(mut stream) => {
                let ctx = ctx.clone();
                let state = state.clone();
                let abort = abort.clone();
                let control = control.clone();
                let task = tokio::spawn(async move {
                    let mut kind = [0u8; 1];
                    if stream.read_exact(&mut kind).await.is_err() {
                        return;
                    }
                    match kind[0] {
                        STREAM_KIND_CONTROL => {
                            run_control_stream(stream, peer_vmid, ctx, state, abort, control).await;
                        }
                        STREAM_KIND_TUNNEL | STREAM_KIND_LOCAL_TUNNEL => match ctx.node_id() {
                            Some(node_id) => {
                                let mode = if kind[0] == STREAM_KIND_LOCAL_TUNNEL {
                                    hvproxy_proto::tunnel::TunnelMode::Remote
                                } else {
                                    hvproxy_proto::tunnel::TunnelMode::Proxy
                                };
                                handle_tunnel_stream_for(stream, node_id, state, mode).await;
                            }
                            None => {
                                state.host_log("warn", "tunnel stream before Hello");
                            }
                        },
                        other => {
                            state.host_log(
                                "warn",
                                format!("unknown stream kind 0x{other:02x} from {peer_vmid}"),
                            );
                        }
                    }
                });
                tasks.push(task);
            }
            Err(_) => break,
        }
    }

    for task in &tasks {
        task.abort();
    }

    let session_id = ctx.session_id();
    if session_id != 0 {
        if let Some(node_id) = ctx.node_id() {
            state.mark_offline(&node_id, session_id);
        }
    }
}

async fn run_control_stream<S>(
    mut stream: S,
    peer_vmid: HvGuid,
    ctx: Arc<ConnectionContext>,
    state: Arc<AppState>,
    abort: AbortHandle,
    control: tokio_yamux::Control,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (proto_version, agent_id, hostname, version, os) =
        match timeout(HELLO_TIMEOUT, read_control_frame(&mut stream)).await {
            Ok(Ok(Some(ControlMessage::Hello {
                proto_version,
                agent_id,
                hostname,
                version,
                os,
            }))) => (proto_version, agent_id, hostname, version, os),
            Ok(Ok(Some(other))) => {
                state.host_log(
                    "warn",
                    format!("unexpected first control message from {peer_vmid}: {other:?}"),
                );
                return;
            }
            Ok(Ok(None)) => {
                state.host_log(
                    "warn",
                    format!("control stream from {peer_vmid} closed before Hello"),
                );
                return;
            }
            Ok(Err(e)) => {
                state.host_log(
                    "warn",
                    format!("failed to read Hello from {peer_vmid}: {e}"),
                );
                return;
            }
            Err(_) => {
                state.host_log("warn", format!("Hello timeout from {peer_vmid}"));
                return;
            }
        };

    if proto_version != PROTO_VERSION {
        state.host_log(
            "warn",
            format!(
                "unsupported proto_version {proto_version} from {peer_vmid} (expected {PROTO_VERSION})"
            ),
        );
        return;
    }
    if !validate_agent_id(&agent_id) {
        state.host_log(
            "warn",
            format!("invalid agent_id from {peer_vmid}: {agent_id:?}"),
        );
        return;
    }

    let (node_id, id_source) = match node_id_from_vmid(peer_vmid) {
        Some(node_id) => (node_id, IdSource::VmVmid),
        None => (node_id_from_agent_id(&agent_id), IdSource::AgentId),
    };

    // The agent reports its persisted config right after Hello; if no report
    // arrives before the timeout, fall back to the default config.
    let reported = match timeout(HELLO_TIMEOUT, read_control_frame(&mut stream)).await {
        Ok(Ok(Some(ControlMessage::ConfigReport { config }))) => config,
        Ok(Ok(Some(other))) => {
            state.host_log(
                "warn",
                format!("unexpected message after Hello from {peer_vmid}: {other:?}"),
            );
            return;
        }
        Ok(Ok(None)) => {
            state.host_log(
                "warn",
                format!("control stream from {peer_vmid} closed before ConfigReport"),
            );
            return;
        }
        Ok(Err(e)) => {
            state.host_log(
                "warn",
                format!("failed to read ConfigReport from {peer_vmid}: {e}"),
            );
            return;
        }
        Err(_) => {
            state.host_log(
                "info",
                format!("no ConfigReport from {peer_vmid}; using default config"),
            );
            None
        }
    };

    let (tx, rx) = mpsc::channel::<ControlMessage>(16);
    let session_id = state.register_session(&node_id, abort, tx.clone(), control);
    ctx.attach(&node_id, session_id);

    let cfg = state.mark_online(
        &node_id,
        id_source,
        &agent_id,
        &hostname,
        &version,
        &os,
        reported,
        unix_ms(),
    );
    state.host_log(
        "info",
        format!("node {node_id} online hostname={hostname} version={version}"),
    );

    if let Err(e) = tx.try_send(config_message(&cfg)) {
        state.host_log(
            "warn",
            format!("failed to queue initial config for {node_id}: {e}"),
        );
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut write_task = tokio::spawn(async move {
        let mut rx = rx;
        while let Some(msg) = rx.recv().await {
            if write_control_frame(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            res = read_control_frame(&mut reader) => {
                match res {
                    Ok(Some(msg)) => handle_control_feedback(&state, &node_id, msg),
                    Ok(None) => break,
                    Err(e) => {
                        state.host_log(
                            "warn",
                            format!("control stream for node {node_id}: read error: {e}"),
                        );
                        break;
                    }
                }
            }
            _ = &mut write_task => break,
        }
    }

    write_task.abort();
    state.mark_offline(&node_id, session_id);
}

fn handle_control_feedback(state: &Arc<AppState>, node_id: &str, msg: ControlMessage) {
    match msg {
        ControlMessage::ConfigResult {
            revision,
            ok,
            error,
        } => {
            if ok {
                state.apply_config_result(node_id, revision, true, None);
                state.host_log(
                    "info",
                    format!("node {node_id}: config revision {revision} applied"),
                );
            } else {
                let reason = error.clone().unwrap_or_else(|| "apply failed".into());
                state.apply_config_result(node_id, revision, false, error);
                state.host_log(
                    "warn",
                    format!("node {node_id}: config revision {revision} failed: {reason}"),
                );
            }
            crate::remote::reconcile_remote_bg(state.clone(), node_id.to_string());
        }
        ControlMessage::Stats {
            uptime_secs,
            active_local_conns,
            total_local_conns,
            total_errors,
            applied_revision,
            dropped_logs,
        } => {
            state.update_stats(
                node_id,
                AgentStats {
                    uptime_secs,
                    active_local_conns,
                    total_local_conns,
                    total_errors,
                    applied_revision,
                    dropped_logs,
                },
            );
        }
        ControlMessage::Log {
            ts_ms: _,
            level,
            message,
        } => {
            let level = normalize_level(&level);
            state.record_log(LogSource::Agent, Some(node_id.to_string()), level, message);
        }
        other => {
            state.host_log(
                "warn",
                format!("node {node_id}: ignoring unexpected control message {other:?}"),
            );
        }
    }
}

pub fn config_message(cfg: &AgentConfig) -> ControlMessage {
    ControlMessage::Config(NodeConfig {
        revision: cfg.revision,
        name: cfg.name.clone(),
        rules: cfg.rules.clone(),
        autostart: cfg.autostart,
    })
}

fn normalize_level(l: &str) -> &'static str {
    if l.eq_ignore_ascii_case("warn") {
        "warn"
    } else if l.eq_ignore_ascii_case("error") {
        "error"
    } else {
        "info"
    }
}

pub async fn run_hvsock_listener(mut listener: AsyncHvListener, state: Arc<AppState>) {
    const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
    const MAX_BACKOFF: Duration = Duration::from_secs(1);

    let mut backoff = INITIAL_BACKOFF;
    loop {
        match listener.accept().await {
            Ok(stream) => {
                backoff = INITIAL_BACKOFF;
                let vmid = stream.peer_vmid().unwrap_or(HvGuid::ZERO);
                spawn_connection(stream, vmid, state.clone());
            }
            Err(e) => {
                state.host_log(
                    "warn",
                    format!("hvsock accept failed: {e}; retrying in {backoff:?}"),
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures_util::StreamExt;
    use hvproxy_proto::consts::STREAM_KIND_CONTROL;
    use hvproxy_proto::control::{
        read_control_frame, write_control_frame, ControlMessage, NodeConfig,
    };
    use hvproxy_proto::guid::HvGuid;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::state::{AppState, IdSource, LogQuery, PushOutcome};

    struct TestClient {
        stream: tokio_yamux::StreamHandle,
        _control: tokio_yamux::Control,
        _driver: tokio::task::JoinHandle<()>,
    }

    async fn connect_client(raw: tokio::io::DuplexStream) -> TestClient {
        let mut session = tokio_yamux::Session::new_client(raw, yamux_config());
        let mut control = session.control();
        let driver = tokio::spawn(async move {
            while let Some(res) = StreamExt::next(&mut session).await {
                if res.is_err() {
                    break;
                }
            }
        });
        let stream = control.open_stream().await.unwrap();
        TestClient {
            stream,
            _control: control,
            _driver: driver,
        }
    }

    fn hello(agent_id: &str) -> ControlMessage {
        ControlMessage::Hello {
            proto_version: 1,
            agent_id: agent_id.into(),
            hostname: "HOST-A".into(),
            version: "0.1.0".into(),
            os: "windows".into(),
        }
    }

    fn config_report() -> ControlMessage {
        ControlMessage::ConfigReport { config: None }
    }

    #[tokio::test]
    async fn hello_registers_session_pushes_config_and_tracks_feedback() {
        let st = AppState::new(crate::state::test_meta());
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let _srv = spawn_connection(server_raw, HvGuid::ZERO, st.clone());
        let mut c = connect_client(client_raw).await;
        c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
        write_control_frame(&mut c.stream, &hello("abc"))
            .await
            .unwrap();
        write_control_frame(&mut c.stream, &config_report())
            .await
            .unwrap();
        // 收到默认配置
        let cfg = read_control_frame(&mut c.stream).await.unwrap().unwrap();
        let ControlMessage::Config(NodeConfig {
            revision, rules, ..
        }) = cfg
        else {
            panic!("expected Config")
        };
        assert_eq!(revision, 1);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, hvproxy_proto::control::DEFAULT_RULE_ID);
        assert_eq!(
            rules[0].listen_addr,
            hvproxy_proto::consts::DEFAULT_LISTEN_ADDR
        );
        assert!(rules[0].enabled);
        // 回退 node_id = agent-abc，仅存在于内存 runtime
        {
            let agents = st.agents.read().unwrap();
            let a = agents.get("agent-abc").unwrap();
            assert!(a.online);
            assert_eq!(a.id_source, IdSource::AgentId);
            assert_eq!(a.hostname.as_deref(), Some("HOST-A"));
        }
        // ConfigResult / Stats / Log 反馈
        write_control_frame(
            &mut c.stream,
            &ControlMessage::ConfigResult {
                revision: 1,
                ok: true,
                error: None,
            },
        )
        .await
        .unwrap();
        write_control_frame(
            &mut c.stream,
            &ControlMessage::Stats {
                uptime_secs: 5,
                active_local_conns: 1,
                total_local_conns: 2,
                total_errors: 0,
                applied_revision: Some(1),
                dropped_logs: 0,
            },
        )
        .await
        .unwrap();
        write_control_frame(
            &mut c.stream,
            &ControlMessage::Log {
                ts_ms: 1,
                level: "warn".into(),
                message: "oops".into(),
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        {
            let agents = st.agents.read().unwrap();
            let a = agents.get("agent-abc").unwrap();
            assert_eq!(a.applied_revision, Some(1));
            assert_eq!(a.stats.as_ref().unwrap().total_local_conns, 2);
        }
        assert!(st
            .logs_query(&LogQuery {
                level: Some("warn".into()),
                node_id: Some("agent-abc".into()),
                ..Default::default()
            })
            .iter()
            .any(|l| l.message == "oops"));
        // 在线推送 Config
        let pushed = ControlMessage::Config(NodeConfig {
            revision: 2,
            name: None,
            autostart: true,
            rules: vec![hvproxy_proto::control::RuleConfig {
                id: "default".into(),
                name: None,
                mode: hvproxy_proto::tunnel::TunnelMode::Proxy,
                listen_addr: "127.0.0.1:9999".into(),
                target_addr: None,
                upstream_proxy: None,
                enabled: true,
            }],
        });
        assert_eq!(st.push_config("agent-abc", &pushed), PushOutcome::Pushed);
        assert_eq!(
            read_control_frame(&mut c.stream).await.unwrap(),
            Some(pushed)
        );
        // 断开 → 节点从列表清理
        drop(c);
        let mut removed = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if !st.agents.read().unwrap().contains_key("agent-abc") {
                removed = true;
                break;
            }
        }
        assert!(removed);
    }

    #[tokio::test]
    async fn peer_vmid_takes_priority_for_node_id() {
        let st = AppState::new(crate::state::test_meta());
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let vmid = HvGuid::parse("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let _srv = spawn_connection(server_raw, vmid, st.clone());
        let mut c = connect_client(client_raw).await;
        c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
        write_control_frame(&mut c.stream, &hello("ignored-agent-id"))
            .await
            .unwrap();
        write_control_frame(&mut c.stream, &config_report())
            .await
            .unwrap();
        let _ = read_control_frame(&mut c.stream).await.unwrap().unwrap();
        let agents = st.agents.read().unwrap();
        let node_id = "vm-00112233-4455-6677-8899-aabbccddeeff";
        assert!(agents.contains_key(node_id));
        assert_eq!(agents[node_id].id_source, IdSource::VmVmid);
        assert!(!agents.contains_key("agent-ignored-agent-id"));
    }

    #[tokio::test]
    async fn hello_registers_reported_config() {
        let st = AppState::new(crate::state::test_meta());
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let _srv = spawn_connection(server_raw, HvGuid::ZERO, st.clone());
        let mut c = connect_client(client_raw).await;
        c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
        write_control_frame(&mut c.stream, &hello("abc"))
            .await
            .unwrap();
        let reported = hvproxy_proto::control::NodeConfig {
            revision: 7,
            name: Some("build".into()),
            autostart: true,
            rules: vec![hvproxy_proto::control::RuleConfig {
                id: "db".into(),
                name: None,
                mode: hvproxy_proto::tunnel::TunnelMode::Local,
                listen_addr: "127.0.0.1:8888".into(),
                target_addr: Some("db.internal:5432".into()),
                upstream_proxy: None,
                enabled: true,
            }],
        };
        write_control_frame(
            &mut c.stream,
            &ControlMessage::ConfigReport {
                config: Some(reported.clone()),
            },
        )
        .await
        .unwrap();
        let cfg = read_control_frame(&mut c.stream).await.unwrap().unwrap();
        let ControlMessage::Config(NodeConfig {
            revision,
            name,
            rules,
            autostart,
        }) = cfg
        else {
            panic!("expected Config")
        };
        assert_eq!(revision, 7);
        assert_eq!(name.as_deref(), Some("build"));
        assert!(autostart);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].mode, hvproxy_proto::tunnel::TunnelMode::Local);
        assert_eq!(rules[0].listen_addr, "127.0.0.1:8888");
        assert_eq!(rules[0].target_addr.as_deref(), Some("db.internal:5432"));
    }

    #[tokio::test]
    async fn invalid_hello_or_bad_first_message_closes_session() {
        let st = AppState::new(crate::state::test_meta());
        for msg in [
            hello("bad/id"),
            ControlMessage::Stats {
                uptime_secs: 0,
                active_local_conns: 0,
                total_local_conns: 0,
                total_errors: 0,
                applied_revision: None,
                dropped_logs: 0,
            },
        ] {
            let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
            let _srv = spawn_connection(server_raw, HvGuid::ZERO, st.clone());
            let mut c = connect_client(client_raw).await;
            c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
            write_control_frame(&mut c.stream, &msg).await.unwrap();
            let mut buf = [0u8; 8];
            let res = tokio::time::timeout(Duration::from_secs(2), c.stream.read(&mut buf)).await;
            assert!(
                matches!(res, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
                "session should close: {res:?}"
            );
        }
        assert!(st.agents.read().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unexpected_message_instead_of_config_report_closes_session() {
        let st = AppState::new(crate::state::test_meta());
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let _srv = spawn_connection(server_raw, HvGuid::ZERO, st.clone());
        let mut c = connect_client(client_raw).await;
        c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
        write_control_frame(&mut c.stream, &hello("abc"))
            .await
            .unwrap();
        write_control_frame(
            &mut c.stream,
            &ControlMessage::Log {
                ts_ms: 0,
                level: "info".into(),
                message: "wrong order".into(),
            },
        )
        .await
        .unwrap();
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(2), c.stream.read(&mut buf)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
            "session should close: {res:?}"
        );
        assert!(st.agents.read().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn hello_timeout_is_five_seconds() {
        let st = AppState::new(crate::state::test_meta());
        let (client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let srv = spawn_connection(server_raw, HvGuid::ZERO, st.clone());
        let mut c = connect_client(client_raw).await;
        c.stream.write_all(&[STREAM_KIND_CONTROL]).await.unwrap();
        // 只发 kind 不发 Hello；时间暂停模式下 timeout 会立即触发
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(6), c.stream.read(&mut buf)).await;
        assert!(matches!(res, Ok(Ok(0)) | Ok(Err(_))), "{res:?}");
        drop(srv);
    }
}

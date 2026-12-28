use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hvproxy_agent::config as agent_config;
use hvproxy_agent::session::{run_session, AgentArgs, AgentShared};
use hvproxy_host::session::spawn_connection;
use hvproxy_host::state::{AgentView, AppState, HostMeta, LogQuery, LogSource};
use hvproxy_host::store::AgentConfigUpdate;
use hvproxy_proto::consts::default_service_guid;
use hvproxy_proto::control::{NodeConfig, RuleConfig};
use hvproxy_proto::guid::HvGuid;
use hvproxy_proto::tunnel::TunnelMode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const NODE: &str = "agent-it-1";

struct KillSwitch {
    dead: Arc<AtomicBool>,
    waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
}
impl KillSwitch {
    fn kill(&self) {
        self.dead.store(true, Ordering::SeqCst);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }
}
struct Killable {
    inner: tokio::io::DuplexStream,
    dead: Arc<AtomicBool>,
    waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
}
impl Killable {
    fn pair(cap: usize) -> (Self, Self, KillSwitch) {
        let (a, b) = tokio::io::duplex(cap);
        let dead = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(std::sync::Mutex::new(None));
        let mk = |inner| Killable {
            inner,
            dead: dead.clone(),
            waker: waker.clone(),
        };
        (mk(a), mk(b), KillSwitch { dead, waker })
    }
}
impl AsyncRead for Killable {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if me.dead.load(Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "killed",
            )));
        }
        match std::pin::Pin::new(&mut me.inner).poll_read(cx, buf) {
            Poll::Pending => {
                *me.waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
            other => other,
        }
    }
}
impl AsyncWrite for Killable {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        if me.dead.load(Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "killed",
            )));
        }
        match std::pin::Pin::new(&mut me.inner).poll_write(cx, buf) {
            Poll::Pending => {
                *me.waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
            other => other,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn make_state() -> Arc<AppState> {
    let meta = HostMeta {
        version: "0.1.0".into(),
        service_guid: default_service_guid().to_string(),
        default_upstream_proxy: None,
        connect_timeout: Duration::from_secs(5),
        started: Instant::now(),
    };
    AppState::new(meta)
}

fn agent_args() -> AgentArgs {
    AgentArgs {
        service_guid: default_service_guid(),
        parent: HvGuid::ZERO,
        agent_id: "it-1".into(),
        hostname: "VM-IT".into(),
        version: "0.1.0".into(),
        os: "windows".into(),
    }
}

fn rule(
    id: &str,
    mode: TunnelMode,
    listen: &str,
    target: Option<&str>,
    enabled: bool,
) -> RuleConfig {
    RuleConfig {
        id: id.into(),
        name: None,
        mode,
        listen_addr: listen.into(),
        target_addr: target.map(str::to_string),
        upstream_proxy: None,
        enabled,
    }
}

fn update(name: Option<&str>, rules: Vec<RuleConfig>) -> AgentConfigUpdate {
    update_with_autostart(name, rules, false)
}

fn update_with_autostart(
    name: Option<&str>,
    rules: Vec<RuleConfig>,
    autostart: bool,
) -> AgentConfigUpdate {
    AgentConfigUpdate {
        name: name.map(str::to_string),
        rules,
        autostart,
    }
}

/// Writes a local `config.toml` whose proxy listens on an ephemeral port, so
/// parallel tests never contend for the default 127.0.0.1:8888 port.
fn write_initial_config(dir: &std::path::Path) {
    let cfg = NodeConfig {
        revision: 1,
        name: None,
        autostart: false,
        rules: vec![rule(
            "default",
            TunnelMode::Proxy,
            "127.0.0.1:0",
            None,
            true,
        )],
    };
    agent_config::save(&dir.join(agent_config::CONFIG_FILE_NAME), &cfg).unwrap();
}

fn config_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join(agent_config::CONFIG_FILE_NAME)
}

fn agent_shared(dir: &std::path::Path) -> Arc<AgentShared> {
    AgentShared::with_config_path(agent_args(), config_path(dir))
}

async fn wait_until<F: FnMut() -> bool>(mut cond: F, what: &str) {
    for _ in 0..400 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timeout waiting for {what}");
}

fn agent_view(state: &Arc<AppState>, node: &str) -> Option<AgentView> {
    state
        .snapshot_now()
        .agents
        .into_iter()
        .find(|a| a.node_id == node)
}

async fn wait_proxy_addr(shared: &AgentShared) -> Option<SocketAddr> {
    for _ in 0..400 {
        if let Some(a) = shared.proxy_addr().await {
            return Some(a);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    None
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn host_listener(view: &AgentView, rule_id: &str) -> Option<Option<String>> {
    view.host_listeners
        .iter()
        .find(|v| v.rule_id == rule_id)
        .map(|v| v.listener.clone())
}

fn host_listener_error(view: &AgentView, rule_id: &str) -> Option<String> {
    view.host_listeners
        .iter()
        .find(|v| v.rule_id == rule_id)
        .and_then(|v| v.error.clone())
}

async fn spawn_echo() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// 假 origin：读到请求头结束后记录原始请求头，回复固定 200 响应并关闭连接。
async fn spawn_origin() -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok((mut s, _)) = l.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let _ = tx.send(buf);
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .await;
        let _ = s.shutdown().await;
    });
    (addr, rx)
}

/// 读完整个 HTTP 响应（头 + Content-Length 指定的 body），随后关闭客户端连接：
/// 明文 HTTP 被改写为 `Connection: close` 后，目标端关闭只触发单向半关闭，
/// 客户端需自行关闭连接才能让隧道两个方向都结束。
async fn read_http(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        let b = stream.read_u8().await.unwrap();
        buf.push(b);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let content_length = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body).await.unwrap();
    let mut out = head;
    out.push_str(&String::from_utf8_lossy(&body));
    out
}

async fn read_until_header_end(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        let b = stream.read_u8().await.unwrap();
        buf.push(b);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn handshake_http_connect_counters_and_logs() {
    let dir = tempfile::tempdir().unwrap();
    write_initial_config(dir.path());
    let state = make_state();
    let shared = agent_shared(dir.path());
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));

    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;
    let proxy = wait_proxy_addr(&shared)
        .await
        .expect("agent listener bound");
    assert_ne!(proxy.port(), 0);
    let cfg = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .expect("config.toml written by agent");
    assert_eq!(cfg.revision, 1);
    assert_eq!(cfg.rules.len(), 1);
    assert_eq!(cfg.rules[0].listen_addr, "127.0.0.1:0");
    assert!(!dir.path().join("agents").exists());

    // 明文 HTTP：绝对 URI 改写 + 头过滤 + 响应回传
    let (origin, origin_rx) = spawn_origin().await;
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(format!("GET http://{origin}/hello HTTP/1.1\r\nHost: {origin}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic Zm9v\r\nConnection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
    let resp = read_http(&mut c).await;
    drop(c);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("hello"));
    let seen = String::from_utf8(origin_rx.await.unwrap()).unwrap();
    assert!(seen.starts_with("GET /hello HTTP/1.1\r\n"), "{seen}");
    assert!(seen.contains(&format!("Host: {origin}\r\n")));
    let lower = seen.to_ascii_lowercase();
    assert!(
        !lower.contains("proxy-connection") && !lower.contains("proxy-authorization"),
        "{seen}"
    );
    assert!(!seen.contains("Connection: keep-alive"));
    assert!(seen.contains("Connection: close\r\n\r\n"), "{seen}");

    // 分片到达的请求头（每片间隔 30ms）
    let (origin2, origin_rx2) = spawn_origin().await;
    let req = format!("GET http://{origin2}/frag HTTP/1.1\r\nHost: {origin2}\r\n\r\n");
    let mut c = TcpStream::connect(proxy).await.unwrap();
    for chunk in [&req[..12], &req[12..30], &req[30..]] {
        c.write_all(chunk.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let resp = read_http(&mut c).await;
    drop(c);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with("hello"),
        "{resp}"
    );
    let seen2 = String::from_utf8(origin_rx2.await.unwrap()).unwrap();
    assert!(seen2.starts_with("GET /frag HTTP/1.1\r\n"), "{seen2}");

    // CONNECT 隧道 + 双向数据 + 半关闭
    let echo = spawn_echo().await;
    let mut c = TcpStream::connect(proxy).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_until_header_end(&mut c).await;
    assert!(
        head.starts_with("HTTP/1.1 200 Connection Established\r\n"),
        "{head}"
    );
    assert!(head.contains("Proxy-Agent: hvproxy\r\n"), "{head}");
    c.write_all(b"ping").await.unwrap();
    let mut echo_buf = [0u8; 4];
    c.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"ping");
    c.shutdown().await.unwrap();
    let mut tail = Vec::new();
    c.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());

    // 计数、统计与日志
    wait_until(
        || state.snapshot_now().tunnels.is_empty(),
        "tunnels drained",
    )
    .await;
    let snap = state.snapshot_now();
    let a = snap.agents.iter().find(|a| a.node_id == NODE).unwrap();
    assert!(a.bytes_up_total >= 14, "up={}", a.bytes_up_total);
    assert!(a.bytes_down_total >= 14, "down={}", a.bytes_down_total);
    wait_until(
        || agent_view(&state, NODE).and_then(|a| a.stats).is_some(),
        "agent stats received",
    )
    .await;
    assert_eq!(
        agent_view(&state, NODE)
            .unwrap()
            .stats
            .unwrap()
            .applied_revision,
        Some(1)
    );
    let logs = state.logs_query(&LogQuery::default());
    assert!(
        logs.iter().any(|l| l.source == LogSource::Agent
            && l.node_id.as_deref() == Some(NODE)
            && l.message.contains("config revision 1 applied")),
        "{logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.source == LogSource::Host && l.message.contains("tunnel #")),
        "{logs:?}"
    );

    agent.abort();
    host.abort();
}

#[tokio::test]
async fn save_failure_rolls_back_autostart_and_listeners() {
    use hvproxy_agent::autostart::Autostart;
    use std::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let addr1 = format!("127.0.0.1:{}", free_port());
    let addr2 = format!("127.0.0.1:{}", free_port());
    let addr3 = format!("127.0.0.1:{}", free_port());
    let initial = NodeConfig {
        revision: 1,
        name: None,
        autostart: false,
        rules: vec![rule("default", TunnelMode::Proxy, &addr1, None, true)],
    };
    let saved_path = config_path(dir.path());
    agent_config::save(&saved_path, &initial).unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let auto = {
        let calls = Arc::clone(&calls);
        Autostart::with_handler(move |enabled| {
            calls.lock().unwrap().push(enabled);
            Ok(())
        })
    };
    let shared =
        AgentShared::with_config_path_and_autostart(agent_args(), saved_path.clone(), auto);
    shared.apply_local_config().await;
    assert_eq!(*calls.lock().unwrap(), vec![false]);
    let state = make_state();
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;

    // rev 2 enables autostart and saves successfully.
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr2, None, true)],
                true,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(2) && a.config.autostart)
                .unwrap_or(false)
        },
        "rev 2 applied with autostart",
    )
    .await;
    assert_eq!(*calls.lock().unwrap(), vec![false, true]);

    // Make the config path unwritable by replacing config.toml with a
    // directory that a temp file cannot be renamed onto.
    let backup = dir.path().join("config.toml.bak");
    std::fs::rename(&saved_path, &backup).unwrap();
    std::fs::create_dir(&saved_path).unwrap();
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr3, None, true)],
                false,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.apply_error
                        .as_deref()
                        .is_some_and(|e| e.contains("failed to save"))
                })
                .unwrap_or(false)
        },
        "save failure reported",
    )
    .await;
    let av = agent_view(&state, NODE).unwrap();
    assert_eq!(av.applied_revision, Some(2));
    assert!(!av.config.autostart);
    // The failed change toggled autostart off, then restored it on rollback.
    assert_eq!(*calls.lock().unwrap(), vec![false, true, false, true]);
    assert_eq!(
        shared.proxy_addr().await.map(|a| a.to_string()),
        Some(addr2.clone())
    );
    assert!(TcpStream::connect(&addr2).await.is_ok());
    assert!(TcpStream::connect(&addr3).await.is_err());
    assert_eq!(
        shared
            .local_config()
            .await
            .map(|c| (c.revision, c.autostart)),
        Some((2, true))
    );

    // Once the path is writable again, the next change applies and saves.
    std::fs::remove_dir(&saved_path).unwrap();
    std::fs::rename(&backup, &saved_path).unwrap();
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr3, None, true)],
                false,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(4) && a.apply_error.is_none())
                .unwrap_or(false)
        },
        "rev 4 applied after path is writable",
    )
    .await;
    assert_eq!(
        *calls.lock().unwrap(),
        vec![false, true, false, true, false]
    );
    assert_eq!(
        shared.proxy_addr().await.map(|a| a.to_string()),
        Some(addr3.clone())
    );
    let saved = agent_config::load(&saved_path).unwrap().unwrap();
    assert_eq!(saved.revision, 4);
    assert!(!saved.autostart);

    agent.abort();
    host.abort();
}

#[tokio::test]
async fn hot_config_failure_disable_offline_and_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    write_initial_config(dir.path());
    let state = make_state();
    let shared = agent_shared(dir.path());
    let (a_raw, b_raw, kill) = Killable::pair(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;
    assert!(wait_proxy_addr(&shared).await.is_some());

    // 热更新：改名 + 换端口 → revision 2 生效
    let addr2: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    state
        .save_agent_config(
            NODE,
            update(
                Some("renamed"),
                vec![rule(
                    "default",
                    TunnelMode::Proxy,
                    &addr2.to_string(),
                    None,
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(2))
                .unwrap_or(false)
        },
        "rev 2 applied",
    )
    .await;
    assert_eq!(shared.proxy_addr().await, Some(addr2));
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(saved.rules[0].listen_addr, addr2.to_string());
    assert_eq!(saved.name.as_deref(), Some("renamed"));

    // 新地址 bind 失败：apply_error 非空，applied_revision 与旧监听不变（revision 3 被拒）
    let port3 = free_port();
    let hold = std::net::TcpListener::bind(("127.0.0.1", port3)).unwrap();
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "default",
                    TunnelMode::Proxy,
                    &format!("127.0.0.1:{port3}"),
                    None,
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.apply_error.is_some())
                .unwrap_or(false)
        },
        "apply_error set",
    )
    .await;
    let av = agent_view(&state, NODE).unwrap();
    assert_eq!(av.applied_revision, Some(2));
    assert!(
        av.apply_error.as_deref().unwrap().contains("bind"),
        "{:?}",
        av.apply_error
    );
    assert_eq!(shared.proxy_addr().await, Some(addr2));
    assert!(TcpStream::connect(addr2).await.is_ok());
    // 应用失败时不得覆盖本地 config.toml
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(saved.rules[0].listen_addr, addr2.to_string());
    drop(hold);

    // 改回可用地址 → revision 4 成功，apply_error 清除
    state
        .save_agent_config(
            NODE,
            update(
                Some("renamed"),
                vec![rule(
                    "default",
                    TunnelMode::Proxy,
                    &addr2.to_string(),
                    None,
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(4) && a.apply_error.is_none())
                .unwrap_or(false)
        },
        "rev 4 applied",
    )
    .await;

    // 禁用 → 监听停止（revision 5）
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "default",
                    TunnelMode::Proxy,
                    &addr2.to_string(),
                    None,
                    false,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(5))
                .unwrap_or(false)
        },
        "rev 5 applied",
    )
    .await;
    assert_eq!(shared.proxy_addr().await, None);
    assert!(TcpStream::connect(addr2).await.is_err());

    // 重新启用 → revision 6
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "default",
                    TunnelMode::Proxy,
                    &addr2.to_string(),
                    None,
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(6))
                .unwrap_or(false)
        },
        "rev 6 applied",
    )
    .await;
    assert_eq!(shared.proxy_addr().await, Some(addr2));
    assert_eq!(
        agent_config::load(&config_path(dir.path()))
            .unwrap()
            .unwrap()
            .revision,
        6
    );

    // 断线（杀死底层流）：节点从 host 运行态和快照中清理；agent 保留监听但新请求 502
    kill.kill();
    wait_until(
        || agent_view(&state, NODE).is_none(),
        "node removed on offline",
    )
    .await;
    assert!(state.agents.read().unwrap().get(NODE).is_none());
    wait_until(|| !shared.is_connected(), "agent opener cleared").await;
    assert_eq!(shared.proxy_addr().await, Some(addr2));
    let mut c = TcpStream::connect(addr2).await.unwrap();
    c.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http(&mut c).await;
    drop(c);
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(agent.await.unwrap().handshaken);
    host.await.unwrap();

    // 重连：agent 上报本地 config.toml，host 采纳后恢复 revision 6
    let (a2_raw, b2_raw) = tokio::io::duplex(256 * 1024);
    let host2 = spawn_connection(b2_raw, HvGuid::ZERO, state.clone());
    let agent2 = tokio::spawn(run_session(a2_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.online
                        && a.applied_revision == Some(6)
                        && a.config.revision == 6
                        && a.config.rules[0].listen_addr == addr2.to_string()
                })
                .unwrap_or(false)
        },
        "reconnected rev 6",
    )
    .await;
    assert_eq!(shared.proxy_addr().await, Some(addr2));
    let echo = spawn_echo().await;
    let mut c = TcpStream::connect(addr2).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_until_header_end(&mut c).await;
    assert!(
        head.starts_with("HTTP/1.1 200 Connection Established\r\n"),
        "{head}"
    );
    c.write_all(b"ok").await.unwrap();
    let mut b = [0u8; 2];
    c.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ok");
    c.shutdown().await.unwrap();

    agent2.abort();
    host2.abort();
}

#[tokio::test]
async fn remote_port_forward_reaches_host_target_and_reports_mode() {
    let dir = tempfile::tempdir().unwrap();
    write_initial_config(dir.path());
    let state = make_state();
    let shared = agent_shared(dir.path());
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;

    let echo = spawn_echo().await;
    let listen_port = free_port();
    let listen = format!("127.0.0.1:{listen_port}");
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "web",
                    TunnelMode::Remote,
                    &listen,
                    Some(&echo.to_string()),
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(2) && a.apply_error.is_none())
                .unwrap_or(false)
        },
        "remote mode rev 2 applied",
    )
    .await;
    let bound = shared.proxy_addr().await.expect("agent listener bound");
    assert_eq!(bound.port(), listen_port);
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(saved.rules[0].mode, TunnelMode::Remote);
    assert_eq!(
        saved.rules[0].target_addr.as_deref(),
        Some(echo.to_string().as_str())
    );
    assert_eq!(saved.rules[0].id, "web");

    // Plain TCP goes through the tunnel to the host-side echo target.
    let mut c = TcpStream::connect(bound).await.unwrap();
    c.write_all(b"local-ping").await.unwrap();
    let mut buf = [0u8; 10];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"local-ping");

    // While the connection is open the tunnel is visible with remote mode.
    wait_until(
        || {
            state
                .snapshot_now()
                .tunnels
                .iter()
                .any(|t| t.mode == TunnelMode::Remote && t.node_id == NODE)
        },
        "active remote tunnel",
    )
    .await;
    c.shutdown().await.unwrap();
    let mut tail = Vec::new();
    c.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());

    wait_until(
        || state.snapshot_now().tunnels.is_empty(),
        "tunnels drained",
    )
    .await;
    let logs = state.logs_query(&LogQuery::default());
    assert!(
        logs.iter().any(|l| l.source == LogSource::Host
            && l.message.contains("[remote]")
            && l.message.contains("rule=web")
            && l.message.contains("up=10")
            && l.message.contains("down=10")),
        "{logs:?}"
    );
    assert!(logs.iter().any(|l| l.source == LogSource::Agent
        && l.message.contains("mode=remote")
        && l.message.contains("applied")));

    agent.abort();
    host.abort();
}

#[tokio::test]
async fn local_port_forward_listens_on_host_and_tracks_config_state() {
    let dir = tempfile::tempdir().unwrap();
    write_initial_config(dir.path());
    let state = make_state();
    let shared = agent_shared(dir.path());
    let (a_raw, b_raw, kill) = Killable::pair(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;
    assert!(wait_proxy_addr(&shared).await.is_some());

    let echo = spawn_echo().await;
    let listen_port = free_port();
    let listen = format!("127.0.0.1:{listen_port}");
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "local-1",
                    TunnelMode::Local,
                    &listen,
                    Some(&echo.to_string()),
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(2)
                        && host_listener(&a, "local-1").flatten().as_deref()
                            == Some(listen.as_str())
                        && host_listener_error(&a, "local-1").is_none()
                })
                .unwrap_or(false)
        },
        "local listener bound on host",
    )
    .await;
    // Agent stops its own listener in local mode.
    assert_eq!(shared.proxy_addr().await, None);

    let mut c = TcpStream::connect(&listen).await.unwrap();
    c.write_all(b"local-ping").await.unwrap();
    let mut buf = [0u8; 10];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"local-ping");
    wait_until(
        || {
            state
                .snapshot_now()
                .tunnels
                .iter()
                .any(|t| t.mode == TunnelMode::Local && t.node_id == NODE)
        },
        "active local tunnel",
    )
    .await;
    c.shutdown().await.unwrap();
    let mut tail = Vec::new();
    c.read_to_end(&mut tail).await.unwrap();
    assert!(tail.is_empty());
    wait_until(
        || state.snapshot_now().tunnels.is_empty(),
        "local tunnel drained",
    )
    .await;
    let logs = state.logs_query(&LogQuery::default());
    assert!(
        logs.iter()
            .any(|l| l.source == LogSource::Host && l.message.contains("[local]")),
        "{logs:?}"
    );

    // Binding a busy host port reports host_listener_error and stops the old listener.
    let busy_port = free_port();
    let hold = std::net::TcpListener::bind(("127.0.0.1", busy_port)).unwrap();
    let busy_listen = format!("127.0.0.1:{busy_port}");
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "local-1",
                    TunnelMode::Local,
                    &busy_listen,
                    Some(&echo.to_string()),
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(3)
                        && host_listener(&a, "local-1") == Some(None)
                        && host_listener_error(&a, "local-1").is_some_and(|e| e.contains("bind"))
                })
                .unwrap_or(false)
        },
        "local bind error reported",
    )
    .await;
    assert!(TcpStream::connect(&listen).await.is_err());
    drop(hold);

    // Freeing the port and re-saving binds the new address.
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "local-1",
                    TunnelMode::Local,
                    &busy_listen,
                    Some(&echo.to_string()),
                    true,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(4)
                        && host_listener(&a, "local-1").flatten().as_deref()
                            == Some(busy_listen.as_str())
                        && host_listener_error(&a, "local-1").is_none()
                })
                .unwrap_or(false)
        },
        "local listener bound on new port",
    )
    .await;

    // Going offline removes the node and stops the host listener.
    kill.kill();
    wait_until(
        || agent_view(&state, NODE).is_none(),
        "node removed on offline",
    )
    .await;
    assert!(TcpStream::connect(&busy_listen).await.is_err());
    let _ = agent.await;
    host.await.unwrap();

    // Reconnecting reports the locally persisted local config (rev 4).
    let (a2_raw, b2_raw) = tokio::io::duplex(256 * 1024);
    let host2 = spawn_connection(b2_raw, HvGuid::ZERO, state.clone());
    let agent2 = tokio::spawn(run_session(a2_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.online
                        && a.applied_revision == Some(4)
                        && a.config.revision == 4
                        && host_listener(&a, "local-1").flatten().as_deref()
                            == Some(busy_listen.as_str())
                })
                .unwrap_or(false)
        },
        "local listener restored after reconnect",
    )
    .await;
    assert_eq!(shared.proxy_addr().await, None);
    let mut c = TcpStream::connect(&busy_listen).await.unwrap();
    c.write_all(b"again").await.unwrap();
    let mut buf = [0u8; 5];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"again");
    c.shutdown().await.unwrap();

    // Disabling clears the listener.
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![rule(
                    "local-1",
                    TunnelMode::Local,
                    &busy_listen,
                    Some(&echo.to_string()),
                    false,
                )],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(5)
                        && host_listener(&a, "local-1").unwrap_or(None).is_none()
                        && host_listener_error(&a, "local-1").is_none()
                })
                .unwrap_or(false)
        },
        "disabled clears host listener",
    )
    .await;
    assert!(TcpStream::connect(&busy_listen).await.is_err());

    agent2.abort();
    host2.abort();
}

#[tokio::test]
async fn agent_restart_restores_local_config_and_host_adopts_it() {
    let dir = tempfile::tempdir().unwrap();
    let addr = format!("127.0.0.1:{}", free_port());
    let cfg = NodeConfig {
        revision: 2,
        name: Some("persisted".into()),
        autostart: true,
        rules: vec![rule("default", TunnelMode::Proxy, &addr, None, true)],
    };
    agent_config::save(&config_path(dir.path()), &cfg).unwrap();

    // First process start: applies config.toml locally and reports it on connect.
    let shared1 = agent_shared(dir.path());
    shared1.apply_local_config().await;
    assert_eq!(shared1.proxy_addr().await.unwrap().to_string(), addr);
    assert_eq!(shared1.local_config().await.map(|c| c.revision), Some(2));
    let state1 = make_state();
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host1 = spawn_connection(b_raw, HvGuid::ZERO, state1.clone());
    let agent1 = tokio::spawn(run_session(a_raw, shared1.clone()));
    wait_until(
        || {
            agent_view(&state1, NODE)
                .map(|a| {
                    a.online
                        && a.applied_revision == Some(2)
                        && a.config.revision == 2
                        && a.config.autostart
                        && a.config.rules[0].listen_addr == addr
                })
                .unwrap_or(false)
        },
        "host adopted reported rev 2",
    )
    .await;

    // Simulate process exit, releasing the bound test listener.
    agent1.abort();
    host1.abort();
    shared1.applier.lock().await.shutdown().await;
    drop(shared1);

    // Second process start: config.toml still yields the same address/config.
    let shared2 = agent_shared(dir.path());
    shared2.apply_local_config().await;
    assert_eq!(shared2.proxy_addr().await.unwrap().to_string(), addr);
    assert_eq!(shared2.local_config().await.map(|c| c.revision), Some(2));
    let state2 = make_state();
    let (a2_raw, b2_raw) = tokio::io::duplex(256 * 1024);
    let host2 = spawn_connection(b2_raw, HvGuid::ZERO, state2.clone());
    let agent2 = tokio::spawn(run_session(a2_raw, shared2.clone()));
    wait_until(
        || {
            agent_view(&state2, NODE)
                .map(|a| {
                    a.online
                        && a.applied_revision == Some(2)
                        && a.config.revision == 2
                        && a.config.rules[0].listen_addr == addr
                })
                .unwrap_or(false)
        },
        "host adopted persisted rev 2 after restart",
    )
    .await;
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(saved.rules[0].listen_addr, addr);
    assert_eq!(saved.name.as_deref(), Some("persisted"));
    assert!(saved.autostart);

    agent2.abort();
    host2.abort();
    shared2.applier.lock().await.shutdown().await;
}

#[tokio::test]
async fn multiple_rules_run_together_with_independent_local_listeners() {
    let dir = tempfile::tempdir().unwrap();
    write_initial_config(dir.path());
    let state = make_state();
    let shared = agent_shared(dir.path());
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;
    let initial_proxy = wait_proxy_addr(&shared).await.unwrap();

    let echo1 = spawn_echo().await;
    let echo2 = spawn_echo().await;
    let local_a = format!("127.0.0.1:{}", free_port());
    let local_b = format!("127.0.0.1:{}", free_port());
    let remote_listen = format!("127.0.0.1:{}", free_port());
    let bad_local = format!("127.0.0.1:{}", free_port());

    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![
                    rule(
                        "local-a",
                        TunnelMode::Local,
                        &local_a,
                        Some(&echo1.to_string()),
                        true,
                    ),
                    rule(
                        "local-b",
                        TunnelMode::Local,
                        &local_b,
                        Some(&echo2.to_string()),
                        true,
                    ),
                    rule(
                        "remote-r",
                        TunnelMode::Remote,
                        &remote_listen,
                        Some(&echo1.to_string()),
                        true,
                    ),
                ],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(2)
                        && host_listener(&a, "local-a").flatten().as_deref()
                            == Some(local_a.as_str())
                        && host_listener(&a, "local-b").flatten().as_deref()
                            == Some(local_b.as_str())
                        && a.host_listeners.iter().all(|h| h.rule_id != "remote-r")
                })
                .unwrap_or(false)
        },
        "both local listeners bound and remote has no host listener",
    )
    .await;
    // Agent switched its listener from the initial default Proxy rule to remote-r.
    assert_ne!(shared.proxy_addr().await, Some(initial_proxy));
    assert!(shared.proxy_addr().await.is_some());

    for (addr, payload) in [(&local_a, b"via-a"), (&local_b, b"via-b")] {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, payload);
        c.shutdown().await.unwrap();
    }
    wait_until(
        || state.snapshot_now().tunnels.is_empty(),
        "local tunnels drained",
    )
    .await;
    let logs = state.logs_query(&LogQuery::default());
    assert!(
        logs.iter()
            .any(|l| l.source == LogSource::Host && l.message.contains("rule=local-a")),
        "{logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.source == LogSource::Host && l.message.contains("rule=local-b")),
        "{logs:?}"
    );

    // One rule failing to bind must not disturb the other local listener.
    let hold = std::net::TcpListener::bind(&bad_local).unwrap();
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![
                    rule(
                        "local-a",
                        TunnelMode::Local,
                        &local_a,
                        Some(&echo1.to_string()),
                        true,
                    ),
                    rule(
                        "local-b",
                        TunnelMode::Local,
                        &bad_local,
                        Some(&echo2.to_string()),
                        true,
                    ),
                    rule(
                        "remote-r",
                        TunnelMode::Remote,
                        &remote_listen,
                        Some(&echo1.to_string()),
                        true,
                    ),
                ],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(3)
                        && host_listener(&a, "local-a").flatten().as_deref()
                            == Some(local_a.as_str())
                        && host_listener(&a, "local-b") == Some(None)
                        && host_listener_error(&a, "local-b").is_some_and(|e| e.contains("bind"))
                })
                .unwrap_or(false)
        },
        "local-b bind error while local-a stays bound",
    )
    .await;
    drop(hold);
    let mut c = TcpStream::connect(&local_a).await.unwrap();
    c.write_all(b"still-a").await.unwrap();
    let mut buf = [0u8; 7];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"still-a");
    c.shutdown().await.unwrap();

    // Removing a rule stops its host listener and the agent keeps the rest.
    state
        .save_agent_config(
            NODE,
            update(
                None,
                vec![
                    rule(
                        "local-a",
                        TunnelMode::Local,
                        &local_a,
                        Some(&echo1.to_string()),
                        true,
                    ),
                    rule(
                        "remote-r",
                        TunnelMode::Remote,
                        &remote_listen,
                        Some(&echo1.to_string()),
                        true,
                    ),
                ],
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| {
                    a.applied_revision == Some(4)
                        && host_listener(&a, "local-a").flatten().as_deref()
                            == Some(local_a.as_str())
                        && host_listener(&a, "local-b").unwrap_or(None).is_none()
                        && host_listener_error(&a, "local-b").is_none()
                })
                .unwrap_or(false)
        },
        "removed rule clears host listener",
    )
    .await;
    assert!(TcpStream::connect(&bad_local).await.is_err());

    agent.abort();
    host.abort();
}

#[tokio::test]
async fn autostart_toggle_is_applied_and_failure_rolls_back_rules() {
    use hvproxy_agent::autostart::Autostart;
    use std::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let addr1 = format!("127.0.0.1:{}", free_port());
    let addr2 = format!("127.0.0.1:{}", free_port());
    let addr3 = format!("127.0.0.1:{}", free_port());
    let initial = NodeConfig {
        revision: 1,
        name: None,
        autostart: false,
        rules: vec![rule("default", TunnelMode::Proxy, &addr1, None, true)],
    };
    agent_config::save(&config_path(dir.path()), &initial).unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let fail = Arc::new(AtomicBool::new(false));
    let auto = {
        let calls = Arc::clone(&calls);
        let fail = Arc::clone(&fail);
        Autostart::with_handler(move |enabled| {
            calls.lock().unwrap().push(enabled);
            if fail.load(Ordering::SeqCst) {
                Err("simulated failure".into())
            } else {
                Ok(())
            }
        })
    };
    let shared =
        AgentShared::with_config_path_and_autostart(agent_args(), config_path(dir.path()), auto);
    shared.apply_local_config().await;
    assert_eq!(*calls.lock().unwrap(), vec![false]);
    let state = make_state();
    let (a_raw, b_raw) = tokio::io::duplex(256 * 1024);
    let host = spawn_connection(b_raw, HvGuid::ZERO, state.clone());
    let agent = tokio::spawn(run_session(a_raw, shared.clone()));
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.online && a.applied_revision == Some(1))
                .unwrap_or(false)
        },
        "online rev 1",
    )
    .await;

    // Enabling autostart and moving the listener applies both.
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr2, None, true)],
                true,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(2) && a.config.autostart)
                .unwrap_or(false)
        },
        "rev 2 applied with autostart",
    )
    .await;
    assert_eq!(*calls.lock().unwrap(), vec![false, true]);
    assert_eq!(
        shared.proxy_addr().await.map(|a| a.to_string()),
        Some(addr2.clone())
    );
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert!(saved.autostart);
    assert_eq!(saved.revision, 2);

    // A failing autostart change rejects the new rules and keeps rev 2 alive.
    fail.store(true, Ordering::SeqCst);
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr3, None, true)],
                false,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.apply_error.is_some())
                .unwrap_or(false)
        },
        "autostart failure reported",
    )
    .await;
    let av = agent_view(&state, NODE).unwrap();
    assert_eq!(av.applied_revision, Some(2));
    assert!(
        av.apply_error.as_deref().unwrap().contains("autostart"),
        "{:?}",
        av.apply_error
    );
    assert_eq!(*calls.lock().unwrap(), vec![false, true, false]);
    assert_eq!(
        shared.proxy_addr().await.map(|a| a.to_string()),
        Some(addr2.clone())
    );
    assert!(TcpStream::connect(&addr2).await.is_ok());
    assert!(TcpStream::connect(&addr3).await.is_err());
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 2);
    assert!(saved.autostart);
    assert_eq!(
        shared
            .local_config()
            .await
            .map(|c| (c.revision, c.autostart)),
        Some((2, true))
    );

    // Recovering applies the pending change as the next revision.
    fail.store(false, Ordering::SeqCst);
    state
        .save_agent_config(
            NODE,
            update_with_autostart(
                None,
                vec![rule("default", TunnelMode::Proxy, &addr3, None, true)],
                false,
            ),
        )
        .unwrap();
    wait_until(
        || {
            agent_view(&state, NODE)
                .map(|a| a.applied_revision == Some(4) && a.apply_error.is_none())
                .unwrap_or(false)
        },
        "rev 4 applied after autostart recovers",
    )
    .await;
    assert_eq!(*calls.lock().unwrap(), vec![false, true, false, false]);
    assert_eq!(
        shared.proxy_addr().await.map(|a| a.to_string()),
        Some(addr3.clone())
    );
    let saved = agent_config::load(&config_path(dir.path()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.revision, 4);
    assert!(!saved.autostart);

    agent.abort();
    host.abort();
}

//! Agent session loop over a yamux client session, reconnect backoff and
//! agent identity helpers.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use hvproxy_hvsock::{AsyncHvStream, HvStream};
use hvproxy_proto::consts::MAX_RULE_ID_LEN;
use hvproxy_proto::consts::{
    AGENT_LOG_QUEUE_CAP, PROTO_VERSION, STREAM_KIND_CONTROL, STREAM_KIND_REVERSE,
};
use hvproxy_proto::control::{
    read_control_frame, write_control_frame, ControlMessage, NodeConfig, RuleConfig,
};
use hvproxy_proto::guid::HvGuid;
use hvproxy_proto::tunnel::{
    parse_host_port, read_tunnel_request_with_rule, TunnelMode, TunnelRequest, TunnelStatus,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{timeout, MissedTickBehavior};

use crate::applier::{AppliedConfig, ConfigApplier, DesiredConfig};
use crate::autostart::Autostart;
use crate::config;
use crate::logs::{AgentLog, LogForwarder};
use crate::proxy::{handle_client, handle_local_client, LocalStats, ProxyCtx, TunnelOpener};

/// Timeout for connecting to the parent partition's hvsock service.
const HV_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for an agent-side connection to a local-forward target inside the VM.
const REVERSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Arguments describing the agent process and the endpoint it connects to.
#[derive(Debug, Clone)]
pub struct AgentArgs {
    pub service_guid: HvGuid,
    pub parent: HvGuid,
    pub agent_id: String,
    pub hostname: String,
    pub version: String,
    pub os: String,
}

/// How a single session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnd {
    pub handshaken: bool,
    pub error: Option<String>,
}

/// State shared across sessions and local proxy connections.
pub struct AgentShared {
    pub args: AgentArgs,
    pub opener: Arc<TunnelOpener>,
    pub stats: Arc<LocalStats>,
    pub logs: LogForwarder,
    logs_rx: tokio::sync::Mutex<Option<mpsc::Receiver<AgentLog>>>,
    pub applier: tokio::sync::Mutex<ConfigApplier>,
    pub config_path: PathBuf,
    pub autostart: Autostart,
    local_config: tokio::sync::Mutex<Option<NodeConfig>>,
}

impl AgentShared {
    pub fn new(args: AgentArgs) -> Arc<Self> {
        Self::with_config_path_and_autostart(
            args,
            config::default_config_path(),
            Autostart::system(),
        )
    }

    /// Creates shared agent state backed by an explicit `config.toml` path.
    /// Only tests need this; production uses [`AgentShared::new`]. Autostart
    /// changes are no-ops here so tests never touch the host registry.
    pub fn with_config_path(args: AgentArgs, config_path: PathBuf) -> Arc<Self> {
        Self::with_config_path_and_autostart(args, config_path, Autostart::noop())
    }

    /// Like [`AgentShared::with_config_path`], with an injectable autostart
    /// backend for tests.
    pub fn with_config_path_and_autostart(
        args: AgentArgs,
        config_path: PathBuf,
        autostart: Autostart,
    ) -> Arc<Self> {
        let (logs, rx) = LogForwarder::new(AGENT_LOG_QUEUE_CAP);
        let local_config = load_local_config(&config_path, &logs);
        Arc::new(Self {
            args,
            opener: Arc::new(TunnelOpener::new()),
            stats: Arc::new(LocalStats::new()),
            logs,
            logs_rx: tokio::sync::Mutex::new(Some(rx)),
            applier: tokio::sync::Mutex::new(ConfigApplier::new()),
            config_path,
            autostart,
            local_config: tokio::sync::Mutex::new(local_config),
        })
    }

    pub fn proxy_ctx(&self) -> ProxyCtx {
        ProxyCtx {
            opener: Arc::clone(&self.opener),
            stats: Arc::clone(&self.stats),
            logs: self.logs.clone(),
        }
    }

    pub async fn proxy_addr(&self) -> Option<std::net::SocketAddr> {
        self.applier.lock().await.local_addr()
    }

    pub async fn local_config(&self) -> Option<NodeConfig> {
        self.local_config.lock().await.clone()
    }

    /// Applies the config loaded from `config.toml` at startup without writing
    /// it back. Apply failures are logged and leave the reported config intact.
    pub async fn apply_local_config(&self) {
        let Some(cfg) = self.local_config.lock().await.clone() else {
            return;
        };
        let desired = desired_from_node(&cfg);
        match apply_desired(self, &desired).await {
            Ok(()) => self.logs.info(format!(
                "local config revision {} applied from {}",
                cfg.revision,
                self.config_path.display()
            )),
            Err(e) => self.logs.warn(format!(
                "local config revision {} apply failed: {e}",
                cfg.revision
            )),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.opener.is_connected()
    }
}

fn load_local_config(path: &Path, logs: &LogForwarder) -> Option<NodeConfig> {
    match config::load(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            logs.warn(format!(
                "failed to load {}: {e}; ignoring local config",
                path.display()
            ));
            None
        }
    }
}

fn desired_from_node(cfg: &NodeConfig) -> DesiredConfig {
    DesiredConfig {
        revision: cfg.revision,
        name: cfg.name.clone(),
        rules: cfg.rules.clone(),
        autostart: cfg.autostart,
    }
}

fn node_from_desired(cfg: &DesiredConfig) -> NodeConfig {
    NodeConfig {
        revision: cfg.revision,
        name: cfg.name.clone(),
        rules: cfg.rules.clone(),
        autostart: cfg.autostart,
    }
}

/// yamux configuration; keep in sync with the host's `session::yamux_config`
/// (the agent does not depend on the host crate, so this is defined separately).
pub fn yamux_config() -> tokio_yamux::Config {
    tokio_yamux::Config {
        enable_keepalive: true,
        keepalive_interval: Duration::from_secs(15),
        max_stream_window_size: 1024 * 1024,
        max_stream_count: 1024,
        ..Default::default()
    }
}

/// Reconnect backoff: 1, 2, 4, 8, 10 seconds, capped at 10 seconds.
pub fn backoff_delay(attempt: usize) -> Duration {
    const DELAYS_SECS: [u64; 5] = [1, 2, 4, 8, 10];
    Duration::from_secs(DELAYS_SECS[attempt.min(DELAYS_SECS.len() - 1)])
}

/// The machine name from `COMPUTERNAME`, or `"unknown"` when missing/empty.
pub fn default_hostname() -> String {
    match std::env::var("COMPUTERNAME") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => "unknown".to_string(),
    }
}

/// Reads the Windows `MachineGuid` from the registry.
#[cfg(windows)]
fn machine_guid() -> Option<String> {
    use std::process::Command;

    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains("MachineGuid") {
            continue;
        }
        if let Some((_, rest)) = line.split_once("REG_SZ") {
            let value = rest.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn machine_guid() -> Option<String> {
    None
}

/// Forces `s` into the agent_id alphabet `[A-Za-z0-9._-]` (max 80 bytes).
fn sanitize_id(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(80)
        .collect();
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// Detects a stable agent id (`MachineGuid` on Windows), falling back to the
/// hostname; the result always satisfies `validate_agent_id`.
pub fn detect_agent_id() -> String {
    let raw = machine_guid().unwrap_or_else(default_hostname);
    sanitize_id(&raw)
}

/// Runs one session over an already established stream. Never returns an
/// error: failures are reported through [`SessionEnd::error`].
pub async fn run_session<S>(stream: S, shared: Arc<AgentShared>) -> SessionEnd
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let rx = shared.logs_rx.lock().await.take();
    let Some(rx) = rx else {
        shared.opener.set(None);
        return SessionEnd {
            handshaken: false,
            error: Some("log receiver unavailable".to_string()),
        };
    };

    let (end, rx) = session_inner(stream, &shared, rx).await;

    shared.opener.set(None);
    *shared.logs_rx.lock().await = Some(rx);
    match &end.error {
        Some(err) => shared.logs.warn(format!(
            "session ended (handshaken={}): {err}",
            end.handshaken
        )),
        None => shared
            .logs
            .info(format!("session ended (handshaken={})", end.handshaken)),
    }
    end
}

async fn session_inner<S>(
    stream: S,
    shared: &Arc<AgentShared>,
    rx: mpsc::Receiver<AgentLog>,
) -> (SessionEnd, mpsc::Receiver<AgentLog>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut session = tokio_yamux::Session::new_client(stream, yamux_config());
    let mut control = session.control();
    // Host-initiated streams (local port forwarding): read the stream kind
    // byte and dispatch. These streams bridge to a target inside the VM.
    let driver_shared = Arc::clone(shared);
    let mut driver = tokio::spawn(async move {
        while let Some(res) = futures_util::StreamExt::next(&mut session).await {
            match res {
                Ok(mut s) => {
                    let shared = Arc::clone(&driver_shared);
                    tokio::spawn(async move {
                        let mut kind = [0u8; 1];
                        if s.read_exact(&mut kind).await.is_err() {
                            return;
                        }
                        match kind[0] {
                            STREAM_KIND_REVERSE => handle_reverse_stream(s, shared).await,
                            other => {
                                shared.logs.warn(format!(
                                    "unexpected host-opened stream kind 0x{other:02x}"
                                ));
                                let _ = s.shutdown().await;
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });

    let out = session_body(&mut control, &mut driver, shared, rx).await;
    driver.abort();
    out
}

/// Handles a host-initiated local-forward stream: validates the requested
/// target against the currently applied local config, connects from inside
/// the VM, reports the status byte and bridges bytes both ways.
async fn handle_reverse_stream<S>(mut stream: S, shared: Arc<AgentShared>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let applied = { shared.applier.lock().await.current().cloned() };
    let (req, rule_id) = match read_tunnel_request_with_rule(&mut stream).await {
        Ok(pair) => pair,
        Err(e) => {
            shared
                .logs
                .warn(format!("local forward: invalid request: {e}"));
            let _ = stream
                .write_all(&[TunnelStatus::InvalidRequest.to_byte()])
                .await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    // Find an enabled local-mode rule matching the requested rule id (when
    // provided) whose configured target equals the requested target.
    let matched: Option<RuleConfig> = applied.as_ref().and_then(|cfg| {
        cfg.rules
            .iter()
            .find(|r| {
                r.enabled
                    && r.mode == TunnelMode::Local
                    && rule_id.as_deref().is_none_or(|id| r.id == id)
                    && r.target_addr
                        .as_deref()
                        .and_then(|raw| parse_host_port(raw).ok())
                        .is_some_and(|t| t == req)
            })
            .cloned()
    });
    let Some(rule) = matched else {
        shared.logs.warn(format!(
            "host forward stream rejected: no active local rule for {} (rule={})",
            req.host_port_string(),
            rule_id.as_deref().unwrap_or("-")
        ));
        let _ = stream
            .write_all(&[TunnelStatus::PolicyDenied.to_byte()])
            .await;
        let _ = stream.shutdown().await;
        return;
    };
    let label = format!("{}[{}]", req.host_port_string(), rule.id);
    let host = req.target_host();
    let mut target = match timeout(
        REVERSE_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), req.port)),
    )
    .await
    {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            shared.stats.error();
            shared
                .logs
                .warn(format!("local forward {label}: connect failed: {e}"));
            let _ = stream
                .write_all(&[TunnelStatus::ConnectFailed.to_byte()])
                .await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => {
            shared.stats.error();
            shared
                .logs
                .warn(format!("local forward {label}: connect timed out"));
            let _ = stream.write_all(&[TunnelStatus::Timeout.to_byte()]).await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    if let Err(e) = stream.write_all(&[TunnelStatus::Ok.to_byte()]).await {
        shared.stats.error();
        shared
            .logs
            .warn(format!("local forward {label}: failed to send status: {e}"));
        return;
    }

    let _guard = shared.stats.conn_guard();
    if let Err(e) = tokio::io::copy_bidirectional(&mut target, &mut stream).await {
        shared.stats.error();
        shared.logs.warn(format!("local forward {label}: {e}"));
    }
}

async fn session_body(
    control: &mut tokio_yamux::Control,
    driver: &mut tokio::task::JoinHandle<()>,
    shared: &AgentShared,
    rx: mpsc::Receiver<AgentLog>,
) -> (SessionEnd, mpsc::Receiver<AgentLog>) {
    let control_stream = match control.open_stream().await {
        Ok(stream) => stream,
        Err(e) => {
            shared.logs.warn(format!("open control stream failed: {e}"));
            return (
                SessionEnd {
                    handshaken: false,
                    error: Some(format!("open control stream failed: {e}")),
                },
                rx,
            );
        }
    };

    let (mut reader, mut writer) = tokio::io::split(control_stream);

    if let Err(e) = writer.write_all(&[STREAM_KIND_CONTROL]).await {
        shared
            .logs
            .warn(format!("control stream write failed: {e}"));
        return (
            SessionEnd {
                handshaken: false,
                error: Some(format!("control stream write failed: {e}")),
            },
            rx,
        );
    }

    let hello = ControlMessage::Hello {
        proto_version: PROTO_VERSION,
        agent_id: shared.args.agent_id.clone(),
        hostname: shared.args.hostname.clone(),
        version: shared.args.version.clone(),
        os: shared.args.os.clone(),
    };
    if let Err(e) = write_control_frame(&mut writer, &hello).await {
        shared.logs.warn(format!("hello write failed: {e}"));
        return (
            SessionEnd {
                handshaken: false,
                error: Some(format!("hello write failed: {e}")),
            },
            rx,
        );
    }

    // Report the locally persisted config so a host that has no persisted
    // state adopts it instead of overwriting it with defaults.
    let report = ControlMessage::ConfigReport {
        config: shared.local_config.lock().await.clone(),
    };
    if let Err(e) = write_control_frame(&mut writer, &report).await {
        shared.logs.warn(format!("config report write failed: {e}"));
        return (
            SessionEnd {
                handshaken: false,
                error: Some(format!("config report write failed: {e}")),
            },
            rx,
        );
    }

    // The first control frame after Hello/ConfigReport must be the host's
    // Config; only then is the host attached and able to accept tunnel streams.
    let first = match read_control_frame(&mut reader).await {
        Ok(Some(msg)) => msg,
        Ok(None) => {
            shared
                .logs
                .warn("control stream closed before first config");
            return (
                SessionEnd {
                    handshaken: false,
                    error: Some("control stream closed before first config".to_string()),
                },
                rx,
            );
        }
        Err(e) => {
            shared
                .logs
                .warn(format!("failed to read first control message: {e}"));
            return (
                SessionEnd {
                    handshaken: false,
                    error: Some(format!("failed to read first control message: {e}")),
                },
                rx,
            );
        }
    };
    let ControlMessage::Config(cfg) = first else {
        shared
            .logs
            .warn(format!("unexpected first control message: {first:?}"));
        return (
            SessionEnd {
                handshaken: false,
                error: Some(format!("unexpected first control message: {first:?}")),
            },
            rx,
        );
    };

    let handshaken = true;
    shared.opener.set(Some(control.clone()));

    // `read_control_frame` is not cancel-safe (it reads the frame in several
    // chunks), so read frames in a dedicated task and only select on the
    // cancel-safe `frames_rx.recv()` in the loop below.
    let (frames_tx, mut frames_rx) = mpsc::channel::<std::io::Result<Option<ControlMessage>>>(8);
    let read_task = tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let res = read_control_frame(&mut reader).await;
            let stop = matches!(res, Ok(None) | Err(_));
            if frames_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    if let Err(e) = apply_and_report(shared, desired_from_node(&cfg), &mut writer).await {
        read_task.abort();
        shared.logs.warn(format!("config result write failed: {e}"));
        return (
            SessionEnd {
                handshaken,
                error: Some(format!("config result write failed: {e}")),
            },
            rx,
        );
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut rx = rx;

    let end = loop {
        tokio::select! {
            res = frames_rx.recv() => {
                match res {
                    Some(Ok(Some(ControlMessage::Config(cfg)))) => {
                        if let Err(e) = apply_and_report(
                            shared,
                            desired_from_node(&cfg),
                            &mut writer,
                        )
                        .await
                        {
                            break SessionEnd {
                                handshaken,
                                error: Some(format!("config result write failed: {e}")),
                            };
                        }
                    }
                    Some(Ok(Some(_))) => {}
                    Some(Ok(None)) => {
                        break SessionEnd {
                            handshaken,
                            error: Some("control stream closed".to_string()),
                        };
                    }
                    Some(Err(e)) => {
                        break SessionEnd {
                            handshaken,
                            error: Some(format!("control stream error: {e}")),
                        };
                    }
                    None => {
                        break SessionEnd {
                            handshaken,
                            error: Some("control reader ended".to_string()),
                        };
                    }
                }
            }
            _ = ticker.tick() => {
                let applied_revision = {
                    let applier = shared.applier.lock().await;
                    applier.current().map(|a| a.revision)
                };
                let stats = ControlMessage::Stats {
                    uptime_secs: shared.stats.started.elapsed().as_secs(),
                    active_local_conns: shared.stats.active_local_conns.load(Ordering::Relaxed),
                    total_local_conns: shared.stats.total_local_conns.load(Ordering::Relaxed),
                    total_errors: shared.stats.total_errors.load(Ordering::Relaxed),
                    applied_revision,
                    dropped_logs: shared.logs.dropped_logs(),
                };
                if let Err(e) = write_control_frame(&mut writer, &stats).await {
                    break SessionEnd {
                        handshaken,
                        error: Some(format!("stats write failed: {e}")),
                    };
                }
            }
            msg = rx.recv() => {
                match msg {
                    Some(l) => {
                        let frame = ControlMessage::Log {
                            ts_ms: l.ts_ms,
                            level: l.level,
                            message: l.message,
                        };
                        if let Err(e) = write_control_frame(&mut writer, &frame).await {
                            break SessionEnd {
                                handshaken,
                                error: Some(format!("log write failed: {e}")),
                            };
                        }
                    }
                    None => {
                        break SessionEnd {
                            handshaken,
                            error: Some("log receiver closed".to_string()),
                        };
                    }
                }
            }
            res = &mut *driver => {
                let _ = res;
                break SessionEnd {
                    handshaken,
                    error: Some("yamux session ended".to_string()),
                };
            }
        }
    };

    read_task.abort();
    (end, rx)
}

fn validate_rule(rule: &RuleConfig) -> Result<Option<TunnelRequest>, String> {
    if rule.id.is_empty()
        || rule.id.len() > MAX_RULE_ID_LEN
        || !rule
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid rule id {:?}", rule.id));
    }
    if !rule.enabled {
        return Ok(None);
    }
    if rule.mode == TunnelMode::Local {
        // Agent does not listen; target validation still applies when set.
    }
    match rule.mode {
        TunnelMode::Proxy => {
            if rule.target_addr.is_some() {
                Err(format!(
                    "rule {}: target_addr is only valid for local or remote modes",
                    rule.id
                ))
            } else {
                Ok(None)
            }
        }
        TunnelMode::Local | TunnelMode::Remote => match rule.target_addr.as_deref() {
            None => Err(format!(
                "rule {}: target_addr is required for {} mode",
                rule.id,
                rule.mode.as_str()
            )),
            Some(raw) => parse_host_port(raw)
                .map(Some)
                .map_err(|e| format!("rule {}: invalid target_addr {raw:?}: {e}", rule.id)),
        },
    }
}

fn validate_desired(desired: &DesiredConfig) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for rule in &desired.rules {
        if !seen.insert(rule.id.as_str()) {
            return Err(format!("duplicate rule id: {}", rule.id));
        }
        validate_rule(rule)?;
    }
    Ok(())
}

fn build_on_accept(
    shared: &AgentShared,
) -> impl Fn(&RuleConfig, TcpStream) + Send + Sync + 'static {
    let ctx = shared.proxy_ctx();
    move |rule: &RuleConfig, stream: TcpStream| {
        let ctx = ctx.clone();
        let rule_id = rule.id.clone();
        let mode = rule.mode;
        let target = if mode == TunnelMode::Remote {
            rule.target_addr
                .as_deref()
                .and_then(|raw| parse_host_port(raw).ok())
        } else {
            None
        };
        tokio::spawn(async move {
            match (mode, target) {
                (TunnelMode::Remote, Some(target)) => {
                    handle_local_client(stream, ctx, target, rule_id).await
                }
                _ => handle_client(stream, ctx, rule_id).await,
            }
        });
    }
}

async fn apply_desired(shared: &AgentShared, desired: &DesiredConfig) -> Result<(), String> {
    validate_desired(desired)?;
    let mut applier = shared.applier.lock().await;
    let prev = applier.current().cloned();
    applier.apply(desired, build_on_accept(shared)).await?;
    // Sync autostart on first apply and whenever it changes. On failure the
    // listeners are restored to the previously applied configuration so the
    // host keeps seeing the old revision.
    let needs_sync = prev
        .as_ref()
        .is_none_or(|p| p.autostart != desired.autostart);
    if needs_sync {
        if let Err(err) = shared.autostart.apply(desired.autostart) {
            applier
                .rollback_to(prev.as_ref(), build_on_accept(shared))
                .await;
            return Err(format!(
                "autostart {} failed: {err}",
                if desired.autostart {
                    "enable"
                } else {
                    "disable"
                }
            ));
        }
    }
    Ok(())
}

/// Applies a desired config, persists it to `config.toml`, and reports the
/// result back to the host. The local config is updated only after both apply
/// and persistence succeed, so a failed save never overwrites the old file.
async fn apply_and_report<W: AsyncWrite + Unpin>(
    shared: &AgentShared,
    desired: DesiredConfig,
    writer: &mut W,
) -> std::io::Result<()> {
    let revision = desired.revision;
    let node_cfg = node_from_desired(&desired);
    let prev = shared.applier.lock().await.current().cloned();

    let result = match apply_desired(shared, &desired).await {
        Ok(()) => match config::save(&shared.config_path, &node_cfg) {
            Ok(()) => {
                *shared.local_config.lock().await = Some(node_cfg);
                let summary: Vec<String> = desired
                    .rules
                    .iter()
                    .map(|r| {
                        let target_note = r
                            .target_addr
                            .as_deref()
                            .map(|t| format!(" target={t}"))
                            .unwrap_or_default();
                        format!(
                            "{}[{}]:mode={} listen_addr={}{target_note} enabled={}",
                            r.name.as_deref().unwrap_or("-"),
                            r.id,
                            r.mode.as_str(),
                            r.listen_addr,
                            r.enabled
                        )
                    })
                    .collect();
                shared.logs.info(format!(
                    "config revision {revision} applied: autostart={} rules={} [{}] saved={}",
                    desired.autostart,
                    desired.rules.len(),
                    summary.join("; "),
                    shared.config_path.display()
                ));
                Ok(())
            }
            Err(e) => {
                // The live configuration was already switched before the file
                // write failed. Restore listeners and autostart so the agent
                // keeps matching the last successfully persisted revision.
                rollback_after_failed_save(shared, prev.as_ref()).await;
                let msg = format!(
                    "config revision {revision} applied but failed to save {}: {e}",
                    shared.config_path.display()
                );
                shared.logs.warn(msg.clone());
                Err(msg)
            }
        },
        Err(err) => {
            shared
                .logs
                .warn(format!("config revision {revision} apply failed: {err}"));
            Err(err)
        }
    };

    write_control_frame(
        writer,
        &ControlMessage::ConfigResult {
            revision,
            ok: result.is_ok(),
            error: result.err(),
        },
    )
    .await
}

/// Undoes live configuration changes after `config.toml` could not be
/// persisted, keeping listeners and the autostart entry consistent with the
/// previously saved configuration.
async fn rollback_after_failed_save(shared: &AgentShared, prev: Option<&AppliedConfig>) {
    let prev_autostart = prev.is_some_and(|p| p.autostart);
    if let Err(err) = shared.autostart.apply(prev_autostart) {
        shared.logs.warn(format!(
            "failed to restore autostart={prev_autostart}: {err}"
        ));
    }
    shared
        .applier
        .lock()
        .await
        .rollback_to(prev, build_on_accept(shared))
        .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Init,
    Online,
    Offline,
}

fn report_connect_failure(shared: &AgentShared, state: &mut LinkState, err: &str) {
    if *state != LinkState::Offline {
        shared.logs.warn(format!(
            "hvsock connect failed: {err}; retrying with backoff"
        ));
        *state = LinkState::Offline;
    }
}

/// Connects to the host's hvsock service and wraps the stream for async use.
async fn connect_stream(shared: &AgentShared) -> Result<AsyncHvStream, String> {
    let raw = HvStream::connect(
        shared.args.parent,
        shared.args.service_guid,
        HV_CONNECT_TIMEOUT,
    )
    .map_err(|e| e.to_string())?;
    AsyncHvStream::new(raw).map_err(|e| e.to_string())
}

/// Connects to the host over hvsock and runs sessions forever with backoff.
pub async fn run_forever(shared: Arc<AgentShared>) {
    shared.logs.info(format!(
        "connecting hvsock parent={} service={}",
        shared.args.parent, shared.args.service_guid
    ));
    let mut attempt: usize = 0;
    let mut state = LinkState::Init;

    loop {
        let handshaken = match connect_stream(&shared).await {
            Ok(stream) => {
                let end = run_session(stream, shared.clone()).await;
                if end.handshaken {
                    if state != LinkState::Online {
                        shared.logs.info("session established");
                        state = LinkState::Online;
                    }
                    if state != LinkState::Offline {
                        shared.logs.warn("session ended, reconnecting");
                        state = LinkState::Offline;
                    }
                    true
                } else {
                    let err = end
                        .error
                        .unwrap_or_else(|| "session ended before handshake".to_string());
                    report_connect_failure(&shared, &mut state, &err);
                    false
                }
            }
            Err(err) => {
                report_connect_failure(&shared, &mut state, &err);
                false
            }
        };

        if handshaken {
            attempt = 0;
        }
        let delay = backoff_delay(attempt);
        attempt = attempt.saturating_add(1);
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_sequence_is_capped() {
        let secs: Vec<u64> = (0..7).map(|i| backoff_delay(i).as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 10, 10, 10]);
    }

    #[test]
    fn hostname_and_agent_id_are_valid() {
        let id = detect_agent_id();
        assert!(hvproxy_proto::control::validate_agent_id(&id), "{id}");
        assert!(!default_hostname().is_empty());
    }
}

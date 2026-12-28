use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};
use tokio::task::AbortHandle;

use hvproxy_proto::consts::DEFAULT_LISTEN_ADDR;
use hvproxy_proto::control::{ControlMessage, NodeConfig, RuleConfig, DEFAULT_RULE_ID};
use hvproxy_proto::tunnel::{TunnelMode, TunnelRequest};

use crate::install::InstallService;
use crate::remote::RemoteManager;
use crate::store::{validate_agent_config_update, AgentConfig, AgentConfigUpdate, LastKnown};

const EVENT_CAP: usize = 256;
const HISTORY_CAP: usize = 600;
const LOG_CAP: usize = 5000;
const DEFAULT_LOG_QUERY_LIMIT: usize = 500;
const MAX_LOG_QUERY_LIMIT: usize = 5000;

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdSource {
    VmVmid,
    AgentId,
}

#[derive(Debug, Default)]
pub struct NodeCounters {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentStats {
    pub uptime_secs: u64,
    pub active_local_conns: u32,
    pub total_local_conns: u64,
    pub total_errors: u64,
    pub applied_revision: Option<u64>,
    pub dropped_logs: u64,
}

#[derive(Debug, Clone)]
pub struct AgentRuntime {
    pub node_id: String,
    pub agent_id: String,
    pub id_source: IdSource,
    pub hostname: Option<String>,
    pub version: Option<String>,
    pub os: Option<String>,
    pub online: bool,
    pub last_seen_ms: Option<u64>,
    pub connected_at_ms: Option<u64>,
    pub config: AgentConfig,
    pub applied_revision: Option<u64>,
    pub apply_error: Option<String>,
    /// Host-side listeners bound for enabled `Local` rules (keyed by rule id).
    pub host_listeners: Vec<HostListenerView>,
    pub stats: Option<AgentStats>,
    pub counters: Arc<NodeCounters>,
}

/// Host-side listener status for one `Local` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostListenerView {
    pub rule_id: String,
    /// Bound host address, e.g. `127.0.0.1:18080`.
    pub listener: Option<String>,
    /// Last host-side bind error, if any.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub ts_ms: u64,
    pub active_tunnels: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentView {
    pub node_id: String,
    pub id_source: IdSource,
    pub hostname: Option<String>,
    pub version: Option<String>,
    pub os: Option<String>,
    pub online: bool,
    pub last_seen_ms: Option<u64>,
    pub connected_at_ms: Option<u64>,
    pub config: AgentConfig,
    pub applied_revision: Option<u64>,
    pub apply_error: Option<String>,
    /// Host-side listener status for enabled `Local` rules.
    pub host_listeners: Vec<HostListenerView>,
    pub stats: Option<AgentStats>,
    pub active_tunnels: u64,
    pub bytes_up_total: u64,
    pub bytes_down_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelView {
    pub id: u64,
    pub node_id: String,
    pub hostname: Option<String>,
    pub mode: TunnelMode,
    /// Rule that carried this tunnel, if known.
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub started_at_ms: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostView {
    pub version: String,
    pub uptime_secs: u64,
    pub service_guid: String,
    pub default_upstream_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rates {
    pub up_bps: u64,
    pub down_bps: u64,
    pub active_tunnels: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub ts_ms: u64,
    pub host: HostView,
    pub rates: Rates,
    pub agents: Vec<AgentView>,
    pub tunnels: Vec<TunnelView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    Host,
    Agent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub source: LogSource,
    pub node_id: Option<String>,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub enum ServerEvent {
    Snapshot(Snapshot),
    Log(LogEntry),
}

#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    pub level: Option<String>,
    pub node_id: Option<String>,
    pub q: Option<String>,
    pub limit: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SaveAgentConfigError {
    NotFound,
    Invalid(String),
    Unavailable(String),
}

impl std::fmt::Display for SaveAgentConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "node not found or offline"),
            Self::Invalid(msg) => write!(f, "{msg}"),
            Self::Unavailable(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SaveAgentConfigError {}

/// Outcome of trying to push a control message to a node session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// The message was queued on the session channel.
    Pushed,
    /// No session is registered for the node (node offline).
    NoSession,
    /// A session exists but its control channel is full.
    Full,
}

#[derive(Debug, Clone)]
pub struct HostMeta {
    pub version: String,
    pub service_guid: String,
    pub default_upstream_proxy: Option<String>,
    pub connect_timeout: Duration,
    pub started: Instant,
}

#[derive(Debug, Default)]
pub struct Totals {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub finished_tunnels: AtomicU64,
}

#[derive(Debug)]
pub struct TunnelEntry {
    pub id: u64,
    pub node_id: String,
    pub mode: TunnelMode,
    pub rule_id: Option<String>,
    pub rule_name: Option<String>,
    pub host: String,
    pub port: u16,
    pub started_at_ms: u64,
    pub counters: Arc<NodeCounters>,
}

pub struct SessionEntry {
    pub session_id: u64,
    pub abort: AbortHandle,
    pub tx: mpsc::Sender<ControlMessage>,
    pub control: tokio_yamux::Control,
}

pub struct AppState {
    pub meta: HostMeta,
    pub agents: RwLock<HashMap<String, AgentRuntime>>,
    pub tunnels: RwLock<HashMap<u64, TunnelEntry>>,
    pub totals: Totals,
    pub history: Mutex<VecDeque<Sample>>,
    pub logs: Mutex<VecDeque<LogEntry>>,
    pub events: broadcast::Sender<ServerEvent>,
    pub sessions: Mutex<HashMap<String, SessionEntry>>,
    pub remote: RemoteManager,
    pub install: InstallService,
    last_sample: Mutex<Option<(Instant, u64, u64)>>,
    next_tunnel_id: AtomicU64,
    next_session_id: AtomicU64,
}

impl AppState {
    pub fn new(meta: HostMeta) -> Arc<Self> {
        let (events, _) = broadcast::channel(EVENT_CAP);
        Arc::new(Self {
            meta,
            agents: RwLock::new(HashMap::new()),
            tunnels: RwLock::new(HashMap::new()),
            totals: Totals::default(),
            history: Mutex::new(VecDeque::new()),
            logs: Mutex::new(VecDeque::new()),
            events,
            sessions: Mutex::new(HashMap::new()),
            remote: RemoteManager::default(),
            install: InstallService::default(),
            last_sample: Mutex::new(None),
            next_tunnel_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
        })
    }

    pub fn record_log(
        &self,
        source: LogSource,
        node_id: Option<String>,
        level: &str,
        message: String,
    ) {
        let entry = LogEntry {
            ts_ms: unix_ms(),
            source,
            node_id,
            level: level.to_string(),
            message,
        };
        {
            let mut logs = lock_mutex(&self.logs);
            logs.push_back(entry.clone());
            while logs.len() > LOG_CAP {
                logs.pop_front();
            }
        }
        let _ = self.events.send(ServerEvent::Log(entry));
    }

    pub fn host_log(&self, level: &str, message: impl Into<String>) {
        let message = message.into();
        if level.eq_ignore_ascii_case("error") {
            tracing::error!("{message}");
        } else if level.eq_ignore_ascii_case("warn") {
            tracing::warn!("{message}");
        } else {
            tracing::info!("{message}");
        }
        self.record_log(LogSource::Host, None, level, message);
    }

    pub fn add_tunnel(
        &self,
        node_id: &str,
        req: &TunnelRequest,
        mode: TunnelMode,
        rule_id: Option<&str>,
        rule_name: Option<&str>,
    ) -> (u64, Arc<NodeCounters>) {
        let id = self.next_tunnel_id.fetch_add(1, Ordering::Relaxed);
        let counters = Arc::new(NodeCounters::default());
        let entry = TunnelEntry {
            id,
            node_id: node_id.to_string(),
            mode,
            rule_id: rule_id.map(str::to_string),
            rule_name: rule_name.map(str::to_string),
            host: req.target_host(),
            port: req.port,
            started_at_ms: unix_ms(),
            counters: counters.clone(),
        };
        write_lock(&self.tunnels).insert(id, entry);
        (id, counters)
    }

    /// Returns the byte counters for a node; unknown nodes get a fresh
    /// detached counter set that is not inserted into `agents`.
    pub fn node_counters(&self, node_id: &str) -> Arc<NodeCounters> {
        let existing = read_lock(&self.agents)
            .get(node_id)
            .map(|a| a.counters.clone());
        existing.unwrap_or_else(|| Arc::new(NodeCounters::default()))
    }

    pub fn finish_tunnel(&self, id: u64) {
        let entry = { write_lock(&self.tunnels).remove(&id) };
        let Some(entry) = entry else {
            return;
        };
        self.totals.finished_tunnels.fetch_add(1, Ordering::Relaxed);
        let dur_ms = unix_ms().saturating_sub(entry.started_at_ms);
        let up = entry.counters.up.load(Ordering::Relaxed);
        let down = entry.counters.down.load(Ordering::Relaxed);
        self.host_log(
            "info",
            format!(
                "tunnel #{} [{}] closed: {} -> {}:{} rule={} up={} down={} dur={}ms",
                id,
                entry.mode.as_str(),
                entry.node_id,
                entry.host,
                entry.port,
                entry.rule_id.as_deref().unwrap_or("-"),
                up,
                down,
                dur_ms
            ),
        );
    }

    fn build_snapshot(&self, ts_ms: u64, up_bps: u64, down_bps: u64) -> Snapshot {
        let agents_guard = read_lock(&self.agents);
        let tunnels_guard = read_lock(&self.tunnels);

        let active_tunnels = tunnels_guard.len() as u64;

        let mut agents: Vec<AgentView> = agents_guard
            .values()
            .filter(|a| a.online)
            .map(|a| {
                let node_active = tunnels_guard
                    .values()
                    .filter(|t| t.node_id == a.node_id)
                    .count() as u64;
                AgentView {
                    node_id: a.node_id.clone(),
                    id_source: a.id_source,
                    hostname: a.hostname.clone(),
                    version: a.version.clone(),
                    os: a.os.clone(),
                    online: a.online,
                    last_seen_ms: a.last_seen_ms,
                    connected_at_ms: a.connected_at_ms,
                    config: a.config.clone(),
                    applied_revision: a.applied_revision,
                    apply_error: a.apply_error.clone(),
                    host_listeners: a.host_listeners.clone(),
                    stats: a.stats.clone(),
                    active_tunnels: node_active,
                    bytes_up_total: a.counters.up.load(Ordering::Relaxed),
                    bytes_down_total: a.counters.down.load(Ordering::Relaxed),
                }
            })
            .collect();
        agents.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let mut tunnels: Vec<TunnelView> = tunnels_guard
            .values()
            .map(|t| TunnelView {
                id: t.id,
                node_id: t.node_id.clone(),
                hostname: agents_guard
                    .get(&t.node_id)
                    .and_then(|a| a.hostname.clone()),
                mode: t.mode,
                rule_id: t.rule_id.clone(),
                rule_name: t.rule_name.clone(),
                host: t.host.clone(),
                port: t.port,
                started_at_ms: t.started_at_ms,
                bytes_up: t.counters.up.load(Ordering::Relaxed),
                bytes_down: t.counters.down.load(Ordering::Relaxed),
            })
            .collect();
        tunnels.sort_by_key(|t| t.id);

        drop(tunnels_guard);
        drop(agents_guard);

        Snapshot {
            ts_ms,
            host: HostView {
                version: self.meta.version.clone(),
                uptime_secs: self.meta.started.elapsed().as_secs(),
                service_guid: self.meta.service_guid.clone(),
                default_upstream_proxy: self.meta.default_upstream_proxy.clone(),
            },
            rates: Rates {
                up_bps,
                down_bps,
                active_tunnels,
            },
            agents,
            tunnels,
        }
    }

    fn rates_from(
        last: Option<(Instant, u64, u64)>,
        now: Instant,
        up_total: u64,
        down_total: u64,
    ) -> (u64, u64) {
        match last {
            Some((prev_now, prev_up, prev_down)) => {
                let elapsed_ms = now.saturating_duration_since(prev_now).as_millis() as u64;
                let up_delta = up_total.saturating_sub(prev_up);
                let down_delta = down_total.saturating_sub(prev_down);
                (
                    up_delta
                        .saturating_mul(1000)
                        .checked_div(elapsed_ms)
                        .unwrap_or(0),
                    down_delta
                        .saturating_mul(1000)
                        .checked_div(elapsed_ms)
                        .unwrap_or(0),
                )
            }
            None => (0, 0),
        }
    }

    pub fn sample_at(&self, now: Instant, ts_ms: u64) -> Snapshot {
        let up_total = self.totals.up.load(Ordering::Relaxed);
        let down_total = self.totals.down.load(Ordering::Relaxed);

        let (up_bps, down_bps) = {
            let mut last = lock_mutex(&self.last_sample);
            let rates = Self::rates_from(*last, now, up_total, down_total);
            *last = Some((now, up_total, down_total));
            rates
        };

        let snapshot = self.build_snapshot(ts_ms, up_bps, down_bps);

        {
            let mut history = lock_mutex(&self.history);
            history.push_back(Sample {
                ts_ms,
                active_tunnels: snapshot.rates.active_tunnels,
                up_bps,
                down_bps,
            });
            while history.len() > HISTORY_CAP {
                history.pop_front();
            }
        }

        let _ = self.events.send(ServerEvent::Snapshot(snapshot.clone()));
        snapshot
    }

    /// Returns the current snapshot using the last sampler baseline, without
    /// writing history, broadcasting or advancing the baseline.
    pub fn snapshot_now(&self) -> Snapshot {
        let up_total = self.totals.up.load(Ordering::Relaxed);
        let down_total = self.totals.down.load(Ordering::Relaxed);
        let (up_bps, down_bps) = {
            let last = lock_mutex(&self.last_sample);
            Self::rates_from(*last, Instant::now(), up_total, down_total)
        };
        self.build_snapshot(unix_ms(), up_bps, down_bps)
    }

    pub fn spawn_sampler(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                state.sample_at(Instant::now(), unix_ms());
            }
        })
    }

    pub fn history(&self, seconds: u64) -> Vec<Sample> {
        let now = unix_ms();
        let cutoff = now.saturating_sub(seconds.saturating_mul(1000));
        let history = lock_mutex(&self.history);
        history
            .iter()
            .filter(|s| s.ts_ms >= cutoff)
            .cloned()
            .collect()
    }

    pub fn logs_query(&self, q: &LogQuery) -> Vec<LogEntry> {
        let limit = if q.limit == 0 {
            DEFAULT_LOG_QUERY_LIMIT
        } else {
            q.limit.min(MAX_LOG_QUERY_LIMIT)
        };
        let level = q.level.as_ref().map(|l| l.to_lowercase());
        let needle = q.q.as_ref().map(|s| s.to_lowercase());
        let logs = lock_mutex(&self.logs);
        let mut matched: Vec<LogEntry> = logs
            .iter()
            .rev()
            .filter(|e| {
                let level_ok = match level.as_ref() {
                    Some(lvl) => e.level.to_lowercase() == *lvl,
                    None => true,
                };
                let node_ok = match q.node_id.as_ref() {
                    Some(nid) => e.node_id.as_deref() == Some(nid.as_str()),
                    None => true,
                };
                let needle_ok = match needle.as_ref() {
                    Some(needle) => e.message.to_lowercase().contains(needle),
                    None => true,
                };
                level_ok && node_ok && needle_ok
            })
            .take(limit)
            .cloned()
            .collect();
        matched.reverse();
        matched
    }

    pub fn register_session(
        &self,
        node_id: &str,
        abort: AbortHandle,
        tx: mpsc::Sender<ControlMessage>,
        control: tokio_yamux::Control,
    ) -> u64 {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let old = lock_mutex(&self.sessions).insert(
            node_id.to_string(),
            SessionEntry {
                session_id,
                abort,
                tx,
                control,
            },
        );
        if let Some(old) = old {
            old.abort.abort();
        }
        session_id
    }

    /// Clones the yamux control handle for an online node session, used to
    /// open host-initiated reverse-forwarding streams.
    pub fn session_control(&self, node_id: &str) -> Option<tokio_yamux::Control> {
        lock_mutex(&self.sessions)
            .get(node_id)
            .map(|s| s.control.clone())
    }

    pub fn unregister_session(&self, node_id: &str, session_id: u64) -> bool {
        let mut sessions = lock_mutex(&self.sessions);
        if sessions
            .get(node_id)
            .is_some_and(|s| s.session_id == session_id)
        {
            sessions.remove(node_id);
            true
        } else {
            false
        }
    }

    pub fn push_config(&self, node_id: &str, msg: &ControlMessage) -> PushOutcome {
        let tx = lock_mutex(&self.sessions)
            .get(node_id)
            .map(|s| s.tx.clone());
        match tx {
            Some(tx) => match tx.try_send(msg.clone()) {
                Ok(()) => PushOutcome::Pushed,
                Err(_) => PushOutcome::Full,
            },
            None => PushOutcome::NoSession,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mark_online(
        &self,
        node_id: &str,
        id_source: IdSource,
        agent_id: &str,
        hostname: &str,
        version: &str,
        os: &str,
        reported: Option<NodeConfig>,
        now_ms: u64,
    ) -> AgentConfig {
        let last_known = LastKnown {
            hostname: hostname.to_string(),
            version: version.to_string(),
            os: os.to_string(),
            last_seen_ms: now_ms,
        };
        let reported = match reported {
            Some(n) => match validate_agent_config_update(&AgentConfigUpdate::from(&n)) {
                Ok(()) => Some(n),
                Err(e) => {
                    self.host_log(
                        "warn",
                        format!("node {node_id} reported invalid config: {e}; ignoring it"),
                    );
                    None
                }
            },
            None => None,
        };

        let mut agents = write_lock(&self.agents);
        match agents.entry(node_id.to_string()) {
            Entry::Occupied(mut e) => {
                apply_online(
                    e.get_mut(),
                    id_source,
                    agent_id,
                    hostname,
                    version,
                    os,
                    now_ms,
                    last_known,
                );
                if let Some(n) = reported {
                    apply_node_config(&mut e.get_mut().config, n);
                }
                e.get().config.clone()
            }
            Entry::Vacant(v) => {
                let mut cfg = default_agent_config(node_id, agent_id, last_known);
                if let Some(n) = reported {
                    apply_node_config(&mut cfg, n);
                }
                let config = cfg.clone();
                v.insert(AgentRuntime {
                    node_id: node_id.to_string(),
                    agent_id: agent_id.to_string(),
                    id_source,
                    hostname: Some(hostname.to_string()),
                    version: Some(version.to_string()),
                    os: Some(os.to_string()),
                    online: true,
                    last_seen_ms: Some(now_ms),
                    connected_at_ms: Some(now_ms),
                    config: cfg,
                    applied_revision: None,
                    apply_error: None,
                    host_listeners: Vec::new(),
                    stats: None,
                    counters: Arc::new(NodeCounters::default()),
                });
                config
            }
        }
    }

    pub fn mark_offline(&self, node_id: &str, session_id: u64) -> bool {
        if !self.unregister_session(node_id, session_id) {
            return false;
        }
        self.remote.stop(node_id);
        write_lock(&self.agents).remove(node_id);

        let tunnel_ids: Vec<u64> = {
            let tunnels = read_lock(&self.tunnels);
            tunnels
                .values()
                .filter(|t| t.node_id == node_id)
                .map(|t| t.id)
                .collect()
        };
        for id in tunnel_ids {
            self.finish_tunnel(id);
        }

        self.host_log("info", format!("node {node_id} offline"));
        true
    }

    pub fn apply_config_result(
        &self,
        node_id: &str,
        revision: u64,
        ok: bool,
        error: Option<String>,
    ) {
        let mut agents = write_lock(&self.agents);
        match agents.get_mut(node_id) {
            Some(rt) => {
                if ok {
                    rt.applied_revision = Some(revision);
                    rt.apply_error = None;
                } else {
                    rt.apply_error = Some(error.unwrap_or_else(|| "apply failed".into()));
                }
            }
            None => {
                drop(agents);
                self.host_log("warn", format!("config result from unknown node {node_id}"));
            }
        }
    }

    pub fn update_stats(&self, node_id: &str, stats: AgentStats) {
        let mut agents = write_lock(&self.agents);
        if let Some(rt) = agents.get_mut(node_id) {
            rt.stats = Some(stats);
            rt.last_seen_ms = Some(unix_ms());
        }
    }

    /// Validates an agent config update, bumps its revision, pushes it to the
    /// online agent and only then updates the in-memory runtime. The host does
    /// not persist node configuration; the agent writes `config.toml`.
    pub fn save_agent_config(
        &self,
        node_id: &str,
        update: AgentConfigUpdate,
    ) -> Result<AgentConfig, SaveAgentConfigError> {
        let cfg = {
            let agents = read_lock(&self.agents);
            let Some(rt) = agents.get(node_id).filter(|rt| rt.online) else {
                return Err(SaveAgentConfigError::NotFound);
            };
            validate_agent_config_update(&update).map_err(SaveAgentConfigError::Invalid)?;
            let mut cfg = rt.config.clone();
            cfg.revision += 1;
            cfg.name = update.name;
            cfg.rules = update.rules;
            cfg.autostart = update.autostart;
            cfg
        };

        match self.push_config(node_id, &crate::session::config_message(&cfg)) {
            PushOutcome::Pushed => {}
            PushOutcome::NoSession => {
                self.host_log(
                    "warn",
                    format!(
                        "failed to push config revision {} to {node_id}: node offline",
                        cfg.revision
                    ),
                );
                return Err(SaveAgentConfigError::Unavailable(
                    "node is offline; config was not delivered".into(),
                ));
            }
            PushOutcome::Full => {
                self.host_log(
                    "warn",
                    format!(
                        "failed to push config revision {} to {node_id}: session channel full",
                        cfg.revision
                    ),
                );
                return Err(SaveAgentConfigError::Unavailable(
                    "agent control channel is busy; try again".into(),
                ));
            }
        }

        {
            let mut agents = write_lock(&self.agents);
            let Some(rt) = agents.get_mut(node_id) else {
                return Err(SaveAgentConfigError::Unavailable(
                    "node went offline before the config was delivered".into(),
                ));
            };
            rt.config = cfg.clone();
        }
        self.host_log(
            "info",
            format!("pushed config revision {} to {node_id}", cfg.revision),
        );
        Ok(cfg)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_online(
    rt: &mut AgentRuntime,
    id_source: IdSource,
    agent_id: &str,
    hostname: &str,
    version: &str,
    os: &str,
    now_ms: u64,
    last_known: LastKnown,
) {
    rt.id_source = id_source;
    rt.agent_id = agent_id.to_string();
    rt.hostname = Some(hostname.to_string());
    rt.version = Some(version.to_string());
    rt.os = Some(os.to_string());
    rt.online = true;
    rt.last_seen_ms = Some(now_ms);
    rt.connected_at_ms = Some(now_ms);
    rt.applied_revision = None;
    rt.apply_error = None;
    rt.host_listeners.clear();
    rt.config.agent_id = agent_id.to_string();
    rt.config.last_known = Some(last_known);
}

fn apply_node_config(cfg: &mut AgentConfig, n: NodeConfig) {
    cfg.revision = n.revision;
    cfg.name = n.name;
    cfg.rules = n.rules;
    cfg.autostart = n.autostart;
}

fn default_agent_config(node_id: &str, agent_id: &str, last_known: LastKnown) -> AgentConfig {
    AgentConfig {
        node_id: node_id.to_string(),
        agent_id: agent_id.to_string(),
        revision: 1,
        name: None,
        rules: vec![RuleConfig {
            id: DEFAULT_RULE_ID.into(),
            name: None,
            mode: TunnelMode::Proxy,
            listen_addr: DEFAULT_LISTEN_ADDR.into(),
            target_addr: None,
            upstream_proxy: None,
            enabled: true,
        }],
        autostart: false,
        last_known: Some(last_known),
    }
}

#[cfg(test)]
pub(crate) fn test_meta() -> HostMeta {
    HostMeta {
        version: "0.1.0".into(),
        service_guid: "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30".into(),
        default_upstream_proxy: None,
        connect_timeout: Duration::from_secs(10),
        started: Instant::now(),
    }
}

#[cfg(test)]
pub(crate) fn make_runtime(node_id: &str) -> AgentRuntime {
    AgentRuntime {
        node_id: node_id.into(),
        agent_id: "a1".into(),
        id_source: IdSource::VmVmid,
        hostname: Some("HOST-A".into()),
        version: Some("0.1.0".into()),
        os: Some("windows".into()),
        online: true,
        last_seen_ms: None,
        connected_at_ms: None,
        config: AgentConfig {
            node_id: node_id.into(),
            agent_id: "a1".into(),
            revision: 1,
            name: None,
            rules: vec![RuleConfig {
                id: DEFAULT_RULE_ID.into(),
                name: None,
                mode: TunnelMode::Proxy,
                listen_addr: DEFAULT_LISTEN_ADDR.into(),
                target_addr: None,
                upstream_proxy: None,
                enabled: true,
            }],
            autostart: false,
            last_known: None,
        },
        applied_revision: None,
        apply_error: None,
        host_listeners: Vec::new(),
        stats: None,
        counters: Arc::new(NodeCounters::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvproxy_proto::control::ControlMessage;
    use hvproxy_proto::tunnel::{TunnelAddr, TunnelRequest};
    use std::sync::atomic::Ordering;

    pub(crate) fn dummy_control() -> tokio_yamux::Control {
        let (a, _b) = tokio::io::duplex(64);
        tokio_yamux::Session::new_client(a, crate::session::yamux_config()).control()
    }

    #[tokio::test]
    async fn logs_ring_cap_and_query_filters() {
        let st = AppState::new(test_meta());
        for i in 0..5005u32 {
            let level = if i % 2 == 0 { "info" } else { "warn" };
            st.record_log(
                LogSource::Agent,
                Some("vm-a".into()),
                level,
                format!("msg-{i:05}"),
            );
        }
        assert_eq!(st.logs.lock().unwrap().len(), 5000);
        assert_eq!(
            st.logs.lock().unwrap().front().unwrap().message,
            "msg-00005"
        );
        let q = LogQuery {
            level: Some("warn".into()),
            node_id: Some("vm-a".into()),
            q: Some("msg-0500".into()),
            limit: 0,
        };
        let got = st.logs_query(&q);
        assert_eq!(got.len(), 2); // msg-05001 / msg-05003
        assert!(got
            .iter()
            .all(|e| e.level == "warn" && e.message.contains("msg-0500")));
        assert_eq!(
            st.logs_query(&LogQuery {
                q: Some("MSG-0500".into()),
                ..Default::default()
            })
            .len(),
            5
        ); // 大小写不敏感
        assert_eq!(
            st.logs_query(&LogQuery {
                limit: 99999,
                ..Default::default()
            })
            .len(),
            5000
        );
        assert!(st
            .logs_query(&LogQuery {
                node_id: Some("vm-z".into()),
                ..Default::default()
            })
            .is_empty());
    }

    #[test]
    fn sample_rates_history_and_snapshot() {
        let st = AppState::new(test_meta());
        st.agents
            .write()
            .unwrap()
            .insert("vm-a".into(), make_runtime("vm-a"));
        let t0 = Instant::now();
        let snap0 = st.sample_at(t0, 1000);
        assert_eq!(snap0.rates.up_bps, 0);
        st.totals.up.store(2048, Ordering::Relaxed);
        st.totals.down.store(4096, Ordering::Relaxed);
        let req = TunnelRequest::new(TunnelAddr::Domain("example.com".into()), 80).unwrap();
        let (tid, _c) = st.add_tunnel("vm-a", &req, TunnelMode::Proxy, Some("default"), None);
        let snap1 = st.sample_at(t0 + Duration::from_secs(2), 3000);
        assert_eq!(snap1.rates.up_bps, 1024);
        assert_eq!(snap1.rates.down_bps, 2048);
        assert_eq!(snap1.rates.active_tunnels, 1);
        assert_eq!(snap1.tunnels[0].id, tid);
        assert_eq!(snap1.tunnels[0].mode, TunnelMode::Proxy);
        assert_eq!(snap1.tunnels[0].hostname.as_deref(), Some("HOST-A"));
        assert_eq!(snap1.agents[0].active_tunnels, 1);
        st.finish_tunnel(tid);
        assert_eq!(st.totals.finished_tunnels.load(Ordering::Relaxed), 1);
        assert_eq!(
            st.sample_at(t0 + Duration::from_secs(2), 3000)
                .rates
                .active_tunnels,
            0
        );
    }

    #[tokio::test]
    async fn history_filter_and_caps() {
        let st = AppState::new(test_meta());
        let now = unix_ms();
        let t0 = Instant::now();
        for i in 0..605u64 {
            st.sample_at(t0, now - 605_000 + i * 1000);
        }
        let h = st.history.lock().unwrap();
        assert_eq!(h.len(), 600);
        assert_eq!(h.front().unwrap().ts_ms, now - 605_000 + 5 * 1000);
        drop(h);
        let n = st.history(60).len();
        assert!((59..=61).contains(&n), "{n}");
    }

    #[test]
    fn mark_online_adopts_reported_config_and_rejects_invalid() {
        let st = AppState::new(test_meta());
        let reported = NodeConfig {
            revision: 4,
            name: Some("build".into()),
            autostart: true,
            rules: vec![RuleConfig {
                id: "db".into(),
                name: Some("Database".into()),
                mode: TunnelMode::Local,
                listen_addr: "127.0.0.1:8888".into(),
                target_addr: Some("db.internal:5432".into()),
                upstream_proxy: None,
                enabled: false,
            }],
        };
        let cfg = st.mark_online(
            "vm-abc",
            IdSource::VmVmid,
            "a1",
            "HOST-A",
            "0.1.0",
            "windows",
            Some(reported.clone()),
            123,
        );
        assert_eq!(cfg.revision, 4);
        assert_eq!(cfg.name.as_deref(), Some("build"));
        assert!(cfg.autostart);
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].id, "db");
        assert_eq!(cfg.rules[0].mode, TunnelMode::Local);
        assert_eq!(cfg.rules[0].listen_addr, "127.0.0.1:8888");
        assert_eq!(
            cfg.rules[0].target_addr.as_deref(),
            Some("db.internal:5432")
        );
        assert!(!cfg.rules[0].enabled);
        assert_eq!(cfg.last_known.as_ref().unwrap().last_seen_ms, 123);

        let default_cfg = st.mark_online(
            "vm-def",
            IdSource::VmVmid,
            "a2",
            "HOST-B",
            "0.1.0",
            "linux",
            None,
            456,
        );
        assert_eq!(default_cfg.revision, 1);
        assert_eq!(default_cfg.rules.len(), 1);
        assert_eq!(default_cfg.rules[0].id, DEFAULT_RULE_ID);
        assert_eq!(default_cfg.rules[0].mode, TunnelMode::Proxy);
        assert_eq!(default_cfg.rules[0].listen_addr, DEFAULT_LISTEN_ADDR);
        assert!(default_cfg.rules[0].enabled);

        let mut invalid = reported.clone();
        invalid.rules[0].listen_addr = "not-an-addr".into();
        let fallback = st.mark_online(
            "vm-bad",
            IdSource::VmVmid,
            "a3",
            "HOST-C",
            "0.1.0",
            "windows",
            Some(invalid),
            789,
        );
        assert_eq!(fallback.revision, 1);
        assert_eq!(fallback.rules[0].listen_addr, DEFAULT_LISTEN_ADDR);
        assert!(fallback.rules[0].enabled);
    }

    #[tokio::test]
    async fn mark_offline_removes_node_from_runtime_and_snapshot() {
        let st = AppState::new(test_meta());
        let handle = tokio::spawn(async { std::future::pending::<()>().await });
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let sid = st.register_session("vm-a", handle.abort_handle(), tx, dummy_control());
        st.mark_online(
            "vm-a",
            IdSource::VmVmid,
            "a1",
            "HOST-A",
            "0.1.0",
            "windows",
            None,
            100,
        );
        assert_eq!(st.snapshot_now().agents.len(), 1);

        assert!(st.mark_offline("vm-a", sid));
        assert!(st.agents.read().unwrap().get("vm-a").is_none());
        assert!(st.snapshot_now().agents.is_empty());
        assert!(!st.mark_offline("vm-a", sid));
    }

    #[tokio::test]
    async fn session_registry_replaces_old_and_pushes_config() {
        // 用 tokio::spawn(async {}) 得到 JoinHandle，取其 abort_handle()
        let st = AppState::new(test_meta());
        let h1 = tokio::spawn(async { std::future::pending::<()>().await });
        let (tx1, _rx1) = tokio::sync::mpsc::channel(4);
        let sid1 = st.register_session("vm-a", h1.abort_handle(), tx1, dummy_control());
        let h2 = tokio::spawn(async { std::future::pending::<()>().await });
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(4);
        let sid2 = st.register_session("vm-a", h2.abort_handle(), tx2, dummy_control());
        assert_ne!(sid1, sid2);
        assert!(h1.await.unwrap_err().is_cancelled()); // 旧会话任务已被 abort
        assert!(!st.unregister_session("vm-a", sid1)); // 旧 session_id 不能再反注册新会话
        let cfg = ControlMessage::Config(NodeConfig {
            revision: 1,
            name: None,
            autostart: false,
            rules: vec![RuleConfig {
                id: DEFAULT_RULE_ID.into(),
                name: None,
                mode: TunnelMode::Proxy,
                listen_addr: DEFAULT_LISTEN_ADDR.into(),
                target_addr: None,
                upstream_proxy: None,
                enabled: true,
            }],
        });
        assert_eq!(st.push_config("vm-a", &cfg), PushOutcome::Pushed);
        assert_eq!(rx2.recv().await, Some(cfg.clone()));
        assert_eq!(st.push_config("vm-missing", &cfg), PushOutcome::NoSession);
        assert!(st.unregister_session("vm-a", sid2));
        assert_eq!(st.push_config("vm-a", &cfg), PushOutcome::NoSession);
    }

    #[tokio::test]
    async fn push_config_reports_full_channel() {
        let st = AppState::new(test_meta());
        let handle = tokio::spawn(async { std::future::pending::<()>().await });
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        st.register_session("vm-a", handle.abort_handle(), tx, dummy_control());
        let cfg = ControlMessage::Config(NodeConfig {
            revision: 1,
            name: None,
            autostart: false,
            rules: vec![RuleConfig {
                id: DEFAULT_RULE_ID.into(),
                name: None,
                mode: TunnelMode::Proxy,
                listen_addr: DEFAULT_LISTEN_ADDR.into(),
                target_addr: None,
                upstream_proxy: None,
                enabled: true,
            }],
        });
        assert_eq!(st.push_config("vm-a", &cfg), PushOutcome::Pushed);
        assert_eq!(st.push_config("vm-a", &cfg), PushOutcome::Full);
    }
}

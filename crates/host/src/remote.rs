use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hvproxy_proto::consts::{STREAM_KIND_REVERSE, TUNNEL_STATUS_TIMEOUT};
use hvproxy_proto::control::RuleConfig;
use hvproxy_proto::tunnel::{parse_host_port, TunnelMode, TunnelRequest, TunnelStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::state::{AgentRuntime, AppState, HostListenerView};
use crate::tunnel::CountingStream;

const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(5);

type Key = (String, String);

struct RemoteEntry {
    listen_addr: String,
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Key, RemoteEntry>,
    epochs: HashMap<Key, u64>,
}

/// Owns host-side listeners for local port forwarding (one per `Local` rule).
///
/// A listener exists only while its node is online, the rule is enabled,
/// configured for local mode, and the node has acknowledged the current
/// config revision.
#[derive(Default)]
pub struct RemoteManager {
    inner: Mutex<Inner>,
    reconcile_lock: tokio::sync::Mutex<()>,
}

fn lock_inner(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn key(node_id: &str, rule_id: &str) -> Key {
    (node_id.to_string(), rule_id.to_string())
}

impl RemoteManager {
    /// Stops every listener for a node and invalidates in-flight binds.
    pub fn stop(&self, node_id: &str) {
        let mut inner = lock_inner(&self.inner);
        let keys: Vec<Key> = inner
            .entries
            .keys()
            .filter(|(n, _)| n == node_id)
            .cloned()
            .collect();
        for k in keys {
            if let Some(entry) = inner.entries.remove(&k) {
                entry.task.abort();
            }
        }
        // Bump epochs for every rule the node may have had listeners for.
        let epoch_keys: Vec<Key> = inner
            .epochs
            .keys()
            .filter(|(n, _)| n == node_id)
            .cloned()
            .collect();
        for k in epoch_keys {
            *inner.epochs.entry(k).or_insert(0) += 1;
        }
    }

    /// Stops every remote listener (used on shutdown / in tests).
    pub fn stop_all(&self) {
        let mut inner = lock_inner(&self.inner);
        for (_, entry) in inner.entries.drain() {
            entry.task.abort();
        }
        for v in inner.epochs.values_mut() {
            *v += 1;
        }
    }

    /// Returns the bound host address for a node's rule listener.
    #[allow(dead_code)]
    pub fn bound_addr(&self, node_id: &str, rule_id: &str) -> Option<String> {
        lock_inner(&self.inner)
            .entries
            .get(&key(node_id, rule_id))
            .map(|e| e.local_addr.to_string())
    }

    /// Returns the configured listen address of an active rule listener.
    #[allow(dead_code)]
    pub fn listen_addr(&self, node_id: &str, rule_id: &str) -> Option<String> {
        lock_inner(&self.inner)
            .entries
            .get(&key(node_id, rule_id))
            .map(|e| e.listen_addr.clone())
    }

    /// Bumps the epoch for a (node, rule) pair so any in-flight bind is discarded.
    fn bump_epoch(&self, node_id: &str, rule_id: &str) {
        let mut inner = lock_inner(&self.inner);
        let k = key(node_id, rule_id);
        *inner.epochs.entry(k).or_insert(0) += 1;
    }

    fn epoch(&self, node_id: &str, rule_id: &str) -> u64 {
        *lock_inner(&self.inner)
            .epochs
            .get(&key(node_id, rule_id))
            .unwrap_or(&0)
    }
}

impl Drop for RemoteManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Spawns an asynchronous reconcile of all host-side local listeners for a node.
pub fn reconcile_remote_bg(state: Arc<AppState>, node_id: String) {
    tokio::spawn(async move {
        reconcile_remote(state, &node_id).await;
    });
}

enum Desired {
    None,
    Invalid(String),
    Bind {
        listen_addr: String,
        target: TunnelRequest,
    },
}

fn desired_for_rule(rt: &AgentRuntime, rule: &RuleConfig) -> Desired {
    let active = rt.online && rule.enabled && rule.mode == TunnelMode::Local;
    if !active {
        return Desired::None;
    }
    let Some(target) = rule.target_addr.as_deref() else {
        return Desired::Invalid("local mode requires target_addr".into());
    };
    match parse_host_port(target) {
        Ok(target) => Desired::Bind {
            listen_addr: rule.listen_addr.clone(),
            target,
        },
        Err(e) => Desired::Invalid(format!("invalid target_addr {target:?}: {e}")),
    }
}

/// Ensures the host-side listeners for a node's `Local` rules match the
/// node's current applied config. Serialized by a manager-wide async lock.
pub async fn reconcile_remote(state: Arc<AppState>, node_id: &str) {
    let _guard = state.remote.reconcile_lock.lock().await;

    // Snapshot the desired state for every rule.
    let (online_acked, rules): (bool, Vec<RuleConfig>) = {
        let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
        match agents.get(node_id) {
            Some(rt) => (
                rt.online && rt.applied_revision == Some(rt.config.revision),
                rt.config.rules.clone(),
            ),
            None => (false, Vec::new()),
        }
    };

    let desired: Vec<(String, Desired)> = if online_acked {
        let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
        match agents.get(node_id) {
            Some(rt) => rules
                .iter()
                .map(|r| (r.id.clone(), desired_for_rule(rt, r)))
                .collect(),
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // Stop listeners for rules that no longer want one.
    let active_ids: Vec<String> = desired
        .iter()
        .filter(|(_, d)| matches!(d, Desired::Bind { .. }))
        .map(|(id, _)| id.clone())
        .collect();
    {
        let mut inner = lock_inner(&state.remote.inner);
        let stale: Vec<Key> = inner
            .entries
            .keys()
            .filter(|(n, r)| n == node_id && !active_ids.contains(r))
            .cloned()
            .collect();
        for k in stale {
            if let Some(entry) = inner.entries.remove(&k) {
                entry.task.abort();
            }
            *inner.epochs.entry(k).or_insert(0) += 1;
        }
    }

    // Clear status for rules that don't want a listener anymore.
    set_host_listeners(&state, node_id, &[]);

    for (rule_id, d) in desired {
        match d {
            Desired::None => {
                remove_host_status(&state, node_id, &rule_id);
                state.remote.bump_epoch(node_id, &rule_id);
            }
            Desired::Invalid(msg) => {
                state.remote.stop_rule(node_id, &rule_id);
                set_host_status(&state, node_id, &rule_id, None, Some(msg.clone()));
                state.host_log(
                    "warn",
                    format!("local forward for node {node_id} rule {rule_id} not started: {msg}"),
                );
            }
            Desired::Bind {
                listen_addr,
                target,
            } => {
                bind_rule(&state, node_id, &rule_id, listen_addr, target).await;
            }
        }
    }
}

async fn bind_rule(
    state: &Arc<AppState>,
    node_id: &str,
    rule_id: &str,
    listen_addr: String,
    target: TunnelRequest,
) {
    let k = key(node_id, rule_id);

    let already = {
        let inner = lock_inner(&state.remote.inner);
        inner
            .entries
            .get(&k)
            .filter(|e| e.listen_addr == listen_addr && !e.task.is_finished())
            .map(|e| e.local_addr.to_string())
    };
    if let Some(local) = already {
        set_host_status(state, node_id, rule_id, Some(local), None);
        return;
    }

    // Address changed or previous task died: drop the old listener first,
    // then capture the epoch so later stops are detected.
    state.remote.stop_rule(node_id, rule_id);
    let epoch = state.remote.epoch(node_id, rule_id);

    match TcpListener::bind(&listen_addr).await {
        Ok(listener) => {
            let local_addr = match listener.local_addr() {
                Ok(addr) => addr,
                Err(e) => {
                    set_host_status(
                        state,
                        node_id,
                        rule_id,
                        None,
                        Some(format!("failed to read local_addr for {listen_addr}: {e}")),
                    );
                    state.host_log(
                        "warn",
                        format!(
                            "local forward for node {node_id} rule {rule_id}: local_addr error: {e}"
                        ),
                    );
                    return;
                }
            };

            // Re-check state after the async bind: the node may have gone
            // offline or its config may have changed meanwhile.
            let still_valid = {
                let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
                agents.get(node_id).is_some_and(|rt| {
                    rt.online
                        && rt.applied_revision == Some(rt.config.revision)
                        && rt.config.rules.iter().any(|r| {
                            r.id == rule_id
                                && matches!(
                                    desired_for_rule(rt, r),
                                    Desired::Bind { listen_addr: ref a, .. } if *a == listen_addr
                                )
                        })
                })
            };
            let epoch_now = state.remote.epoch(node_id, rule_id);
            if !still_valid || epoch_now != epoch {
                return;
            }

            let task = tokio::spawn(accept_loop(
                listener,
                state.clone(),
                node_id.to_string(),
                rule_id.to_string(),
            ));
            {
                let mut inner = lock_inner(&state.remote.inner);
                let stale = inner.epochs.get(&k).copied().unwrap_or(0) != epoch;
                if stale {
                    task.abort();
                    return;
                }
                inner.entries.insert(
                    k.clone(),
                    RemoteEntry {
                        listen_addr: listen_addr.clone(),
                        local_addr,
                        task,
                    },
                );
            }

            // Guard against a stop racing between the epoch check and
            // inserting the entry: `stop` bumps the epoch, so re-check.
            if state.remote.epoch(node_id, rule_id) != epoch {
                state.remote.stop_rule(node_id, rule_id);
                return;
            }

            set_host_status(state, node_id, rule_id, Some(local_addr.to_string()), None);
            state.host_log(
                "info",
                format!(
                    "local forward for node {node_id} rule {rule_id} listening on {local_addr} -> {}",
                    target.host_port_string()
                ),
            );
        }
        Err(e) => {
            let msg = format!("failed to bind {listen_addr}: {e}");
            set_host_status(state, node_id, rule_id, None, Some(msg.clone()));
            state.host_log(
                "warn",
                format!("local forward for node {node_id} rule {rule_id}: {msg}"),
            );
        }
    }
}

impl RemoteManager {
    /// Stops just one rule's listener for a node.
    fn stop_rule(&self, node_id: &str, rule_id: &str) {
        let mut inner = lock_inner(&self.inner);
        let k = key(node_id, rule_id);
        *inner.epochs.entry(k.clone()).or_insert(0) += 1;
        if let Some(entry) = inner.entries.remove(&k) {
            entry.task.abort();
        }
    }
}

pub(crate) fn set_host_listeners(state: &AppState, node_id: &str, views: &[HostListenerView]) {
    let mut agents = state.agents.write().unwrap_or_else(|e| e.into_inner());
    if let Some(rt) = agents.get_mut(node_id) {
        rt.host_listeners = views.to_vec();
    }
}

fn set_host_status(
    state: &AppState,
    node_id: &str,
    rule_id: &str,
    listener: Option<String>,
    error: Option<String>,
) {
    let mut agents = state.agents.write().unwrap_or_else(|e| e.into_inner());
    if let Some(rt) = agents.get_mut(node_id) {
        if let Some(v) = rt.host_listeners.iter_mut().find(|v| v.rule_id == rule_id) {
            v.listener = listener;
            v.error = error;
        } else {
            rt.host_listeners.push(HostListenerView {
                rule_id: rule_id.to_string(),
                listener,
                error,
            });
        }
    }
}

fn remove_host_status(state: &AppState, node_id: &str, rule_id: &str) {
    let mut agents = state.agents.write().unwrap_or_else(|e| e.into_inner());
    if let Some(rt) = agents.get_mut(node_id) {
        rt.host_listeners.retain(|v| v.rule_id != rule_id);
    }
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    node_id: String,
    rule_id: String,
) {
    loop {
        match listener.accept().await {
            Ok((sock, _peer)) => {
                tokio::spawn(handle_reverse_connection(
                    sock,
                    state.clone(),
                    node_id.clone(),
                    rule_id.clone(),
                ));
            }
            Err(e) => {
                state.host_log(
                    "warn",
                    format!("local forward for node {node_id} rule {rule_id}: accept failed: {e}"),
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn current_target(state: &AppState, node_id: &str, rule_id: &str) -> Option<TunnelRequest> {
    let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
    let rt = agents.get(node_id)?;
    if !rt.online {
        return None;
    }
    let rule = rt
        .config
        .rules
        .iter()
        .find(|r| r.id == rule_id && r.enabled && r.mode == TunnelMode::Local)?;
    let target = rule.target_addr.as_deref()?;
    parse_host_port(target).ok()
}

async fn handle_reverse_connection(
    mut tcp: TcpStream,
    state: Arc<AppState>,
    node_id: String,
    rule_id: String,
) {
    let Some(target) = current_target(&state, &node_id, &rule_id) else {
        state.host_log(
            "warn",
            format!("local forward for node {node_id} rule {rule_id}: no valid target configured"),
        );
        return;
    };
    let Some(control) = state.session_control(&node_id) else {
        state.host_log(
            "warn",
            format!("local forward for node {node_id} rule {rule_id}: node session is offline"),
        );
        return;
    };

    let open = timeout(OPEN_STREAM_TIMEOUT, async move {
        let mut control = control;
        control.open_stream().await
    })
    .await;
    let mut stream = match open {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            state.host_log(
                "warn",
                format!("local forward for node {node_id} rule {rule_id}: open stream failed: {e}"),
            );
            return;
        }
        Err(_) => {
            state.host_log(
                "warn",
                format!("local forward for node {node_id} rule {rule_id}: open stream timed out"),
            );
            return;
        }
    };

    let mut header = Vec::new();
    let encoded =
        target.encode_header_with_kind_and_rule(STREAM_KIND_REVERSE, Some(&rule_id), &mut header);
    if let Err(e) = encoded {
        state.host_log(
            "warn",
            format!("local forward for node {node_id} rule {rule_id}: invalid target header: {e}"),
        );
        let _ = stream.shutdown().await;
        return;
    }
    if let Err(e) = stream.write_all(&header).await {
        state.host_log(
            "warn",
            format!("local forward for node {node_id} rule {rule_id}: failed to send request: {e}"),
        );
        let _ = stream.shutdown().await;
        return;
    }

    let status_byte = match timeout(TUNNEL_STATUS_TIMEOUT, stream.read_u8()).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            state.host_log(
                "warn",
                format!("local forward for node {node_id} rule {rule_id}: status read failed: {e}"),
            );
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => {
            state.host_log(
                "warn",
                format!(
                    "local forward for node {node_id} rule {rule_id} -> {}: status timed out",
                    target.host_port_string()
                ),
            );
            let _ = stream.shutdown().await;
            return;
        }
    };
    let status = TunnelStatus::from_byte(status_byte);
    if status != Some(TunnelStatus::Ok) {
        state.host_log(
            "warn",
            format!(
                "local forward for node {node_id} rule {rule_id} -> {}: target denied or unreachable ({status:?})",
                target.host_port_string()
            ),
        );
        let _ = stream.shutdown().await;
        return;
    }

    let rule_name = {
        let agents = state.agents.read().unwrap_or_else(|e| e.into_inner());
        agents
            .get(&node_id)
            .and_then(|rt| rt.config.rules.iter().find(|r| r.id == rule_id))
            .and_then(|r| r.name.clone())
    };
    let (id, tunnel_counters) = state.add_tunnel(
        &node_id,
        &target,
        TunnelMode::Local,
        Some(&rule_id),
        rule_name.as_deref(),
    );
    let node_counters = state.node_counters(&node_id);
    let mut counted = CountingStream::new(stream, tunnel_counters, node_counters, state.clone());
    if let Err(e) = tokio::io::copy_bidirectional(&mut tcp, &mut counted).await {
        state.host_log("warn", format!("tunnel #{id}: copy error: {e}"));
    }
    state.finish_tunnel(id);
}

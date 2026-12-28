use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use hvproxy_proto::control::RuleConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredConfig {
    pub revision: u64,
    pub name: Option<String>,
    pub rules: Vec<RuleConfig>,
    pub autostart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedConfig {
    pub revision: u64,
    pub name: Option<String>,
    pub rules: Vec<RuleConfig>,
    pub autostart: bool,
}

impl From<&DesiredConfig> for AppliedConfig {
    fn from(c: &DesiredConfig) -> Self {
        Self {
            revision: c.revision,
            name: c.name.clone(),
            rules: c.rules.clone(),
            autostart: c.autostart,
        }
    }
}

pub type AcceptFn = Arc<dyn Fn(&RuleConfig, TcpStream) + Send + Sync>;

pub struct RunningListener {
    pub rule_id: String,
    pub local_addr: SocketAddr,
    pub task: JoinHandle<()>,
    listen_addr: String,
}

pub struct ConfigApplier {
    applied: Option<AppliedConfig>,
    running: HashMap<String, RunningListener>,
}

impl Default for ConfigApplier {
    fn default() -> Self {
        Self::new()
    }
}

async fn stop(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

fn spawn_accept_loop(
    rule: RuleConfig,
    listener: TcpListener,
    on_accept: AcceptFn,
) -> RunningListener {
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let rule_for_task = rule.clone();
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => on_accept(&rule_for_task, stream),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                Err(_) => break,
            }
        }
    });
    RunningListener {
        rule_id: rule.id,
        local_addr,
        task,
        listen_addr: rule.listen_addr,
    }
}

impl ConfigApplier {
    pub fn new() -> Self {
        Self {
            applied: None,
            running: HashMap::new(),
        }
    }

    pub fn current(&self) -> Option<&AppliedConfig> {
        self.applied.as_ref()
    }

    /// Local address of the first active listener, if any.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.applied.as_ref().and_then(|c| {
            c.rules
                .iter()
                .find_map(|r| self.running.get(&r.id).map(|l| l.local_addr))
        })
    }

    /// Local address of the listener owned by a specific rule.
    pub fn local_addr_for(&self, rule_id: &str) -> Option<SocketAddr> {
        self.running.get(rule_id).map(|r| r.local_addr)
    }

    fn has_live_listener(&self, rule: &RuleConfig) -> bool {
        self.running
            .get(&rule.id)
            .is_some_and(|r| !r.task.is_finished() && r.listen_addr == rule.listen_addr)
    }

    /// Applies a desired config. Each enabled `Proxy`/`Remote` rule binds its
    /// own agent-side listener; `Local` rules keep the agent passive and only
    /// record the config. The apply is all-or-nothing: if any rule fails to
    /// bind, listeners are rolled back to the previous configuration.
    pub async fn apply<F>(&mut self, cfg: &DesiredConfig, on_accept: F) -> Result<u64, String>
    where
        F: Fn(&RuleConfig, TcpStream) + Send + Sync + 'static,
    {
        let on_accept: AcceptFn = Arc::new(on_accept);

        // Reject duplicate rule ids up front so running entries stay unique.
        let mut seen = std::collections::HashSet::new();
        for rule in &cfg.rules {
            if !seen.insert(rule.id.as_str()) {
                return Err(format!("duplicate rule id: {}", rule.id));
            }
        }

        let old_rules: HashMap<String, RuleConfig> = self
            .applied
            .as_ref()
            .map(|a| a.rules.iter().map(|r| (r.id.clone(), r.clone())).collect())
            .unwrap_or_default();

        // Rules that must keep a listener now.
        let active_rules: HashMap<String, &RuleConfig> = cfg
            .rules
            .iter()
            .filter(|r| r.enabled && r.mode.has_agent_listener())
            .map(|r| (r.id.clone(), r))
            .collect();

        // 1. Stop listeners for rules that were removed, disabled or moved to
        //    a host-owned mode. Remember them for rollback.
        let mut stopped: Vec<RuleConfig> = Vec::new();
        let to_stop: Vec<String> = self
            .running
            .keys()
            .filter(|id| !active_rules.contains_key(*id))
            .cloned()
            .collect();
        for id in to_stop {
            if let Some(r) = self.running.remove(&id) {
                stop(r.task).await;
                if let Some(old) = old_rules.get(&id) {
                    stopped.push(old.clone());
                }
            }
        }

        // 2. Reconcile the remaining active rules.
        for (id, rule) in &active_rules {
            let same = old_rules.get(id).is_some_and(|old| {
                old.enabled
                    && old.mode == rule.mode
                    && old.target_addr == rule.target_addr
                    && old.listen_addr == rule.listen_addr
            }) && self.has_live_listener(rule);
            if same {
                continue;
            }
            if let Some(r) = self.running.remove(id) {
                stop(r.task).await;
            }
            match bind_listener(&rule.listen_addr) {
                Ok(listener) => {
                    self.running.insert(
                        id.clone(),
                        spawn_accept_loop((*rule).clone(), listener, Arc::clone(&on_accept)),
                    );
                }
                Err(e) => {
                    // Roll back: stop listeners started in this apply and
                    // restore every previously active rule.
                    self.rollback(&old_rules, &stopped, &on_accept).await;
                    return Err(format!("rule {id}: bind {} failed: {e}", rule.listen_addr));
                }
            }
        }

        // 3. Restore any rule that previously had a listener but ended up
        //    replaced with a new config (handled above) — nothing else to do.
        self.applied = Some(cfg.into());
        Ok(cfg.revision)
    }

    async fn rollback(
        &mut self,
        old_rules: &HashMap<String, RuleConfig>,
        stopped: &[RuleConfig],
        on_accept: &AcceptFn,
    ) {
        // Stop everything currently running.
        let running: Vec<RunningListener> = self.running.drain().map(|(_, r)| r).collect();
        for r in running {
            stop(r.task).await;
        }
        // Restart listeners as they were before this apply.
        let mut to_restore: Vec<RuleConfig> = stopped.to_vec();
        for old in old_rules.values() {
            if old.enabled
                && old.mode.has_agent_listener()
                && !to_restore.iter().any(|r| r.id == old.id)
            {
                to_restore.push(old.clone());
            }
        }
        for old in to_restore {
            if let Ok(listener) = bind_listener(&old.listen_addr) {
                self.running.insert(
                    old.id.clone(),
                    spawn_accept_loop(old, listener, Arc::clone(on_accept)),
                );
            }
        }
    }

    /// Restores an earlier applied configuration after a subsequent step (such
    /// as autostart registration) failed. Stops every listener, restarts the
    /// agent-side listeners of `prev` when present, and makes `prev` the
    /// current configuration again.
    pub async fn rollback_to<F>(&mut self, prev: Option<&AppliedConfig>, on_accept: F)
    where
        F: Fn(&RuleConfig, TcpStream) + Send + Sync + 'static,
    {
        let on_accept: AcceptFn = Arc::new(on_accept);
        self.shutdown().await;
        if let Some(prev) = prev {
            for rule in &prev.rules {
                if rule.enabled && rule.mode.has_agent_listener() {
                    if let Ok(listener) = bind_listener(&rule.listen_addr) {
                        self.running.insert(
                            rule.id.clone(),
                            spawn_accept_loop(rule.clone(), listener, Arc::clone(&on_accept)),
                        );
                    }
                }
            }
        }
        self.applied = prev.cloned();
    }

    pub async fn shutdown(&mut self) {
        let running: Vec<RunningListener> = self.running.drain().map(|(_, r)| r).collect();
        for r in running {
            stop(r.task).await;
        }
    }
}

fn bind_listener(addr: &str) -> std::io::Result<TcpListener> {
    let std_listener = std::net::TcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvproxy_proto::tunnel::TunnelMode;

    fn rule(id: &str, enabled: bool, addr: &str) -> RuleConfig {
        RuleConfig {
            id: id.into(),
            name: None,
            mode: TunnelMode::Proxy,
            listen_addr: addr.into(),
            target_addr: None,
            upstream_proxy: None,
            enabled,
        }
    }

    fn desired(rev: u64, enabled: bool, addr: &str) -> DesiredConfig {
        DesiredConfig {
            revision: rev,
            name: None,
            rules: vec![rule("default", enabled, addr)],
            autostart: false,
        }
    }

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }
    async fn connect_ok(port: u16) -> bool {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
    }
    fn noop(_: &RuleConfig, _: tokio::net::TcpStream) {}

    #[tokio::test]
    async fn enable_and_disable_controls_listener() {
        let mut ap = ConfigApplier::new();
        let p = free_port();
        assert_eq!(
            ap.apply(&desired(1, true, &format!("127.0.0.1:{p}")), noop)
                .await,
            Ok(1)
        );
        assert!(ap.local_addr().is_some());
        assert!(connect_ok(p).await);
        assert_eq!(
            ap.apply(&desired(2, false, &format!("127.0.0.1:{p}")), noop)
                .await,
            Ok(2)
        );
        assert!(ap.local_addr().is_none());
        assert!(!ap.current().unwrap().rules[0].enabled);
        assert!(!connect_ok(p).await);
    }

    #[tokio::test]
    async fn same_addr_updates_revision_without_rebind() {
        let mut ap = ConfigApplier::new();
        let p = free_port();
        let addr = format!("127.0.0.1:{p}");
        assert_eq!(ap.apply(&desired(1, true, &addr), noop).await, Ok(1));
        let bound = ap.local_addr().unwrap();
        let mut d = desired(2, true, &addr);
        d.name = Some("renamed".into());
        assert_eq!(ap.apply(&d, noop).await, Ok(2));
        assert_eq!(ap.local_addr().unwrap(), bound);
        assert_eq!(ap.current().unwrap().revision, 2);
        assert_eq!(ap.current().unwrap().name.as_deref(), Some("renamed"));
        assert!(connect_ok(p).await);
    }

    #[tokio::test]
    async fn listen_addr_change_switches_port() {
        let mut ap = ConfigApplier::new();
        let (a, b) = (free_port(), free_port());
        assert_eq!(
            ap.apply(&desired(1, true, &format!("127.0.0.1:{a}")), noop)
                .await,
            Ok(1)
        );
        assert_eq!(
            ap.apply(&desired(2, true, &format!("127.0.0.1:{b}")), noop)
                .await,
            Ok(2)
        );
        assert_eq!(ap.local_addr().unwrap().port(), b);
        assert!(!connect_ok(a).await);
        assert!(connect_ok(b).await);
    }

    #[tokio::test]
    async fn local_mode_records_config_without_listener() {
        let mut ap = ConfigApplier::new();
        let p = free_port();
        let mut d = desired(1, true, &format!("127.0.0.1:{p}"));
        d.rules[0].mode = TunnelMode::Local;
        d.rules[0].target_addr = Some("127.0.0.1:5432".into());
        assert_eq!(ap.apply(&d, noop).await, Ok(1));
        assert!(ap.local_addr().is_none());
        assert!(!connect_ok(p).await);
        let cur = ap.current().unwrap();
        assert_eq!(cur.rules[0].mode, TunnelMode::Local);
        assert_eq!(cur.rules[0].target_addr.as_deref(), Some("127.0.0.1:5432"));
    }

    #[tokio::test]
    async fn mode_change_on_same_addr_rebinds_with_new_handler() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut ap = ConfigApplier::new();
        let p = free_port();
        let addr = format!("127.0.0.1:{p}");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let remote_hits = Arc::new(AtomicUsize::new(0));

        let ph = Arc::clone(&proxy_hits);
        assert_eq!(
            ap.apply(&desired(1, true, &addr), move |r, _| {
                if r.mode == TunnelMode::Proxy {
                    ph.fetch_add(1, Ordering::SeqCst);
                }
            })
            .await,
            Ok(1)
        );
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", p))
            .await
            .unwrap();
        drop(c);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

        let mut remote = desired(2, true, &addr);
        remote.rules[0].mode = TunnelMode::Remote;
        remote.rules[0].target_addr = Some("127.0.0.1:5432".into());
        let rh = Arc::clone(&remote_hits);
        assert_eq!(
            ap.apply(&remote, move |r, _| {
                if r.mode == TunnelMode::Remote {
                    rh.fetch_add(1, Ordering::SeqCst);
                }
            })
            .await,
            Ok(2)
        );
        c = tokio::net::TcpStream::connect(("127.0.0.1", p))
            .await
            .unwrap();
        drop(c);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(remote_hits.load(Ordering::SeqCst), 1);
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn bind_failure_keeps_old_listener_and_reports_error() {
        let mut ap = ConfigApplier::new();
        let (a, b) = (free_port(), free_port());
        let addr_a = format!("127.0.0.1:{a}");
        assert_eq!(ap.apply(&desired(1, true, &addr_a), noop).await, Ok(1));
        let _hold = std::net::TcpListener::bind(("127.0.0.1", b)).unwrap();
        let err = ap
            .apply(&desired(2, true, &format!("127.0.0.1:{b}")), noop)
            .await
            .unwrap_err();
        assert!(err.contains("bind"), "{err}");
        assert_eq!(ap.current().unwrap().revision, 1);
        assert_eq!(ap.current().unwrap().rules[0].listen_addr, addr_a);
        assert_eq!(ap.local_addr().unwrap().port(), a);
        assert!(connect_ok(a).await);
        drop(_hold);
        assert_eq!(
            ap.apply(&desired(3, true, &format!("127.0.0.1:{b}")), noop)
                .await,
            Ok(3)
        );
        assert_eq!(ap.local_addr().unwrap().port(), b);
    }

    #[tokio::test]
    async fn multiple_rules_bind_independently_and_rollback_on_failure() {
        let mut ap = ConfigApplier::new();
        let (a, b) = (free_port(), free_port());
        let d = DesiredConfig {
            revision: 1,
            name: None,
            rules: vec![
                rule("r1", true, &format!("127.0.0.1:{a}")),
                rule("r2", true, &format!("127.0.0.1:{b}")),
            ],
            autostart: false,
        };
        assert_eq!(ap.apply(&d, noop).await, Ok(1));
        assert_eq!(ap.local_addr_for("r1").unwrap().port(), a);
        assert_eq!(ap.local_addr_for("r2").unwrap().port(), b);
        assert!(connect_ok(a).await && connect_ok(b).await);

        // Third rule fails to bind → whole apply rejected, old listeners stay.
        let held_port = free_port();
        let _hold = std::net::TcpListener::bind(("127.0.0.1", held_port)).unwrap();
        let bad = DesiredConfig {
            revision: 2,
            name: None,
            rules: vec![
                rule("r1", true, &format!("127.0.0.1:{a}")),
                rule("r2", false, &format!("127.0.0.1:{b}")),
                rule("r3", true, &format!("127.0.0.1:{held_port}")),
            ],
            autostart: false,
        };
        let err = ap.apply(&bad, noop).await.unwrap_err();
        assert!(err.contains("r3") && err.contains("bind"), "{err}");
        assert_eq!(ap.current().unwrap().revision, 1);
        assert!(connect_ok(a).await && connect_ok(b).await);
        assert_eq!(ap.local_addr_for("r3"), None);

        // Removing a rule stops only that rule's listener.
        let only_r1 = DesiredConfig {
            revision: 3,
            name: None,
            rules: vec![rule("r1", true, &format!("127.0.0.1:{a}"))],
            autostart: false,
        };
        assert_eq!(ap.apply(&only_r1, noop).await, Ok(3));
        assert!(connect_ok(a).await);
        assert!(!connect_ok(b).await);
        assert_eq!(ap.local_addr_for("r2"), None);
    }

    #[tokio::test]
    async fn duplicate_rule_ids_rejected() {
        let mut ap = ConfigApplier::new();
        let p = free_port();
        let d = DesiredConfig {
            revision: 1,
            name: None,
            rules: vec![
                rule("dup", true, &format!("127.0.0.1:{p}")),
                rule("dup", true, &format!("127.0.0.1:{p}")),
            ],
            autostart: false,
        };
        let err = ap.apply(&d, noop).await.unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
    }

    #[tokio::test]
    async fn rollback_to_restores_previous_config_and_listeners() {
        let mut ap = ConfigApplier::new();
        let (a, b) = (free_port(), free_port());
        let first = DesiredConfig {
            revision: 1,
            name: Some("one".into()),
            rules: vec![rule("r1", true, &format!("127.0.0.1:{a}"))],
            autostart: false,
        };
        assert_eq!(ap.apply(&first, noop).await, Ok(1));
        let prev = ap.current().cloned().unwrap();

        let second = DesiredConfig {
            revision: 2,
            name: Some("two".into()),
            rules: vec![rule("r2", true, &format!("127.0.0.1:{b}"))],
            autostart: true,
        };
        assert_eq!(ap.apply(&second, noop).await, Ok(2));
        assert!(connect_ok(b).await);
        assert!(!connect_ok(a).await);

        ap.rollback_to(Some(&prev), noop).await;
        assert_eq!(ap.current().unwrap(), &prev);
        assert!(connect_ok(a).await);
        assert!(!connect_ok(b).await);

        ap.rollback_to(None, noop).await;
        assert!(ap.current().is_none());
        assert!(!connect_ok(a).await);
    }
}

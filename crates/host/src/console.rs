use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use serde::Serialize;

use crate::install::InstallInfo;
use crate::state::{AppState, LogEntry, Sample, SaveAgentConfigError, Snapshot};
use crate::store::{AgentConfig, AgentConfigUpdate};

const DEFAULT_SCRIPT_HOST: &str = "127.0.0.1";

pub fn snapshot(state: &AppState) -> Snapshot {
    state.snapshot_now()
}

pub fn history(state: &AppState, seconds: Option<u64>) -> Vec<Sample> {
    state.history(seconds.unwrap_or(300))
}

pub fn logs(
    state: &AppState,
    level: Option<String>,
    node_id: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
) -> Vec<LogEntry> {
    let query = crate::state::LogQuery {
        level,
        node_id,
        q,
        limit: limit.unwrap_or(500),
    };
    state.logs_query(&query)
}

/// Validates an agent config update, pushes it to the online agent, and
/// schedules a host remote-listener reconcile when needed.
pub fn save_agent_config(
    state: &Arc<AppState>,
    node_id: &str,
    update: AgentConfigUpdate,
) -> Result<AgentConfig, SaveAgentConfigError> {
    let cfg = state.save_agent_config(node_id, update)?;
    crate::remote::reconcile_remote_bg(state.clone(), node_id.to_string());
    Ok(cfg)
}

pub fn install_info(state: &AppState) -> InstallInfo {
    state.install.info()
}

pub fn set_install_service(state: &AppState, enabled: bool) -> Result<InstallInfo, String> {
    state.install.set_enabled(enabled)?;
    state.host_log(
        "info",
        format!(
            "install service {} by console",
            if enabled { "enabled" } else { "disabled" }
        ),
    );
    Ok(state.install.info())
}

#[derive(Debug, Clone, Serialize)]
pub struct RotateInstallToken {
    pub token: String,
    pub info: InstallInfo,
}

pub fn rotate_install_token(state: &AppState) -> Result<RotateInstallToken, String> {
    let token = state.install.rotate_token()?;
    state.host_log("info", "install token rotated by console");
    Ok(RotateInstallToken {
        token,
        info: state.install.info(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallScriptResponse {
    pub command: String,
    pub url: String,
    pub host: String,
    pub port: u16,
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn parse_script_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|port| *port != 0)
}

fn format_url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// Parses a host or `ip:port` value from the console input. A missing port
/// falls back to the install service's configured port.
fn parse_script_endpoint(input: &str, default_port: u16) -> Option<(String, u16)> {
    let value = input.trim();
    if value.is_empty() || value.bytes().any(|b| !b.is_ascii_graphic() || b == b'/') {
        return None;
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return None;
        }
        return Some((format_url_host(addr.ip()), addr.port()));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some((format_url_host(ip), default_port));
    }
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        let inside = &rest[..end];
        if inside.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let host = format!("[{inside}]");
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Some((host, default_port));
        }
        let port = parse_script_port(tail.strip_prefix(':')?)?;
        return Some((host, port));
    }
    if value.matches(':').count() == 1 {
        let (host, port) = value.split_once(':')?;
        if !valid_hostname(host) {
            return None;
        }
        return Some((host.to_string(), parse_script_port(port)?));
    }
    if value.contains(':') || !valid_hostname(value) {
        return None;
    }
    Some((value.to_string(), default_port))
}

pub fn install_script(
    state: &AppState,
    host: Option<&str>,
) -> Result<InstallScriptResponse, String> {
    let info = state.install.info();
    let default_endpoint = info
        .host_addresses
        .first()
        .and_then(|addr| parse_script_endpoint(addr, info.bind_port))
        .or_else(|| {
            info.detected_host
                .as_deref()
                .and_then(|host| parse_script_endpoint(host, info.bind_port))
        })
        .unwrap_or_else(|| (DEFAULT_SCRIPT_HOST.to_string(), info.bind_port));
    let (host, port) = host
        .and_then(|raw| parse_script_endpoint(raw, info.bind_port))
        .unwrap_or(default_endpoint);
    let ticket = state.install.issue_ticket();
    let base = format!("http://{host}:{port}/t/{ticket}");
    if state.install.render_script(&base).is_none() {
        return Err("agent binary unavailable".to_string());
    }
    let command = format!(
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"iwr -UseBasicParsing '{base}/install.ps1' -OutFile \\\"$env:TEMP\\hvproxy-install.ps1\\\"; & \\\"$env:TEMP\\hvproxy-install.ps1\\\"\""
    );
    Ok(InstallScriptResponse {
        command,
        url: format!("http://{host}:{port}/"),
        host,
        port,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hvproxy_proto::control::ControlMessage;

    use crate::state::{AppState, LogSource};

    use super::*;

    fn state_with_node() -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let st = AppState::new(crate::state::test_meta());
        st.agents
            .write()
            .unwrap()
            .insert("vm-a".into(), crate::state::make_runtime("vm-a"));
        (dir, st)
    }

    #[test]
    fn snapshot_history_and_logs() {
        let (_dir, st) = state_with_node();
        st.record_log(
            LogSource::Agent,
            Some("vm-a".into()),
            "warn",
            "disk almost full".into(),
        );
        st.record_log(
            LogSource::Agent,
            Some("vm-a".into()),
            "info",
            "started".into(),
        );

        let snap = snapshot(&st);
        assert_eq!(snap.agents.len(), 1);
        assert_eq!(snap.agents[0].node_id, "vm-a");

        let logs = logs(&st, Some("warn".into()), None, Some("DISK".into()), None);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].message, "disk almost full");
        assert!(history(&st, Some(60)).is_empty() || history(&st, None).len() <= 2);
    }

    #[tokio::test]
    async fn save_agent_config_validates_pushes_and_requires_online_session() {
        let (_dir, st) = state_with_node();
        let rule = |id: &str, listen: &str, enabled: bool| hvproxy_proto::control::RuleConfig {
            id: id.into(),
            name: None,
            mode: hvproxy_proto::tunnel::TunnelMode::Proxy,
            listen_addr: listen.into(),
            target_addr: None,
            upstream_proxy: None,
            enabled,
        };
        let invalid = AgentConfigUpdate {
            name: None,
            rules: vec![rule("default", "not-an-addr", true)],
            autostart: false,
        };
        assert!(matches!(
            save_agent_config(&st, "nope", invalid.clone()),
            Err(SaveAgentConfigError::NotFound)
        ));
        assert!(matches!(
            save_agent_config(&st, "vm-a", invalid),
            Err(SaveAgentConfigError::Invalid(_))
        ));

        // 在线节点但尚无会话：不能下发，返回 Unavailable 且不改动 runtime 配置
        let update = AgentConfigUpdate {
            name: Some("build".into()),
            rules: vec![rule("default", "0.0.0.0:8888", true)],
            autostart: true,
        };
        assert!(matches!(
            save_agent_config(&st, "vm-a", update.clone()),
            Err(SaveAgentConfigError::Unavailable(_))
        ));
        assert_eq!(st.agents.read().unwrap()["vm-a"].config.revision, 1);

        // 在线推送：注册会话后 mpsc 收到 Config，随后 runtime 才更新
        let h = tokio::spawn(async { std::future::pending::<()>().await });
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let (ctl_a, _ctl_b) = tokio::io::duplex(64);
        let control =
            tokio_yamux::Session::new_client(ctl_a, crate::session::yamux_config()).control();
        st.register_session("vm-a", h.abort_handle(), tx, control);
        let cfg = save_agent_config(&st, "vm-a", update).unwrap();
        assert_eq!(cfg.revision, 2); // make_runtime 的配置 revision=1
        assert_eq!(cfg.name.as_deref(), Some("build"));
        assert!(cfg.autostart);
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].listen_addr, "0.0.0.0:8888");
        match rx.recv().await.unwrap() {
            ControlMessage::Config(c) => {
                assert_eq!(c.revision, 2);
                assert!(c.autostart);
                assert_eq!(c.rules[0].listen_addr, "0.0.0.0:8888");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(st.agents.read().unwrap()["vm-a"].config.revision, 2);

        let update = AgentConfigUpdate {
            name: None,
            rules: vec![
                rule("default", "127.0.0.1:9999", false),
                rule("web", "127.0.0.1:10000", true),
            ],
            autostart: false,
        };
        let cfg = save_agent_config(&st, "vm-a", update).unwrap();
        assert_eq!(cfg.revision, 3);
        let msg = rx.recv().await.unwrap();
        match msg {
            ControlMessage::Config(c) => {
                assert_eq!(c.revision, 3);
                assert!(!c.autostart);
                assert_eq!(c.rules.len(), 2);
                assert_eq!(c.rules[1].id, "web");
                assert!(c.rules[1].enabled);
                assert!(!c.rules[0].enabled);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(st.agents.read().unwrap()["vm-a"].config.revision, 3);
        assert!(!st.agents.read().unwrap()["vm-a"].config.autostart);
        assert_eq!(st.agents.read().unwrap()["vm-a"].config.rules.len(), 2);
    }

    #[tokio::test]
    async fn save_agent_config_rejects_unknown_or_offline_node() {
        let st = AppState::new(crate::state::test_meta());
        let update = AgentConfigUpdate {
            name: None,
            rules: vec![hvproxy_proto::control::RuleConfig {
                id: "default".into(),
                name: None,
                mode: hvproxy_proto::tunnel::TunnelMode::Proxy,
                listen_addr: "127.0.0.1:9999".into(),
                target_addr: None,
                upstream_proxy: None,
                enabled: true,
            }],
            autostart: false,
        };
        assert!(matches!(
            save_agent_config(&st, "vm-off", update),
            Err(SaveAgentConfigError::NotFound)
        ));
        assert!(snapshot(&st).agents.is_empty());
    }

    #[test]
    fn install_console_controls_service() {
        let (dir, st) = state_with_node();
        let agent_path = dir.path().join("hvproxy-agent.exe");
        std::fs::write(&agent_path, b"fake-agent-binary").unwrap();
        st.install.set_config_path(dir.path().join("host.json"));
        st.install.configure(
            false,
            "127.0.0.1:0".parse().unwrap(),
            Some("test-install-token-1234".into()),
            "11111111-2222-3333-4444-555555555555".into(),
            Some(agent_path),
        );
        let token = "test-install-token-1234";

        let info = install_info(&st);
        assert!(info.agent_available);
        assert!(!info.service_enabled);
        assert_eq!(info.agent_sha256.as_deref().unwrap().len(), 64);
        assert_eq!(info.install_token, token);

        let script = install_script(&st, Some("10.0.0.5")).unwrap();
        assert_eq!(script.host, "10.0.0.5");
        assert!(script.url.ends_with('/'));
        assert!(script.command.contains("/t/"));
        assert!(script.command.contains("/install.ps1"));
        assert!(!script.command.contains(token));

        // 支持直接粘贴多网卡监听列表中的 ip:port
        let with_port = install_script(&st, Some("10.0.0.5:9443")).unwrap();
        assert_eq!(with_port.host, "10.0.0.5");
        assert_eq!(with_port.port, 9443);
        assert!(with_port.url.starts_with("http://10.0.0.5:9443/"));
        assert!(with_port.command.contains("http://10.0.0.5:9443/t/"));

        let ipv6 = install_script(&st, Some("[2001:db8::1]:19443")).unwrap();
        assert_eq!(ipv6.host, "[2001:db8::1]");
        assert_eq!(ipv6.port, 19443);
        assert!(ipv6.url.starts_with("http://[2001:db8::1]:19443/"));

        // 无效 host 回退到自动检测或默认地址
        let fallback = install_script(&st, Some("bad/host")).unwrap();
        assert_ne!(fallback.host, "bad/host");
        assert!(!fallback.command.contains("bad/host"));
        let bad_port = install_script(&st, Some("10.0.0.5:0")).unwrap();
        assert_ne!(bad_port.host, "10.0.0.5");

        let updated = set_install_service(&st, false).unwrap();
        assert!(!updated.service_enabled);

        let rotated = rotate_install_token(&st).unwrap();
        assert_ne!(rotated.token, token);
        assert_eq!(rotated.info.install_token, rotated.token);
        assert!(!st.install.verify_token(token));
        assert!(st.install.verify_token(&rotated.token));
    }
}

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use hvproxy_proto::consts::MAX_RULE_ID_LEN;
use hvproxy_proto::control::{NodeConfig, RuleConfig};
use hvproxy_proto::tunnel::{parse_host_port, TunnelMode};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastKnown {
    pub hostname: String,
    pub version: String,
    pub os: String,
    pub last_seen_ms: u64,
}

/// Host-side view of a node's active configuration. The host does not persist
/// node configuration; the agent owns `config.toml` and reports it on connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    pub node_id: String,
    pub agent_id: String,
    pub revision: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default)]
    pub last_known: Option<LastKnown>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfigUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub autostart: bool,
}

impl From<&NodeConfig> for AgentConfigUpdate {
    fn from(n: &NodeConfig) -> Self {
        Self {
            name: n.name.clone(),
            rules: n.rules.clone(),
            autostart: n.autostart,
        }
    }
}

pub fn validate_listen_addr(s: &str) -> std::result::Result<(), String> {
    s.parse::<SocketAddr>()
        .map(|_| ())
        .map_err(|e| format!("invalid listen_addr {s:?}: {e}"))
}

pub fn validate_upstream_proxy(s: &str) -> std::result::Result<(), String> {
    let url = url::Url::parse(s).map_err(|e| format!("invalid upstream_proxy {s:?}: {e}"))?;
    if url.scheme() != "http" {
        return Err(format!("upstream_proxy {s:?} must use the http scheme"));
    }
    if !matches!(url.host_str(), Some(h) if !h.is_empty()) {
        return Err(format!("upstream_proxy {s:?} has no host"));
    }
    match url.port() {
        Some(0) | None => {
            return Err(format!("upstream_proxy {s:?} must specify a non-zero port"));
        }
        Some(_) => {}
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("upstream_proxy {s:?} must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "upstream_proxy {s:?} must not contain query or fragment"
        ));
    }
    if !matches!(url.path(), "" | "/") {
        return Err(format!("upstream_proxy {s:?} must not contain a path"));
    }
    Ok(())
}

pub fn validate_target_addr(s: &str) -> std::result::Result<(), String> {
    parse_host_port(s)
        .map(|_| ())
        .map_err(|e| format!("invalid target_addr {s:?}: {e}"))
}

pub fn validate_rule_id(id: &str) -> std::result::Result<(), String> {
    if id.is_empty() || id.len() > MAX_RULE_ID_LEN {
        return Err(format!(
            "invalid rule id {id:?}: must be 1..={MAX_RULE_ID_LEN} characters"
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid rule id {id:?}: only letters, digits, '.', '_' and '-' are allowed"
        ));
    }
    Ok(())
}

pub fn validate_rule(r: &RuleConfig) -> std::result::Result<(), String> {
    validate_rule_id(&r.id)?;
    validate_listen_addr(&r.listen_addr)?;
    if let Some(proxy) = r.upstream_proxy.as_deref() {
        validate_upstream_proxy(proxy)?;
    }
    match r.mode {
        TunnelMode::Proxy => {
            if r.target_addr.is_some() {
                return Err("target_addr is only valid for local or remote modes".into());
            }
        }
        TunnelMode::Local | TunnelMode::Remote => {
            let target = r
                .target_addr
                .as_deref()
                .ok_or_else(|| format!("target_addr is required for {} mode", r.mode.as_str()))?;
            validate_target_addr(target)?;
        }
    }
    Ok(())
}

pub fn validate_agent_config_update(u: &AgentConfigUpdate) -> std::result::Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for r in &u.rules {
        validate_rule(r)?;
        if !seen.insert(r.id.as_str()) {
            return Err(format!("duplicate rule id: {}", r.id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_update(rules: Vec<RuleConfig>) -> AgentConfigUpdate {
        AgentConfigUpdate {
            name: None,
            rules,
            autostart: false,
        }
    }

    fn proxy_rule(id: &str) -> RuleConfig {
        RuleConfig {
            id: id.into(),
            name: None,
            mode: TunnelMode::Proxy,
            listen_addr: "127.0.0.1:8888".into(),
            target_addr: None,
            upstream_proxy: Some("http://127.0.0.1:3128".into()),
            enabled: true,
        }
    }

    #[test]
    fn validation_rules() {
        let ok = rule_update(vec![proxy_rule("p")]);
        assert!(validate_agent_config_update(&ok).is_ok());
        // empty rule list is valid (node with no forwarding rules)
        assert!(validate_agent_config_update(&rule_update(vec![])).is_ok());

        let mut bad_rule = proxy_rule("p");
        bad_rule.listen_addr = "nope".into();
        assert!(validate_agent_config_update(&rule_update(vec![bad_rule])).is_err());

        // invalid rule ids
        for bad_id in ["", "has space", "a/b", &"x".repeat(MAX_RULE_ID_LEN + 1)] {
            let mut r = proxy_rule("p");
            r.id = bad_id.into();
            assert!(
                validate_agent_config_update(&rule_update(vec![r])).is_err(),
                "{bad_id}"
            );
        }
        for good_id in ["default", "web_1", "a.b-c", &"x".repeat(MAX_RULE_ID_LEN)] {
            let mut r = proxy_rule("p");
            r.id = good_id.into();
            assert!(
                validate_agent_config_update(&rule_update(vec![r])).is_ok(),
                "{good_id}"
            );
        }

        // duplicate rule ids rejected
        assert!(validate_agent_config_update(&rule_update(vec![
            proxy_rule("dup"),
            proxy_rule("dup")
        ]))
        .is_err());

        // multiple rules with distinct ids accepted
        let mut second = proxy_rule("p2");
        second.mode = TunnelMode::Remote;
        second.target_addr = Some("10.0.0.2:80".into());
        assert!(validate_agent_config_update(&rule_update(vec![proxy_rule("p1"), second])).is_ok());

        // proxy mode rejects a target address
        let mut with_target = proxy_rule("p");
        with_target.target_addr = Some("db.internal:5432".into());
        assert!(validate_agent_config_update(&rule_update(vec![with_target])).is_err());

        // local and remote modes require a valid target address
        for mode in [TunnelMode::Local, TunnelMode::Remote] {
            let mut r = proxy_rule("p");
            r.mode = mode;
            r.target_addr = Some("db.internal:5432".into());
            assert!(validate_agent_config_update(&rule_update(vec![r.clone()])).is_ok());
            r.target_addr = None;
            assert!(validate_agent_config_update(&rule_update(vec![r.clone()])).is_err());
            r.target_addr = Some("not-an-address".into());
            assert!(validate_agent_config_update(&rule_update(vec![r.clone()])).is_err());
        }
        for bad in [
            "socks5://h:1",
            "http://h",
            "http://h:0",
            "http://u:p@h:1",
            "http://h:1/path",
            "http://:1",
        ] {
            assert!(validate_upstream_proxy(bad).is_err(), "{bad}");
        }
        for good in [
            "http://h:3128",
            "http://127.0.0.1:8080",
            "http://[::1]:3128",
        ] {
            assert!(validate_upstream_proxy(good).is_ok(), "{good}");
        }
    }
}

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use hvproxy_proto::consts::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_INSTALL_BIND, DEFAULT_SERVICE_GUID,
};
use hvproxy_proto::guid::HvGuid;

use crate::store::validate_upstream_proxy;

/// On-disk representation of `host.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostConfigFile {
    pub service_guid: String,
    pub default_upstream_proxy: Option<String>,
    pub connect_timeout_ms: u64,
    pub log_filter: String,
    pub install_service_enabled: bool,
    pub install_bind: String,
    pub install_token: Option<String>,
}

impl Default for HostConfigFile {
    fn default() -> Self {
        Self {
            service_guid: DEFAULT_SERVICE_GUID.to_string(),
            default_upstream_proxy: None,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            log_filter: "info".to_string(),
            install_service_enabled: true,
            install_bind: DEFAULT_INSTALL_BIND.to_string(),
            install_token: None,
        }
    }
}

/// Validated host configuration.
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub service_guid: HvGuid,
    pub default_upstream_proxy: Option<String>,
    pub connect_timeout: Duration,
    pub log_filter: String,
    pub install_service_enabled: bool,
    pub install_bind: SocketAddr,
    pub install_token: Option<String>,
}

/// Parses and validates `host.json` contents.
pub fn parse_host_config(text: &str) -> Result<HostConfig> {
    let file: HostConfigFile =
        serde_json::from_str(text).context("failed to parse host config JSON")?;

    let service_guid = HvGuid::parse(&file.service_guid)
        .map_err(|e| anyhow::anyhow!("invalid service_guid {:?}: {e}", file.service_guid))?;
    if file.connect_timeout_ms == 0 {
        bail!("connect_timeout_ms must be greater than 0");
    }
    if let Some(proxy) = file.default_upstream_proxy.as_deref() {
        if let Err(e) = validate_upstream_proxy(proxy) {
            bail!("invalid default_upstream_proxy {proxy:?}: {e}");
        }
    }

    let install_bind: SocketAddr = file
        .install_bind
        .parse()
        .with_context(|| format!("invalid install_bind {:?}", file.install_bind))?;
    if let Some(token) = file.install_token.as_deref() {
        if token.len() < 8
            || !token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        {
            bail!("install_token must be at least 8 characters of [A-Za-z0-9_-]");
        }
    }

    Ok(HostConfig {
        service_guid,
        default_upstream_proxy: file.default_upstream_proxy,
        connect_timeout: Duration::from_millis(file.connect_timeout_ms),
        log_filter: file.log_filter,
        install_service_enabled: file.install_service_enabled,
        install_bind,
        install_token: file.install_token,
    })
}

/// Loads `host.json`, creating it with defaults (and parent directories) if missing.
pub fn load_or_create_host_config(path: &Path) -> Result<HostConfig> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
        }
        let json = serde_json::to_vec_pretty(&HostConfigFile::default())
            .context("failed to serialize default host config")?;
        std::fs::write(path, json)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    parse_host_config(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn load_or_create_writes_defaults_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host.json");
        let cfg = load_or_create_host_config(&path).unwrap();
        assert!(path.exists());
        assert_eq!(
            cfg.service_guid.to_string(),
            "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30"
        );
        assert_eq!(cfg.connect_timeout, Duration::from_millis(10_000));
        assert!(cfg.default_upstream_proxy.is_none());
        assert!(cfg.install_service_enabled);
        assert_eq!(cfg.install_bind, "0.0.0.0:18081".parse().unwrap());
        assert!(cfg.install_token.is_none());
    }

    #[test]
    fn parse_rejects_bad_fields() {
        assert!(parse_host_config(r#"{"service_guid":"nope"}"#).is_err());
        assert!(parse_host_config(r#"{"default_upstream_proxy":"socks5://h:1"}"#).is_err());
        assert!(parse_host_config(r#"{"connect_timeout_ms":0}"#).is_err());
        assert!(parse_host_config(r#"{"install_bind":"bad"}"#).is_err());
        assert!(parse_host_config(r#"{"install_token":"short"}"#).is_err());
        assert!(parse_host_config(r#"{"install_token":"bad token!"}"#).is_err());
        assert!(parse_host_config(r#"{"default_upstream_proxy":"http://h:3128"}"#).is_ok());
        assert!(parse_host_config(
            r#"{"install_service_enabled":true,"install_token":"abcdefgh"}"#
        )
        .is_ok());
    }
}

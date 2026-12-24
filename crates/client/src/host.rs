use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};

use hvproxy_host::config::load_or_create_host_config;
use hvproxy_host::session::run_hvsock_listener;
use hvproxy_host::state::{AppState, HostMeta};
use hvproxy_hvsock::AsyncHvListener;

/// Shared handle for Tauri commands. `runtime` is used to enter the host
/// Tokio runtime before invoking code paths that call `tokio::spawn`.
#[derive(Clone)]
pub struct HostCtx {
    pub state: Arc<AppState>,
    runtime: tokio::runtime::Handle,
}

impl HostCtx {
    pub fn enter(&self) -> tokio::runtime::EnterGuard<'_> {
        self.runtime.enter()
    }

    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.runtime.spawn(future)
    }
}

/// Owns the embedded host runtime for the lifetime of the desktop client.
pub struct HostRuntime {
    pub ctx: HostCtx,
    _runtime: tokio::runtime::Runtime,
    _sampler: tokio::task::JoinHandle<()>,
}

/// Starts the embedded hvproxy host: loads `host.json`, configures the
/// install distribution service, binds the AF_HYPERV listener and starts the
/// metrics sampler. No TCP console listener is created.
pub fn start(config_path: &Path) -> Result<HostRuntime> {
    let cfg = load_or_create_host_config(config_path)?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(&cfg.log_filter))
        .with_ansi(false)
        .try_init();

    // Guest partitions can only reach a host AF_HYPERV listener whose service
    // GUID is registered under GuestCommunicationServices; without it guest
    // connects fail with WSAECONNREFUSED (os error 10061). Register before
    // binding the listener; on a non-elevated first run this raises a UAC
    // prompt via a helper copy of this executable.
    let service_registration =
        hvproxy_host::hv_registry::ensure_service_registered(&cfg.service_guid);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("hvproxy-host")
        .build()
        .context("创建宿主机异步运行时失败")?;
    let handle = runtime.handle().clone();
    let _guard = handle.enter();

    let meta = HostMeta {
        version: env!("CARGO_PKG_VERSION").into(),
        service_guid: cfg.service_guid.to_string(),
        default_upstream_proxy: cfg.default_upstream_proxy.clone(),
        connect_timeout: cfg.connect_timeout,
        started: Instant::now(),
    };
    let state = AppState::new(meta);
    state.install.set_config_path(config_path.to_path_buf());
    let _ = state.install.configure(
        cfg.install_service_enabled,
        cfg.install_bind,
        cfg.install_token.clone(),
        cfg.service_guid.to_string(),
        None,
    );
    match (cfg.install_service_enabled, state.install.info()) {
        (true, info) if info.listening => state.host_log(
            "info",
            format!(
                "install service listening on http://{} (token configured)",
                info.listen_addr.unwrap_or_default()
            ),
        ),
        (true, info) => state.host_log(
            "warn",
            format!(
                "install service enabled but not listening: {}",
                info.service_error.unwrap_or_else(|| "unknown error".into())
            ),
        ),
        _ => {}
    }
    state.host_log(
        "info",
        format!(
            "hvproxy-client {} starting embedded host: service_guid={}",
            env!("CARGO_PKG_VERSION"),
            cfg.service_guid,
        ),
    );
    match service_registration {
        Ok(hvproxy_host::hv_registry::RegistrationOutcome::AlreadyRegistered) => {}
        Ok(outcome) => state.host_log(
            "info",
            format!("hyper-v service {} registered ({outcome:?})", cfg.service_guid),
        ),
        Err(e) => state.host_log(
            "warn",
            format!(
                "hyper-v service {} is not registered: {e:#}; guest connections may be refused (10061)",
                cfg.service_guid
            ),
        ),
    }

    let hv_listener = AsyncHvListener::bind(cfg.service_guid).map_err(|e| {
        anyhow::anyhow!(
            "AF_HYPERV bind failed (service {}): {e}; 可能需要管理员权限",
            cfg.service_guid
        )
    })?;
    state.host_log(
        "info",
        format!("hvsock service {} listening", cfg.service_guid),
    );
    let sampler = AppState::spawn_sampler(state.clone());
    let listener_state = state.clone();
    handle.spawn(async move {
        run_hvsock_listener(hv_listener, listener_state).await;
    });

    Ok(HostRuntime {
        ctx: HostCtx {
            state,
            runtime: handle,
        },
        _runtime: runtime,
        _sampler: sampler,
    })
}

pub fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    strip_extended_prefix(out)
}

#[cfg(windows)]
fn strip_extended_prefix(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

#[cfg(not(windows))]
fn strip_extended_prefix(path: PathBuf) -> PathBuf {
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_removes_cur_dir() {
        assert_eq!(
            normalize_path(Path::new("./data/host.json")),
            PathBuf::from("data/host.json")
        );
    }
}

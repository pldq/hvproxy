// Prevents an extra console window on Windows in release builds.
#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod commands;
mod host;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Parser;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

use hvproxy_host::state::ServerEvent;
use hvproxy_proto::consts::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_INSTALL_BIND, DEFAULT_SERVICE_GUID,
};

use crate::host::HostCtx;

const DEFAULT_CONFIG: &str = "./data/host.json";
const DEFAULT_WINDOW_SIZE: &str = "1366,900";

#[derive(Parser, Debug)]
#[command(
    name = "hvproxy-client",
    version,
    about = "hvproxy desktop client with embedded host and native Tauri UI"
)]
struct Cli {
    /// host.json 路径；默认依次尝试 ./data/host.json 与可执行文件旁的 data/host.json
    #[arg(long)]
    config: Option<PathBuf>,
    /// 只打印配置路径与窗口参数，不启动 host 或窗口
    #[arg(long)]
    print_only: bool,
    /// WebView 用户数据目录（默认 <配置目录>/client-data）
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// 窗口尺寸，格式 W,H 或 WxH
    #[arg(long, default_value = DEFAULT_WINDOW_SIZE)]
    window_size: String,
}

fn main() {
    if let Some(code) = hvproxy_host::hv_registry::run_helper_if_requested() {
        std::process::exit(code);
    }
    if let Err(e) = run() {
        eprintln!("hvproxy-client: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config_path = resolve_config_path(cli.config.as_deref());
    let data_dir = cli
        .data_dir
        .clone()
        .map(|p| absolute_path(&p))
        .unwrap_or_else(|| webview_data_dir_for(&config_path));
    let (width, height) = parse_window_size(&cli.window_size)?;

    if cli.print_only {
        println!("config: {}", config_path.display());
        println!("host: embedded in hvproxy-client");
        println!("webview: tauri 2 (system WebView2)");
        println!("data-dir: {}", data_dir.display());
        println!("window: {width}x{height}");
        return Ok(());
    }

    ensure_install_token(&config_path)?;
    let runtime = host::start(&config_path)?;
    let ctx = runtime.ctx.clone();
    open_window(ctx, &data_dir, width, height)?;
    drop(runtime);
    Ok(())
}

fn open_window(ctx: HostCtx, data_dir: &Path, width: f64, height: f64) -> Result<()> {
    let data_dir = data_dir.to_path_buf();
    let setup_ctx = ctx.clone();
    tauri::Builder::default()
        .manage(ctx)
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut rx = setup_ctx.state.events.subscribe();
            setup_ctx.spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ServerEvent::Snapshot(snapshot)) => {
                            let _ = handle.emit("hvproxy:snapshot", snapshot);
                        }
                        Ok(ServerEvent::Log(entry)) => {
                            let _ = handle.emit("hvproxy:log", entry);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("hvproxy")
                .inner_size(width, height)
                .min_inner_size(960.0, 640.0)
                .data_directory(data_dir.clone())
                .build()?;
            setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::get_history,
            commands::get_logs,
            commands::put_agent_config,
            commands::get_install_info,
            commands::set_install_service,
            commands::rotate_install_token,
            commands::get_install_script,
        ])
        .run(tauri::generate_context!())
        .map_err(|e| anyhow::anyhow!("启动桌面窗口失败: {e}"))?;
    Ok(())
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn setup_tray(app: &mut tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &quit_item])?;
    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("hvproxy")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return host::normalize_path(path);
    }
    std::env::current_dir()
        .map(|cwd| host::normalize_path(&cwd.join(path)))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return absolute_path(path);
    }
    let cwd_default = absolute_path(Path::new(DEFAULT_CONFIG));
    if cwd_default.is_file() {
        return cwd_default;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            for rel in ["../../data/host.json", "data/host.json"] {
                let candidate = exe_dir.join(rel);
                if candidate.is_file() {
                    return candidate
                        .canonicalize()
                        .map(|p| host::normalize_path(&p))
                        .unwrap_or_else(|_| host::normalize_path(&candidate));
                }
            }
        }
    }
    cwd_default
}

fn generate_install_token() -> String {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut state = (nanos as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for b in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn default_config_json() -> serde_json::Value {
    serde_json::json!({
        "service_guid": DEFAULT_SERVICE_GUID,
        "default_upstream_proxy": null,
        "connect_timeout_ms": DEFAULT_CONNECT_TIMEOUT_MS,
        "log_filter": "info",
        "install_service_enabled": true,
        "install_bind": DEFAULT_INSTALL_BIND,
        "install_token": null,
    })
}

/// Generates and persists a random install token on the client's first start
/// (or when an existing host.json has no install_token). The embedded host
/// and the console both consume the token from host.json.
fn ensure_install_token(config_path: &Path) -> Result<String> {
    let existing = match std::fs::read_to_string(config_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| format!("读取配置失败: {}", config_path.display()))
        }
    };
    let mut value = match existing {
        Some(text) => serde_json::from_str::<serde_json::Value>(&text)
            .with_context(|| format!("解析配置失败: {}", config_path.display()))?,
        None => default_config_json(),
    };
    if let Some(token) = value
        .get("install_token")
        .and_then(|v| v.as_str())
        .filter(|token| !token.is_empty())
    {
        return Ok(token.to_string());
    }
    let token = generate_install_token();
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("配置必须是 JSON 对象: {}", config_path.display()))?;
    object.insert(
        "install_token".to_string(),
        serde_json::Value::String(token.clone()),
    );
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建配置目录失败: {}", parent.display()))?;
        }
    }
    let mut text = serde_json::to_string_pretty(&value).context("序列化配置失败")?;
    text.push('\n');
    std::fs::write(config_path, text)
        .with_context(|| format!("写入配置失败: {}", config_path.display()))?;
    Ok(token)
}

fn parse_window_size(text: &str) -> Result<(f64, f64)> {
    let normalized = text.trim().replace(['x', 'X'], ",");
    let parts: Vec<&str> = normalized.split(',').map(str::trim).collect();
    if parts.len() != 2 {
        bail!("窗口尺寸格式应为 W,H 或 WxH，实际为 {text:?}");
    }
    let width: f64 = parts[0]
        .parse()
        .with_context(|| format!("窗口宽度非法: {:?}", parts[0]))?;
    let height: f64 = parts[1]
        .parse()
        .with_context(|| format!("窗口高度非法: {:?}", parts[1]))?;
    if width < 320.0 || height < 240.0 {
        bail!("窗口尺寸过小: {width}x{height}");
    }
    Ok((width, height))
}

fn webview_data_dir_for(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("client-data")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_window_size_accepts_comma_and_x() {
        assert_eq!(parse_window_size("1366,900").unwrap(), (1366.0, 900.0));
        assert_eq!(parse_window_size("1280x800").unwrap(), (1280.0, 800.0));
        assert_eq!(parse_window_size(" 1024 , 768 ").unwrap(), (1024.0, 768.0));
    }

    #[test]
    fn parse_window_size_rejects_bad_values() {
        assert!(parse_window_size("1366").is_err());
        assert!(parse_window_size("abc,def").is_err());
        assert!(parse_window_size("100,100").is_err());
    }

    #[test]
    fn webview_data_dir_sits_next_to_config() {
        let config = Path::new("C:/repo/data/host.json");
        assert_eq!(
            webview_data_dir_for(config),
            PathBuf::from("C:/repo/data/client-data")
        );
    }

    #[test]
    fn ensure_install_token_creates_config_on_first_start() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("data").join("host.json");
        let token = ensure_install_token(&config).unwrap();
        assert_eq!(token.len(), 32);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
        assert_eq!(saved["install_token"], token);
        assert!(saved.get("web_bind").is_none());
        assert_eq!(saved["install_bind"], DEFAULT_INSTALL_BIND);
        assert_eq!(saved["service_guid"], DEFAULT_SERVICE_GUID);
        assert_eq!(ensure_install_token(&config).unwrap(), token);
    }

    #[test]
    fn ensure_install_token_keeps_existing_token_and_adds_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("host.json");
        std::fs::write(&config, r#"{"install_token":"existing-token"}"#).unwrap();
        assert_eq!(
            ensure_install_token(&config).unwrap(),
            "existing-token".to_string()
        );

        std::fs::write(&config, r#"{"install_service_enabled":true}"#).unwrap();
        let token = ensure_install_token(&config).unwrap();
        assert_eq!(token.len(), 32);
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
        assert_eq!(saved["install_token"], token);
        assert_eq!(saved["install_service_enabled"], true);
    }
}

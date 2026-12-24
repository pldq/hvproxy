use tauri::State;

use hvproxy_host::console;
use hvproxy_host::install::InstallInfo;
use hvproxy_host::state::{LogEntry, Sample, Snapshot};
use hvproxy_host::store::{AgentConfig, AgentConfigUpdate};

use crate::host::HostCtx;

#[tauri::command]
pub fn get_state(ctx: State<'_, HostCtx>) -> Snapshot {
    console::snapshot(&ctx.state)
}

#[tauri::command]
pub fn get_history(ctx: State<'_, HostCtx>, seconds: Option<u64>) -> Vec<Sample> {
    console::history(&ctx.state, seconds)
}

#[tauri::command]
pub fn get_logs(
    ctx: State<'_, HostCtx>,
    level: Option<String>,
    node_id: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
) -> Vec<LogEntry> {
    console::logs(&ctx.state, level, node_id, q, limit)
}

#[tauri::command]
pub fn put_agent_config(
    ctx: State<'_, HostCtx>,
    node_id: String,
    update: AgentConfigUpdate,
) -> Result<AgentConfig, String> {
    let _guard = ctx.enter();
    console::save_agent_config(&ctx.state, &node_id, update).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_install_info(ctx: State<'_, HostCtx>) -> InstallInfo {
    console::install_info(&ctx.state)
}

#[tauri::command]
pub fn set_install_service(ctx: State<'_, HostCtx>, enabled: bool) -> Result<InstallInfo, String> {
    let _guard = ctx.enter();
    console::set_install_service(&ctx.state, enabled)
}

#[tauri::command]
pub fn rotate_install_token(
    ctx: State<'_, HostCtx>,
) -> Result<console::RotateInstallToken, String> {
    let _guard = ctx.enter();
    console::rotate_install_token(&ctx.state)
}

#[tauri::command]
pub fn get_install_script(
    ctx: State<'_, HostCtx>,
    host: Option<String>,
) -> Result<console::InstallScriptResponse, String> {
    console::install_script(&ctx.state, host.as_deref())
}

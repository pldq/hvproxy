import { invoke } from './tauri'

export type IdSource = 'vm_vmid' | 'agent_id'

export type TunnelMode = 'proxy' | 'local' | 'remote'

export interface LastKnown {
  hostname: string
  version: string
  os: string
  last_seen_ms: number
}

export interface RuleConfig {
  id: string
  name: string | null
  mode: TunnelMode
  listen_addr: string
  target_addr: string | null
  upstream_proxy: string | null
  enabled: boolean
}

export interface AgentConfig {
  node_id: string
  agent_id: string
  revision: number
  name: string | null
  autostart: boolean
  rules: RuleConfig[]
  last_known: LastKnown | null
}

export interface HostListenerView {
  rule_id: string
  listener: string | null
  error: string | null
}

export interface AgentStats {
  uptime_secs: number
  active_local_conns: number
  total_local_conns: number
  total_errors: number
  applied_revision: number | null
  dropped_logs: number
}

export interface AgentView {
  node_id: string
  id_source: IdSource
  hostname: string | null
  version: string | null
  os: string | null
  online: boolean
  last_seen_ms: number | null
  connected_at_ms: number | null
  config: AgentConfig
  applied_revision: number | null
  apply_error: string | null
  host_listeners: HostListenerView[]
  stats: AgentStats | null
  active_tunnels: number
  bytes_up_total: number
  bytes_down_total: number
}

export interface TunnelView {
  id: number
  node_id: string
  hostname: string | null
  mode: TunnelMode
  rule_id: string | null
  rule_name: string | null
  host: string
  port: number
  started_at_ms: number
  bytes_up: number
  bytes_down: number
}

export interface HostView {
  version: string
  uptime_secs: number
  service_guid: string
  default_upstream_proxy: string | null
}

export interface Rates {
  up_bps: number
  down_bps: number
  active_tunnels: number
}

export interface Snapshot {
  ts_ms: number
  host: HostView
  rates: Rates
  agents: AgentView[]
  tunnels: TunnelView[]
}

export interface Sample {
  ts_ms: number
  active_tunnels: number
  up_bps: number
  down_bps: number
}

export type LogSource = 'host' | 'agent'

export interface LogEntry {
  ts_ms: number
  source: LogSource
  node_id: string | null
  level: string
  message: string
}

export interface ConfigUpdate {
  name?: string | null
  rules: RuleConfig[]
  autostart: boolean
}

export async function fetchState(): Promise<Snapshot> {
  return invoke<Snapshot>('get_state')
}

export async function fetchHistory(seconds = 300): Promise<Sample[]> {
  return invoke<Sample[]>('get_history', { seconds })
}

export async function fetchLogs(
  params: {
    level?: string
    node_id?: string
    q?: string
    limit?: number
  } = {},
): Promise<LogEntry[]> {
  return invoke<LogEntry[]>('get_logs', {
    level: params.level ?? null,
    nodeId: params.node_id ?? null,
    q: params.q ?? null,
    limit: params.limit ?? null,
  })
}

export interface InstallInfo {
  service_enabled: boolean
  listening: boolean
  bind: string
  bind_port: number
  listen_addr: string | null
  service_error: string | null
  agent_available: boolean
  agent_filename: string
  agent_size: number
  agent_sha256: string | null
  agent_version: string
  agent_error: string | null
  service_guid: string
  detected_host: string | null
  host_addresses: string[]
  install_token: string
}

export interface InstallScriptResponse {
  command: string
  url: string
  host: string
  port: number
}

export async function fetchInstallInfo(): Promise<InstallInfo> {
  return invoke<InstallInfo>('get_install_info')
}

export async function rotateInstallToken(): Promise<{ token: string; info: InstallInfo }> {
  return invoke<{ token: string; info: InstallInfo }>('rotate_install_token')
}

export async function fetchInstallScript(host?: string): Promise<InstallScriptResponse> {
  return invoke<InstallScriptResponse>('get_install_script', { host: host ?? null })
}

export async function putAgentConfig(nodeId: string, body: ConfigUpdate): Promise<AgentConfig> {
  return invoke<AgentConfig>('put_agent_config', { nodeId, update: body })
}

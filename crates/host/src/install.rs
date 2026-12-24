use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Form, Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const AGENT_FILENAME: &str = "hvproxy-agent.exe";
const TOKEN_HEADER: &str = "x-install-token";
const SESSION_COOKIE: &str = "hvproxy_install_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const TICKET_TTL: Duration = Duration::from_secs(15 * 60);

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        // getrandom should not fail on supported targets; fall back to a
        // time-derived value rather than returning a predictable constant.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut state = nanos as u64 ^ 0x9e37_79b9_7f4a_7c15;
        for b in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn token_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct AgentArtifact {
    pub filename: String,
    pub bytes: Arc<Vec<u8>>,
    pub sha256: String,
    pub size: u64,
}

impl AgentArtifact {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let digest = Sha256::digest(&bytes);
        let mut sha256 = String::with_capacity(digest.len() * 2);
        for b in digest {
            sha256.push_str(&format!("{b:02x}"));
        }
        let size = bytes.len() as u64;
        Self {
            filename: AGENT_FILENAME.to_string(),
            bytes: Arc::new(bytes),
            sha256,
            size,
        }
    }

    pub fn load(path: &Path) -> std::result::Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("failed to read agent binary {}: {e}", path.display()))?;
        if bytes.is_empty() {
            return Err(format!("agent binary {} is empty", path.display()));
        }
        Ok(Self::from_bytes(bytes))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallInfo {
    pub service_enabled: bool,
    pub listening: bool,
    pub bind: String,
    pub bind_port: u16,
    pub listen_addr: Option<String>,
    pub service_error: Option<String>,
    pub agent_available: bool,
    pub agent_filename: String,
    pub agent_size: u64,
    pub agent_sha256: Option<String>,
    pub agent_version: String,
    pub agent_error: Option<String>,
    pub service_guid: String,
    pub detected_host: Option<String>,
    pub host_addresses: Vec<String>,
    pub install_token: String,
}

/// Shared authentication state for the browser-facing install service.
/// `token` is the install token from host.json; `sessions` holds browser
/// login sessions (cookie values) and `tickets` holds short-lived download
/// tickets embedded in the generated PowerShell command.
struct AuthState {
    token: RwLock<String>,
    sessions: Mutex<HashMap<String, Instant>>,
    tickets: Mutex<HashMap<String, Instant>>,
}

impl AuthState {
    fn new(token: String) -> Self {
        Self {
            token: RwLock::new(token),
            sessions: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
        }
    }

    fn token(&self) -> String {
        read_lock(&self.token).clone()
    }

    fn set_token(&self, token: String) {
        *write_lock(&self.token) = token;
        lock_mutex(&self.sessions).clear();
        lock_mutex(&self.tickets).clear();
    }

    fn clear_credentials(&self) {
        lock_mutex(&self.sessions).clear();
        lock_mutex(&self.tickets).clear();
    }

    fn verify_token(&self, candidate: &str) -> bool {
        let token = self.token();
        !token.is_empty() && token_eq(&token, candidate)
    }

    fn verify_headers(&self, headers: &HeaderMap) -> bool {
        match headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()) {
            Some(token) => self.verify_token(token),
            None => false,
        }
    }

    fn create_session(&self) -> String {
        let id = generate_token();
        let expiry = Instant::now() + SESSION_TTL;
        let mut sessions = lock_mutex(&self.sessions);
        prune_expired(&mut sessions, Instant::now());
        sessions.insert(id.clone(), expiry);
        id
    }

    fn has_session(&self, id: &str) -> bool {
        let mut sessions = lock_mutex(&self.sessions);
        let now = Instant::now();
        match sessions.get(id) {
            Some(expiry) if *expiry > now => true,
            Some(_) => {
                sessions.remove(id);
                false
            }
            None => false,
        }
    }

    fn remove_session(&self, id: &str) {
        lock_mutex(&self.sessions).remove(id);
    }

    fn issue_ticket(&self) -> String {
        let ticket = generate_token();
        let expiry = Instant::now() + TICKET_TTL;
        let mut tickets = lock_mutex(&self.tickets);
        prune_expired(&mut tickets, Instant::now());
        tickets.insert(ticket.clone(), expiry);
        ticket
    }

    fn has_ticket(&self, ticket: &str) -> bool {
        let mut tickets = lock_mutex(&self.tickets);
        let now = Instant::now();
        match tickets.get(ticket) {
            Some(expiry) if *expiry > now => true,
            Some(_) => {
                tickets.remove(ticket);
                false
            }
            None => false,
        }
    }
}

fn prune_expired(map: &mut HashMap<String, Instant>, now: Instant) {
    map.retain(|_, expiry| *expiry > now);
}

struct ServeState {
    auth: Arc<AuthState>,
    artifact: AgentArtifact,
    service_guid: String,
}

struct Inner {
    enabled: bool,
    bind: SocketAddr,
    service_guid: String,
    agent_path: PathBuf,
    artifact: Option<AgentArtifact>,
    agent_error: Option<String>,
    listen_addr: Option<SocketAddr>,
    error: Option<String>,
    task: Option<tokio::task::AbortHandle>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "0.0.0.0:18081".parse().expect("valid default install bind"),
            service_guid: String::new(),
            agent_path: PathBuf::new(),
            artifact: None,
            agent_error: None,
            listen_addr: None,
            error: None,
            task: None,
        }
    }
}

/// Host-side agent distribution service. Holds the agent artifact, the access
/// token and the live listener task. All methods are synchronous; the listener
/// is spawned on the current Tokio runtime.
pub struct InstallService {
    inner: RwLock<Inner>,
    auth: Arc<AuthState>,
    config_path: Mutex<PathBuf>,
}

impl Default for InstallService {
    fn default() -> Self {
        Self::new(PathBuf::new())
    }
}

impl InstallService {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
            auth: Arc::new(AuthState::new(String::new())),
            config_path: Mutex::new(config_path),
        }
    }

    pub fn set_config_path(&self, path: PathBuf) {
        *lock_mutex(&self.config_path) = path;
    }

    /// Applies startup configuration. Generates and persists an install token
    /// when none is configured, loads the agent binary, and starts the
    /// listener when enabled.
    pub fn configure(
        &self,
        enabled: bool,
        bind: SocketAddr,
        token: Option<String>,
        service_guid: String,
        agent_binary_path: Option<PathBuf>,
    ) -> String {
        let token = match token {
            Some(t) if !t.is_empty() => t,
            _ => {
                let generated = generate_token();
                let _ = self.persist_field(
                    "install_token",
                    serde_json::Value::String(generated.clone()),
                );
                generated
            }
        };
        let agent_path = agent_binary_path.unwrap_or_else(default_agent_path);
        let (artifact, agent_error) = match AgentArtifact::load(&agent_path) {
            Ok(a) => (Some(a), None),
            Err(e) => (None, Some(e)),
        };
        self.auth.set_token(token.clone());
        {
            let mut inner = write_lock(&self.inner);
            inner.enabled = enabled;
            inner.bind = bind;
            inner.service_guid = service_guid;
            inner.agent_path = agent_path;
            inner.artifact = artifact;
            inner.agent_error = agent_error;
        }
        self.apply_listener();
        token
    }

    pub fn token(&self) -> String {
        self.auth.token()
    }

    pub fn rotate_token(&self) -> std::result::Result<String, String> {
        let token = generate_token();
        self.persist_field("install_token", serde_json::Value::String(token.clone()))?;
        self.auth.set_token(token.clone());
        Ok(token)
    }

    /// Issues a short-lived ticket that authorizes downloading the installer
    /// script and agent binary without exposing the install token in a URL.
    pub fn issue_ticket(&self) -> String {
        self.auth.issue_ticket()
    }

    pub fn verify_token(&self, candidate: &str) -> bool {
        self.auth.verify_token(candidate)
    }

    pub fn verify_headers(&self, headers: &HeaderMap) -> bool {
        self.auth.verify_headers(headers)
    }

    pub fn info(&self) -> InstallInfo {
        let inner = read_lock(&self.inner);
        let detected_ip = detect_host_ipv4();
        let port = inner
            .listen_addr
            .map(|addr| addr.port())
            .unwrap_or_else(|| inner.bind.port());
        let detected_host = match detected_ip {
            Some(IpAddr::V4(ip)) if is_usable_ipv4(ip) => Some(ip),
            _ => None,
        };
        let host_addresses =
            format_host_addresses(inner.bind, port, detected_host, &detect_host_ipv4s());
        InstallInfo {
            service_enabled: inner.enabled,
            listening: inner.listen_addr.is_some() && inner.error.is_none(),
            bind: inner.bind.to_string(),
            bind_port: inner.bind.port(),
            listen_addr: inner.listen_addr.map(|a| a.to_string()),
            service_error: inner.error.clone(),
            agent_available: inner.artifact.is_some(),
            agent_filename: inner
                .artifact
                .as_ref()
                .map(|a| a.filename.clone())
                .unwrap_or_else(|| AGENT_FILENAME.to_string()),
            agent_size: inner.artifact.as_ref().map(|a| a.size).unwrap_or(0),
            agent_sha256: inner.artifact.as_ref().map(|a| a.sha256.clone()),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            agent_error: inner.agent_error.clone(),
            service_guid: inner.service_guid.clone(),
            detected_host: detected_ip.map(|ip| ip.to_string()),
            host_addresses,
            install_token: self.auth.token(),
        }
    }

    pub fn artifact(&self) -> Option<AgentArtifact> {
        read_lock(&self.inner).artifact.clone()
    }

    pub fn render_script(&self, base_url: &str) -> Option<String> {
        let inner = read_lock(&self.inner);
        let artifact = inner.artifact.as_ref()?;
        Some(render_install_script(
            base_url,
            &artifact.sha256,
            &inner.service_guid,
        ))
    }

    /// Persists the enabled flag to host.json and starts/stops the listener.
    pub fn set_enabled(&self, enabled: bool) -> std::result::Result<(), String> {
        self.persist_field("install_service_enabled", serde_json::Value::Bool(enabled))?;
        write_lock(&self.inner).enabled = enabled;
        if !enabled {
            self.auth.clear_credentials();
        }
        self.apply_listener();
        Ok(())
    }

    pub fn stop(&self) {
        let mut inner = write_lock(&self.inner);
        if let Some(task) = inner.task.take() {
            task.abort();
        }
        inner.listen_addr = None;
        drop(inner);
        self.auth.clear_credentials();
    }

    fn apply_listener(&self) {
        {
            let mut inner = write_lock(&self.inner);
            if let Some(task) = inner.task.take() {
                task.abort();
            }
            inner.listen_addr = None;
            inner.error = None;
        }

        let (enabled, bind, artifact, service_guid, agent_error) = {
            let inner = read_lock(&self.inner);
            (
                inner.enabled,
                inner.bind,
                inner.artifact.clone(),
                inner.service_guid.clone(),
                inner.agent_error.clone(),
            )
        };
        if !enabled {
            return;
        }
        let Some(artifact) = artifact else {
            write_lock(&self.inner).error = Some(format!(
                "agent binary unavailable: {}",
                agent_error.unwrap_or_else(|| "unknown error".into())
            ));
            return;
        };
        if self.auth.token().is_empty() {
            write_lock(&self.inner).error = Some("install token is not configured".into());
            return;
        }

        let std_listener = match std::net::TcpListener::bind(bind) {
            Ok(l) => l,
            Err(e) => {
                write_lock(&self.inner).error = Some(format!("bind {bind} failed: {e}"));
                return;
            }
        };
        if let Err(e) = std_listener.set_nonblocking(true) {
            write_lock(&self.inner).error = Some(format!("set_nonblocking failed: {e}"));
            return;
        }
        let local_addr = match std_listener.local_addr() {
            Ok(addr) => addr,
            Err(e) => {
                write_lock(&self.inner).error = Some(format!("local_addr failed: {e}"));
                return;
            }
        };
        let listener = match tokio::net::TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                write_lock(&self.inner).error = Some(format!("listener conversion failed: {e}"));
                return;
            }
        };

        let serve_state = Arc::new(ServeState {
            auth: self.auth.clone(),
            artifact,
            service_guid,
        });
        let app = install_router(serve_state);
        let handle = tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                tracing::warn!("install service error: {e}");
            }
        });
        let mut inner = write_lock(&self.inner);
        inner.listen_addr = Some(local_addr);
        inner.task = Some(handle.abort_handle());
    }

    fn persist_field(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> std::result::Result<(), String> {
        let path = lock_mutex(&self.config_path).clone();
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        let mut root = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<serde_json::Value>(&text)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
            Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
        };
        let Some(obj) = root.as_object_mut() else {
            return Err(format!("{} is not a JSON object", path.display()));
        };
        obj.insert(key.to_string(), value);
        let text = serde_json::to_string_pretty(&root)
            .map_err(|e| format!("failed to serialize config: {e}"))?;
        std::fs::write(&path, text).map_err(|e| format!("failed to write {}: {e}", path.display()))
    }
}

fn default_agent_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(AGENT_FILENAME)))
        .unwrap_or_else(|| PathBuf::from(AGENT_FILENAME))
}

/// Best-effort detection of the host's primary outbound IPv4 address.
pub fn detect_host_ipv4() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    let addr = socket.local_addr().ok()?.ip();
    if addr.is_unspecified() {
        None
    } else {
        Some(addr)
    }
}

fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_multicast()
}

/// Enumerates IPv4 unicast addresses on operational network adapters.
#[cfg(windows)]
fn detect_host_ipv4s() -> Vec<Ipv4Addr> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];
    let status = loop {
        let status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            if size == 0 {
                return Vec::new();
            }
            buf.resize(size as usize, 0);
            continue;
        }
        break status;
    };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    unsafe {
        while !adapter.is_null() {
            let current = &*adapter;
            if current.OperStatus == IfOperStatusUp {
                let mut unicast = current.FirstUnicastAddress;
                while !unicast.is_null() {
                    let entry = &*unicast;
                    if !entry.Address.lpSockaddr.is_null()
                        && entry.Address.iSockaddrLength as usize
                            >= std::mem::size_of::<SOCKADDR_IN>()
                    {
                        let sockaddr = &*entry.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                        if sockaddr.sin_family == AF_INET {
                            let ip = Ipv4Addr::from(sockaddr.sin_addr.S_un.S_addr.to_ne_bytes());
                            if is_usable_ipv4(ip) && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                    unicast = entry.Next;
                }
            }
            adapter = current.Next;
        }
    }
    out
}

#[cfg(not(windows))]
fn detect_host_ipv4s() -> Vec<Ipv4Addr> {
    detect_host_ipv4()
        .ok()
        .and_then(|ip| match ip {
            IpAddr::V4(ip) if is_usable_ipv4(ip) => Some(ip),
            _ => None,
        })
        .into_iter()
        .collect()
}

fn format_host_addresses(
    bind: SocketAddr,
    port: u16,
    detected_host: Option<Ipv4Addr>,
    adapters: &[Ipv4Addr],
) -> Vec<String> {
    let mut ips: Vec<IpAddr> = Vec::new();
    if bind.ip().is_unspecified() {
        if let Some(ip) = detected_host.filter(|ip| is_usable_ipv4(*ip)) {
            ips.push(IpAddr::V4(ip));
        }
        for ip in adapters.iter().copied().filter(|ip| is_usable_ipv4(*ip)) {
            let addr = IpAddr::V4(ip);
            if !ips.contains(&addr) {
                ips.push(addr);
            }
        }
    } else {
        ips.push(bind.ip());
    }
    ips.into_iter()
        .map(|ip| SocketAddr::new(ip, port).to_string())
        .collect()
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn render_install_script(base_url: &str, sha256: &str, service_guid: &str) -> String {
    const TEMPLATE: &str = r#"$ErrorActionPreference = 'Stop'
$BaseUrl = '__BASE_URL__'
$AgentUrl = "$BaseUrl/agent.exe"
$ExpectedSha256 = '__SHA256__'
$ServiceGuid = '__SERVICE_GUID__'

$AgentId = $env:HVPROXY_AGENT_ID
if (-not $AgentId) { $AgentId = '' }
$InstallDir = $env:HVPROXY_INSTALL_DIR
if (-not $InstallDir) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdmin) { $InstallDir = Join-Path $env:ProgramFiles 'hvproxy' }
  else { $InstallDir = Join-Path $env:LOCALAPPDATA 'hvproxy' }
}

$Target = Join-Path $InstallDir 'hvproxy-agent.exe'
$Tmp = Join-Path $env:TEMP ('hvproxy-agent-' + [guid]::NewGuid().ToString('N') + '.exe')

Write-Host "Downloading hvproxy-agent from $AgentUrl ..."
Invoke-WebRequest -UseBasicParsing -Uri $AgentUrl -OutFile $Tmp

$actual = (Get-FileHash -Algorithm SHA256 -Path $Tmp).Hash.ToLowerInvariant()
if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
  Remove-Item -Force $Tmp -ErrorAction SilentlyContinue
  throw "SHA-256 verification failed: expected $ExpectedSha256, got $actual"
}
Write-Host "SHA-256 verified: $actual"

Get-Process -Name 'hvproxy-agent' -ErrorAction SilentlyContinue | Stop-Process -Force
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $Tmp -Destination $Target -Force
Remove-Item -Force $Tmp -ErrorAction SilentlyContinue

$copied = (Get-FileHash -Algorithm SHA256 -Path $Target).Hash.ToLowerInvariant()
if ($copied -ne $ExpectedSha256.ToLowerInvariant()) {
  throw "Installed file verification failed: expected $ExpectedSha256, got $copied"
}

$agentArgs = @('--service-guid', $ServiceGuid)
if ($AgentId) { $agentArgs += @('--agent-id', $AgentId) }
Start-Process -FilePath $Target -ArgumentList $agentArgs -WindowStyle Hidden

$runArgs = $agentArgs | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }
$runValue = '"' + $Target + '" ' + ($runArgs -join ' ')
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }
New-ItemProperty -Path $runKey -Name 'hvproxy-agent' -Value $runValue -PropertyType String -Force | Out-Null

Write-Host "hvproxy-agent installed to $Target and started."
Write-Host "Autostart registered for the current user (HKCU Run)."
"#;
    TEMPLATE
        .replace("__BASE_URL__", base_url)
        .replace("__SHA256__", sha256)
        .replace("__SERVICE_GUID__", service_guid)
}

fn install_router(serve_state: Arc<ServeState>) -> Router {
    Router::new()
        .route("/", get(root_page))
        .route("/login", post(login_submit))
        .route("/logout", post(logout_submit))
        .route("/agent.exe", get(install_agent))
        .route("/install.ps1", get(install_script))
        .route("/t/{ticket}/agent.exe", get(ticket_agent))
        .route("/t/{ticket}/install.ps1", get(ticket_script))
        .fallback(not_found)
        .with_state(serve_state)
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

async fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, "authentication required").into_response()
}

fn session_id_from_headers(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let part = part.trim();
            if let Some(id) = part
                .strip_prefix(SESSION_COOKIE)
                .and_then(|rest| rest.strip_prefix('='))
            {
                if !id.is_empty() {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

fn has_valid_session(serve_state: &ServeState, headers: &HeaderMap) -> bool {
    session_id_from_headers(headers).is_some_and(|session| serve_state.auth.has_session(&session))
}

#[derive(Debug, Deserialize)]
struct LoginForm {
    token: String,
}

async fn root_page(State(serve_state): State<Arc<ServeState>>, headers: HeaderMap) -> Response {
    if has_valid_session(&serve_state, &headers) {
        render_install_page(&serve_state, &headers)
    } else {
        login_page(StatusCode::OK, None)
    }
}

async fn login_submit(
    State(serve_state): State<Arc<ServeState>>,
    Form(form): Form<LoginForm>,
) -> Response {
    if !serve_state.auth.verify_token(form.token.trim()) {
        return login_page(StatusCode::UNAUTHORIZED, Some("令牌校验失败，请重试。"));
    }
    let session = serve_state.auth.create_session();
    let cookie = format!(
        "{SESSION_COOKIE}={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/")
        .header(header::SET_COOKIE, cookie)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn logout_submit(State(serve_state): State<Arc<ServeState>>, headers: HeaderMap) -> Response {
    if let Some(session) = session_id_from_headers(&headers) {
        serve_state.auth.remove_session(&session);
    }
    let cookie = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/")
        .header(header::SET_COOKIE, cookie)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn login_page(status: StatusCode, error: Option<&str>) -> Response {
    let error_html = match error {
        Some(msg) => format!("<p class=\"error\">{}</p>", html_escape(msg)),
        None => String::new(),
    };
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent 安装 - 访问校验</title>
<style>
  body {{ margin: 0; padding: 32px 16px; background: #eef0ea; color: #13181a;
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif; }}
  .card {{ max-width: 460px; margin: 0 auto; background: #fbfbf8; border: 1px solid #cfd4cc;
    border-radius: 10px; padding: 24px 26px; }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  p {{ color: #4d585b; font-size: 13px; line-height: 1.55; }}
  label {{ display: block; font-size: 12px; color: #4d585b; margin: 14px 0 6px; }}
  input {{ width: 100%; box-sizing: border-box; padding: 9px 11px; border: 1px solid #aab2ab;
    border-radius: 6px; font-size: 13px; }}
  button {{ margin-top: 14px; padding: 9px 16px; border: 1px solid #2b4fe0; border-radius: 6px;
    background: #2b4fe0; color: #fff; font-size: 13px; cursor: pointer; }}
  .error {{ color: #b3261e; font-size: 12.5px; margin-top: 12px; }}
</style>
</head>
<body>
<div class="card">
  <h1>Agent 安装</h1>
  <form method="post" action="/login">
    <label for="token">安装令牌</label>
    <input id="token" name="token" type="password" autocomplete="off" autofocus required>
    <button type="submit">校验并进入</button>
  </form>
  {error_html}
</div>
</body>
</html>"#
    );
    html_response(status, html)
}

fn render_install_page(serve_state: &ServeState, headers: &HeaderMap) -> Response {
    let base_url = base_url_from_headers(headers);
    let ticket = serve_state.auth.issue_ticket();
    let ticket_base = format!("{base_url}/t/{ticket}");
    let sha = html_escape(&serve_state.artifact.sha256);
    let size = serve_state.artifact.size;
    let filename = html_escape(&serve_state.artifact.filename);
    let guid = html_escape(&serve_state.service_guid);
    let page_escaped = html_escape(&format!("{base_url}/"));
    let command = format!(
        "powershell -NoProfile -ExecutionPolicy Bypass -Command \"iwr -UseBasicParsing '{ticket_base}/install.ps1' -OutFile \\\"$env:TEMP\\hvproxy-install.ps1\\\"; & \\\"$env:TEMP\\hvproxy-install.ps1\\\"\""
    );
    let command_escaped = html_escape(&command);
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent 安装</title>
<style>
  body {{ margin: 0; padding: 32px 16px; background: #eef0ea; color: #13181a;
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif; }}
  .card {{ max-width: 720px; margin: 0 auto; background: #fbfbf8; border: 1px solid #cfd4cc;
    border-radius: 10px; padding: 24px 26px; }}
  h1 {{ font-size: 20px; margin: 0 0 6px; }}
  p {{ color: #4d585b; font-size: 13px; line-height: 1.55; }}
  .meta {{ display: grid; grid-template-columns: 110px 1fr; gap: 6px 12px; font-size: 12.5px;
    padding: 12px 14px; background: #f2f3ee; border: 1px solid #d6dad3; border-radius: 8px; }}
  .meta dt {{ color: #647074; }}
  .meta dd {{ margin: 0; font-family: Consolas, Menlo, monospace; word-break: break-all; }}
  .actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0; }}
  a.btn {{ display: inline-block; padding: 9px 14px; border-radius: 6px; text-decoration: none;
    border: 1px solid #aab2ab; background: #fff; color: #13181a; font-size: 13px; }}
  a.btn.primary {{ background: #2b4fe0; border-color: #2b4fe0; color: #fff; }}
  pre {{ margin: 0; padding: 12px 14px; background: #f2f3ee; border: 1px solid #d6dad3;
    border-radius: 8px; font-size: 12px; white-space: pre-wrap; word-break: break-all; }}
  .note {{ margin-top: 16px; font-size: 12px; color: #4d585b; }}
  button.copy {{ margin-top: 8px; padding: 6px 11px; border: 1px solid #aab2ab; border-radius: 6px;
    background: #fff; color: #13181a; font-size: 12px; cursor: pointer; }}
  .signout {{ margin-top: 18px; }}
  .signout button {{ padding: 6px 11px; border: 1px solid #aab2ab; border-radius: 6px;
    background: #fff; color: #13181a; font-size: 12px; cursor: pointer; }}
</style>
</head>
<body>
<div class="card">
  <h1>Agent 安装</h1>
  <p>当前访问者已通过令牌校验。下载安装脚本后，脚本会下载 agent、校验 SHA-256 并启动安装。</p>
  <dl class="meta">
    <dt>文件</dt><dd>{filename}</dd>
    <dt>大小</dt><dd>{size} bytes</dd>
    <dt>SHA-256</dt><dd id="sha">{sha}</dd>
    <dt>Service GUID</dt><dd>{guid}</dd>
  </dl>
  <div class="actions">
    <a class="btn primary" href="/install.ps1">下载 install.ps1</a>
    <a class="btn" href="/agent.exe">下载 {filename}</a>
  </div>
  <p><strong>推荐：在虚拟机内以管理员身份打开 PowerShell，执行：</strong></p>
  <pre id="cmd">{command_escaped}</pre>
  <button class="copy" type="button" onclick="navigator.clipboard.writeText(document.getElementById('cmd').textContent).then(()=>this.textContent='已复制')">复制命令</button>
  <p class="note">脚本会在安装前后各校验一次 SHA-256（预期 {sha}），校验不通过会中止。命令中的下载票据有效期为 15 分钟。当前页面地址：{page_escaped}</p>
  <form class="signout" method="post" action="/logout"><button type="submit">退出校验</button></form>
</div>
</body>
</html>"#,
        filename = filename,
        size = size,
        sha = sha,
        guid = guid,
        command_escaped = command_escaped,
        page_escaped = page_escaped,
    );
    html_response(StatusCode::OK, html)
}

fn html_response(status: StatusCode, html: String) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn agent_response(serve_state: &ServeState) -> Response {
    let artifact = &serve_state.artifact;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", artifact.filename),
        )
        .header("x-content-sha256", artifact.sha256.as_str())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(artifact.bytes.as_ref().clone()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn script_response(serve_state: &ServeState, headers: &HeaderMap, ticket: &str) -> Response {
    let base = format!("{}/t/{ticket}", base_url_from_headers(headers));
    let script = render_install_script(
        &base,
        &serve_state.artifact.sha256,
        &serve_state.service_guid,
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"install.ps1\"",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(script))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn install_agent(State(serve_state): State<Arc<ServeState>>, headers: HeaderMap) -> Response {
    if !has_valid_session(&serve_state, &headers) {
        return unauthorized().await;
    }
    agent_response(&serve_state)
}

async fn install_script(
    State(serve_state): State<Arc<ServeState>>,
    headers: HeaderMap,
) -> Response {
    if !has_valid_session(&serve_state, &headers) {
        return unauthorized().await;
    }
    let ticket = serve_state.auth.issue_ticket();
    script_response(&serve_state, &headers, &ticket)
}

async fn ticket_agent(
    State(serve_state): State<Arc<ServeState>>,
    AxumPath(ticket): AxumPath<String>,
) -> Response {
    if !serve_state.auth.has_ticket(&ticket) {
        return not_found().await;
    }
    agent_response(&serve_state)
}

async fn ticket_script(
    State(serve_state): State<Arc<ServeState>>,
    AxumPath(ticket): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if !serve_state.auth.has_ticket(&ticket) {
        return not_found().await;
    }
    script_response(&serve_state, &headers, &ticket)
}

fn base_url_from_headers(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| {
            !h.is_empty()
                && h.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'"' && b != b'\'')
        })
        .unwrap_or("127.0.0.1:18081");
    format!("http://{host}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn serve_state(token: &str) -> Arc<ServeState> {
        Arc::new(ServeState {
            auth: Arc::new(AuthState::new(token.to_string())),
            artifact: AgentArtifact::from_bytes(b"fake-agent-binary".to_vec()),
            service_guid: "8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30".into(),
        })
    }

    #[test]
    fn token_and_artifact_hash() {
        let token = generate_token();
        assert_eq!(token.len(), 32);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(token, generate_token());
        assert!(token_eq("abc", "abc"));
        assert!(!token_eq("abc", "abd"));
        assert!(!token_eq("abc", "abcd"));

        let artifact = AgentArtifact::from_bytes(b"hello".to_vec());
        assert_eq!(artifact.size, 5);
        assert_eq!(
            artifact.sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn host_addresses_expand_all_nics_and_dedupe() {
        let bind: SocketAddr = "0.0.0.0:18081".parse().unwrap();
        let adapters = [
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(169, 254, 1, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 5),
        ];
        let addrs =
            format_host_addresses(bind, 18081, Some(Ipv4Addr::new(192, 168, 1, 10)), &adapters);
        assert_eq!(addrs, vec!["192.168.1.10:18081", "10.0.0.5:18081"]);
    }

    #[test]
    fn host_addresses_respect_specific_bind_and_fallback() {
        let specific: SocketAddr = "10.0.0.7:9000".parse().unwrap();
        let adapters = [Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 7)];
        assert_eq!(
            format_host_addresses(specific, 9000, None, &adapters),
            vec!["10.0.0.7:9000"]
        );

        let wildcard: SocketAddr = "0.0.0.0:18081".parse().unwrap();
        let fallback =
            format_host_addresses(wildcard, 18081, Some(Ipv4Addr::new(172, 16, 0, 2)), &[]);
        assert_eq!(fallback, vec!["172.16.0.2:18081"]);
    }

    #[test]
    fn detect_adapter_ipv4s_are_usable_and_unique() {
        let ips = detect_host_ipv4s();
        assert!(ips.iter().all(|ip| is_usable_ipv4(*ip)));
        let mut sorted = ips.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ips.len(), sorted.len());
    }

    #[test]
    fn script_contains_hash_and_base_url() {
        let script = render_install_script("http://10.0.0.2:18081/install/tok", "abc123", "guid-x");
        assert!(script.contains("$BaseUrl = 'http://10.0.0.2:18081/install/tok'"));
        assert!(script.contains("$AgentUrl = \"$BaseUrl/agent.exe\""));
        assert!(script.contains("abc123"));
        assert!(script.contains("Get-FileHash -Algorithm SHA256"));
        assert!(script.contains("guid-x"));
    }

    #[tokio::test]
    async fn browser_must_login_before_viewing_or_downloading() {
        let app = install_router(serve_state("secret-token-1234"));
        let expected_sha = AgentArtifact::from_bytes(b"fake-agent-binary".to_vec()).sha256;

        // 未登录：首页只显示校验页，不暴露任何下载信息；下载接口直接 401。
        let res = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(html.contains("action=\"/login\""));
        assert!(!html.contains(&expected_sha));
        assert!(!html.contains("install.ps1"));
        assert!(!html.contains("agent.exe"));

        for path in ["/agent.exe", "/install.ps1"] {
            let res = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        let res = app
            .clone()
            .oneshot(
                Request::get("/t/whatever/agent.exe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // 错误令牌：401，且不下发会话 cookie。
        let res = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("token=wrong-token-0000"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().get(header::SET_COOKIE).is_none());

        // 正确令牌：303 跳转并下发 HttpOnly 会话 cookie。
        let res = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("token=secret-token-1234"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let set_cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        let cookie = set_cookie.split(';').next().unwrap().to_string();

        // 已登录：可以查看页面与下载。
        let res = app
            .clone()
            .oneshot(
                Request::get("/")
                    .header("cookie", &cookie)
                    .header("host", "192.168.1.9:18081")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        assert!(html.contains("SHA-256"));
        assert!(html.contains(&expected_sha));
        assert!(html.contains("href=\"/install.ps1\""));
        assert!(html.contains("href=\"/agent.exe\""));

        let res = app
            .clone()
            .oneshot(
                Request::get("/agent.exe")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("x-content-sha256")
                .unwrap()
                .to_str()
                .unwrap(),
            expected_sha
        );
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"fake-agent-binary");

        // 脚本内包含短期下载票据；票据可免会话下载 agent 与脚本。
        let res = app
            .clone()
            .oneshot(
                Request::get("/install.ps1")
                    .header("cookie", &cookie)
                    .header("host", "192.168.1.9:18081")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let text = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        let prefix = "$BaseUrl = 'http://192.168.1.9:18081/t/";
        assert!(text.contains(prefix), "{text}");
        let start = text.find(prefix).unwrap() + prefix.len();
        let ticket: String = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        assert_eq!(ticket.len(), 32);
        assert!(text.contains(&format!("$BaseUrl = 'http://192.168.1.9:18081/t/{ticket}'")));

        let res = app
            .clone()
            .oneshot(
                Request::get(format!("/t/{ticket}/agent.exe"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"fake-agent-binary");

        let res = app
            .clone()
            .oneshot(
                Request::get(format!("/t/{ticket}/install.ps1"))
                    .header("host", "192.168.1.9:18081")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 退出后会话失效。
        let res = app
            .clone()
            .oneshot(
                Request::post("/logout")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let res = app
            .oneshot(
                Request::get("/agent.exe")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn token_rotation_invalidates_sessions_and_tickets() {
        let auth = Arc::new(AuthState::new("old-token-1234".into()));
        let session = auth.create_session();
        let ticket = auth.issue_ticket();
        assert!(auth.has_session(&session));
        assert!(auth.has_ticket(&ticket));

        auth.set_token("new-token-5678".into());
        assert!(!auth.has_session(&session));
        assert!(!auth.has_ticket(&ticket));
        assert!(!auth.verify_token("old-token-1234"));
        assert!(auth.verify_token("new-token-5678"));
    }

    #[test]
    fn configure_persists_generated_token_and_starts_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("host.json");
        std::fs::write(&cfg_path, "{\"web_bind\":\"127.0.0.1:18080\"}").unwrap();
        let agent_path = dir.path().join("hvproxy-agent.exe");
        std::fs::write(&agent_path, b"agent-bytes").unwrap();

        let svc = InstallService::new(cfg_path.clone());
        let token = svc.configure(
            false,
            "127.0.0.1:0".parse().unwrap(),
            None,
            "guid-1".into(),
            Some(agent_path),
        );
        assert_eq!(token.len(), 32);
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(saved["install_token"], token);
        assert!(!svc.info().listening);
        assert!(svc.info().agent_available);
        assert_eq!(svc.info().agent_size, 11);
    }

    #[tokio::test]
    async fn set_enabled_starts_and_stops_listener() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("host.json");
        std::fs::write(&cfg_path, "{}").unwrap();
        let agent_path = dir.path().join("hvproxy-agent.exe");
        std::fs::write(&agent_path, b"agent-bytes").unwrap();

        let svc = InstallService::new(cfg_path.clone());
        let token = svc.configure(
            false,
            "127.0.0.1:0".parse().unwrap(),
            Some("fixed-token-1234".into()),
            "guid-1".into(),
            Some(agent_path),
        );
        assert_eq!(token, "fixed-token-1234");

        svc.set_enabled(true).unwrap();
        let info = svc.info();
        assert!(info.listening, "{info:?}");
        let listen_addr = info.listen_addr.unwrap();

        // 未登录访问下载接口被拒绝。
        let (status, _, _) = raw_request(&listen_addr, "GET", "/agent.exe", "", "").await;
        assert_eq!(status, 401);

        // 浏览器表单登录后拿到会话 cookie，才能下载。
        let body = "token=fixed-token-1234";
        let form_headers = format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        );
        let (status, headers, _) =
            raw_request(&listen_addr, "POST", "/login", &form_headers, body).await;
        assert_eq!(status, 303);
        let set_cookie = headers
            .lines()
            .find(|line| line.starts_with("set-cookie:"))
            .unwrap();
        let cookie = set_cookie
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let cookie_headers = format!("Cookie: {cookie}\r\n");
        let (status, _, body) =
            raw_request(&listen_addr, "GET", "/agent.exe", &cookie_headers, "").await;
        assert_eq!(status, 200);
        assert_eq!(body, b"agent-bytes");

        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(saved["install_service_enabled"], true);

        svc.set_enabled(false).unwrap();
        assert!(!svc.info().listening);
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(saved["install_service_enabled"], false);
    }

    async fn raw_request(
        addr: &str,
        method: &str,
        path: &str,
        extra_headers: &str,
        body: &str,
    ) -> (u16, String, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{extra_headers}\r\n{body}"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .unwrap();
        let head = String::from_utf8_lossy(&buf[..split - 4]).to_lowercase();
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap();
        (status, head, buf[split..].to_vec())
    }
}

# hvproxy

**English** | [简体中文](README.zh-CN.md)

A port forwarding and HTTP proxy tool built on Windows Hyper-V Sockets (AF_HYPERV).

- **`hvproxy-client`**: desktop client on the host (Tauri 2 + WebView2), embedding the host logic and the installation distribution service.
- **`hvproxy-agent`**: client inside the VM; it proactively connects to the host over AF_HYPERV.

Only one Hyper-V Socket connection is established between the host and the VM; it is multiplexed with [yamux](https://github.com/libp2p/rust-yamux) and carries both the configuration control stream (pushing node configurations, reporting logs and statistics) and TCP tunnel data streams.

Each node supports three forwarding modes (default: `proxy`):

| Mode | Direction | Listener | Target dialed by | Description |
| --- | --- | --- | --- | --- |
| `local` | Host → VM | Host | Agent (inside the VM) | Connect to `listen_addr` on the host; the agent then connects directly to `target_addr` through the tunnel |
| `remote` | VM → Host | Agent | Host | Connect to `listen_addr` on the agent; the host then connects directly to `target_addr` through the tunnel |
| `proxy` | Per request | Agent | Per HTTP request | HTTP forward proxy (`CONNECT` and plaintext HTTP) |

The console is embedded in the client window and contains five pages: Overview, Nodes, Tunnels, Install, and Logs. It supports switching between Chinese and English and selecting light, dark, or system-following themes.

## Screenshots

| Overview (light) | Overview (dark) |
| --- | --- |
| ![Overview (light theme)](assets/screenshots/overview-light.png) | ![Overview (dark theme)](assets/screenshots/overview-dark.png) |

| Node list | Node configuration drawer |
| --- | --- |
| ![Node list](assets/screenshots/nodes-light.png) | ![Node configuration drawer](assets/screenshots/node-drawer-light.png) |

| Active tunnels | Logs |
| --- | --- |
| ![Active tunnels](assets/screenshots/tunnels-light.png) | ![Logs](assets/screenshots/logs-light.png) |

![Agent installation](assets/screenshots/install-light.png)

## Usage

### Start the Host Client

1. Run `hvproxy-client.exe`. It reads `./data/host.json` by default and creates the file automatically on first run.
2. On first launch, if not running as administrator, a one-time UAC prompt appears to register the Hyper-V service. If declined, the Logs page shows the warning `hyper-v service ... is not registered`, and agents inside VMs will not be able to connect.
3. Use the controls in the top-right corner to switch themes and language.
4. Closing the window hides it in the system tray and keeps it running. Select “显示主窗口” (Show main window) in the tray menu to restore it; only “退出” (Quit) actually stops the host and exits the process.

### Install and Start the Agent in a VM

1. On the Install page of the console, copy the install token. Click Rotate token to generate a new one; the old token becomes invalid immediately.
2. Choose either installation method:
   - **One-click install**: Inside the VM, open the install page URL in a browser, enter the token to pass verification, and download `install.ps1` and `agent.exe`. Alternatively, run the PowerShell command shown on the Install page as an administrator inside the VM; it downloads, verifies, and installs the files and starts the agent (autostart is off by default).
   - **Run manually**: Copy `hvproxy-agent.exe` into the VM and execute it directly.
3. Once started, the agent connects to the host automatically and the node appears on the Overview and Nodes pages. After a node goes offline, it is removed from the runtime state and the node list.

### Configure Forwarding Rules for a Node

1. On the Nodes page, click Configure for the target node. The configuration drawer slides out from the right. Each rule displays the addresses on both sides with the host side on top and the agent side below.
2. You can change the node name and click Add rule to add multiple rules. Rule `id` values are generated automatically and must be unique; rule names can be left empty.
3. Fill in the fields according to the rule mode:
   - **Proxy (direct) (`proxy`)**: The agent listen address is required (`listen_addr`, default `127.0.0.1:8888`), and the target address must be left empty. The upstream proxy is optional.
   - **Local port forwarding (`local`)**: Fill in the host listen address and the VM target address.
   - **Remote port forwarding (`remote`)**: Fill in the agent listen address and the host target address.
4. Each rule can be temporarily disabled with the Enabled toggle or removed by clicking the delete icon. Saving zero rules is allowed.
5. Clicking Save pushes the configuration to the corresponding agent and writes it to its `config.toml`:
   - **Success**: The drawer closes automatically, and the configuration and Applied revision are refreshed.
   - **Failure** (field validation, agent apply failure, offline node, etc.): The drawer stays open and displays the error, and the runtime configuration is not updated.

### Enable Autostart for a Node

The Nodes page has an Autostart switch for each online node; it is off by default. Turning it on writes a per-user `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry named `hvproxy-agent` on the agent so `hvproxy-agent.exe` starts automatically at sign-in with the same arguments; turning it off removes the entry. The node's `config.toml` persists the `autostart` field (`false` by default). If changing autostart fails on the agent, the new rules are rolled back and the previous rules and autostart state remain in effect.

### View Status

- **Overview**: Real-time upload and download rates, a trend chart for the last 5 minutes, cumulative traffic, the number of active connections, and node status.
- **Tunnels**: Currently active tunnels (node, rule, mode, target, start time, duration, upload and download bytes), with filtering, search, and sorting.
- **Logs**: Aggregated logs from the host and all nodes, with filtering, search, pause auto-scroll, and clear view.

## Directory Structure

```
hvproxy/
├── Cargo.toml            # Rust workspace root manifest
├── crates/
│   ├── proto/            # Shared protocol: GUIDs, control frames, tunnel request headers, constants (hvproxy-proto)
│   ├── hvsock/           # Low-level AF_HYPERV wrapper and async adaptation (hvproxy-hvsock)
│   ├── host/             # Host core library (hvproxy-host, pure library)
│   ├── agent/            # VM-side binary hvproxy-agent
│   └── client/           # Desktop client hvproxy-client (Tauri 2), embedding the host
└── web/                  # Console frontend (Vite + React + TypeScript + ECharts)
assets/
└── screenshots/          # README screenshots
```

## Build

Dependencies:

- Rust stable (some dependencies pinned in `Cargo.lock` require `rust-version = 1.88`)
- Node.js 20+ and pnpm
- WebView2 Runtime to run `hvproxy-client` on Windows

```bash
# 1. Build the frontend to generate web/dist
pnpm --dir web install && pnpm --dir web build

# 2. Build the Rust workspace
cargo build --release --workspace
```

`hvproxy-client` embeds `web/dist` at compile time, so the frontend must be built before `cargo build -p hvproxy-client`. The resulting binaries are `target/release/hvproxy-client.exe` and `target/release/hvproxy-agent.exe`.

## Run the Host Client

```bash
hvproxy-client
```

`--config` defaults to `./data/host.json`, which is created automatically if it does not exist:

| Field | Default | Description |
| --- | --- | --- |
| `service_guid` | `8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30` | AF_HYPERV service GUID the host listens on |
| `connect_timeout_ms` | `10000` | Timeout for connecting to the target, in milliseconds |
| `default_upstream_proxy` | `null` | Default upstream HTTP proxy; `null` means direct connection |
| `log_filter` | `info` | Log filter level |
| `install_service_enabled` | `true` | Whether to start the installation distribution service with the client |
| `install_bind` | `0.0.0.0:18081` | Listen address of the installation distribution service |
| `install_token` | Generated automatically | Access token for the installation distribution service (32 hex characters, rotatable in the console) |

Node-level configuration consists of a name, an `autostart` flag (`false` by default), and a list of forwarding rules (`id`, `name`, `mode`, `listen_addr`, `target_addr`, `upstream_proxy`, `enabled`) and is **not stored on the host**. After you edit it in the console, it is pushed immediately to the online agent; the only persisted copy is the `config.toml` in the agent executable directory. When a node goes offline, it is removed from the list. Configurations cannot be saved for offline nodes.

- Each node can be configured with zero or more rules. Rule `id` values must be unique and match `[A-Za-z0-9._-]{1,64}`.
- `mode` is one of `proxy` (default), `local`, or `remote`.
- `local` and `remote` require `target_addr` (`host:port`; IPv4, `[IPv6]:port`, and domain names are supported) and must not set `upstream_proxy`.
- In `local` mode, `listen_addr` is bound by the host. It starts listening only when the node is online, the rule is enabled, and the configuration has been applied successfully.
- In `proxy` mode, `listen_addr` is required and `target_addr` must be empty.
- If applying a configuration fails, the previous configuration is kept and an error is returned; the host does not update its runtime configuration.

### Client Options

- `--config <path>`: Path to `host.json`; defaults to `./data/host.json`.
- `--print-only`: Print only the config path and window parameters; do not start the host or the window.
- `--data-dir <path>`: Custom WebView user data directory.
- `--window-size W,H`: Window size; accepts `W,H` or `WxH`; defaults to `1366,900`.

## Agent Installation Distribution Service

Enabled by default. It serves the installation page on `install_bind` (default `0.0.0.0:18081`):

- Accessing the installation page and downloading `install.ps1` or `agent.exe` both require install token verification (the token can be viewed and rotated on the Install page of the console). Without verification, only a token entry page is shown.
- The PowerShell command generated by the console downloads the files, verifies their SHA-256 checksums, installs them, and starts the agent. Autostart is off by default and can be enabled per node from the Nodes page.
- The default installation directory is `%ProgramFiles%\hvproxy` for administrators, or `%LOCALAPPDATA%\hvproxy` for regular users. It can be overridden with `HVPROXY_INSTALL_DIR`. `--agent-id` can be supplied through `HVPROXY_AGENT_ID`.
- The installation page shows the agent file size, SHA-256 checksum, and Service GUID, and generates the installation page URL and PowerShell command from the machine’s network adapter addresses.
- Sessions are valid for 12 hours and download tickets for 15 minutes. When the service restarts or the token is rotated, existing sessions and tickets are invalidated immediately.
- Traffic uses plain HTTP; use this service only on trusted internal networks.

## Run the Agent (Inside the VM)

```bash
hvproxy-agent [--service-guid <GUID>] [--vmid parent|loopback] [--agent-id <ID>]
```

- `--service-guid <GUID>`: AF_HYPERV service GUID of the host; defaults to `8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30`.
- `--vmid parent|loopback`: Target partition; defaults to `parent`. Use `loopback` for debugging on the same machine.
- `--agent-id <ID>`: Agent identifier matching `[A-Za-z0-9._-]{1,80}`; defaults to the local MachineGuid (falling back to the hostname if that fails).

On startup, the agent loads `config.toml` from its own directory (if present), connects to the host, completes the handshake, and reports its local configuration. It then accepts configurations pushed by the host and writes them back to `config.toml`, so they remain in effect after a restart.

## Forwarding and Proxy Usage

### Local Port Forwarding (`local`)

The host listens for TCP connections on `listen_addr`. Each connection is passed through the tunnel to the agent, which connects directly to `target_addr` inside the VM.

### Remote Port Forwarding (`remote`)

The agent listens for TCP connections on `listen_addr`. Each connection is passed through the tunnel to the host, which connects directly to `target_addr`.

### Proxy (Direct) (`proxy`, HTTP Forward Proxy)

The agent listens for HTTP proxy connections on `listen_addr` (default `127.0.0.1:8888`):

- **HTTPS requests**: Use the standard `CONNECT` method.
- **Plaintext HTTP requests**: The request line is rewritten to origin-form, and `Connection: close` is always added. Each request opens a new tunnel, and keep-alive reuse is not supported.
- The upstream proxy can be configured through `upstream_proxy` on a node or `default_upstream_proxy` on the host. Only `http://host:port` is supported.

## Testing

```bash
# Frontend type-check and build
pnpm --dir web build

# All unit and integration tests
cargo test --workspace

# Static analysis (zero warnings required)
cargo clippy --workspace --all-targets

# Real AF_HYPERV loopback tests (requires a Hyper-V environment)
cargo test -p hvproxy-hvsock -- --ignored
```

## Known Limitations and Security

- **Console is local-only**: It exists only in the native `hvproxy-client` window and does not listen on a Web TCP port.
- **Installation distribution service**: Plain HTTP only; use it only on trusted internal networks, and rotate the token promptly if it leaks. TLS and login rate limiting are not provided.
- **Upstream HTTP proxy restrictions**: Available only in `proxy` mode, and only `http://host:port` is supported. Authenticated upstream proxies and HTTPS/SOCKS upstream proxies are not supported.
- **Node configurations are not written to disk on the host**: After `hvproxy-client` restarts, restored display and status depend on agents reconnecting and reporting again.
- **No HTTP content inspection**: Tunnels carry raw TCP byte streams. Only plaintext HTTP request headers in `proxy` mode are rewritten to include `Connection: close`.
- **No connection reuse for plaintext HTTP**: Each plaintext HTTP request uses a new tunnel.

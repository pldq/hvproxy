# hvproxy

[English](README.md) | **简体中文**

基于 Windows Hyper-V Socket（AF_HYPERV）的端口转发与 HTTP 代理工具。

- **`hvproxy-client`**：宿主机桌面客户端（Tauri 2 + WebView2），内嵌宿主逻辑与安装分发服务。
- **`hvproxy-agent`**：VM 内客户端，主动通过 AF_HYPERV 连接宿主机。

宿主与 VM 之间只建立一条 Hyper-V Socket 连接，用 [yamux](https://github.com/libp2p/rust-yamux) 多路复用，承载配置控制流（下发节点配置、回传日志与统计）与 TCP 隧道数据流。

每个节点支持三种转发模式（默认 `proxy`）：

| 模式 | 方向 | 监听方 | 目标解析方 | 说明 |
| --- | --- | --- | --- | --- |
| `local` | 宿主机 → VM | 宿主机 | agent（VM 内） | 访问宿主机 `listen_addr`，经隧道由 agent 直连 `target_addr` |
| `remote` | VM → 宿主机 | agent | 宿主机 | 访问 agent `listen_addr`，经隧道由宿主机直连 `target_addr` |
| `proxy` | 按请求 | agent | 按 HTTP 请求目标 | HTTP 正向代理（`CONNECT` 与明文 HTTP） |

控制台内嵌在客户端窗口中，含概览、节点、连接、安装、日志五个页面，支持中英文切换与亮色/暗色/跟随系统主题。

## 界面展示

| 概览（浅色） | 概览（暗色） |
| --- | --- |
| ![概览（浅色主题）](assets/screenshots/overview-light.png) | ![概览（暗色主题）](assets/screenshots/overview-dark.png) |

| 节点列表 | 节点配置抽屉 |
| --- | --- |
| ![节点列表](assets/screenshots/nodes-light.png) | ![节点配置抽屉](assets/screenshots/node-drawer-light.png) |

| 活动隧道 | 日志 |
| --- | --- |
| ![活动隧道](assets/screenshots/tunnels-light.png) | ![日志](assets/screenshots/logs-light.png) |

![Agent 安装](assets/screenshots/install-light.png)

## 使用手册

### 启动宿主机客户端

1. 运行 `hvproxy-client.exe`（默认读取 `./data/host.json`，首次运行自动生成）。
2. 首次启动若非管理员，会弹出一次 UAC 提示用于注册 Hyper-V 服务；拒绝时日志页会出现 `hyper-v service ... is not registered` 警告，VM 内 agent 将无法连接。
3. 右上角可切换主题与语言。
4. 关闭窗口会隐藏到系统托盘继续运行；托盘菜单“显示主窗口”恢复，托盘菜单“退出”才真正停止宿主机并退出进程。

### 在 VM 中安装并启动 Agent

1. 在控制台“安装”页复制安装令牌（可点击“轮换令牌”，旧令牌立即失效）。
2. 任选一种安装方式：
   - **一键安装**：在 VM 内浏览器打开“安装页面地址”，输入令牌校验后下载 `install.ps1` 与 `agent.exe`；或在 VM 内以管理员身份运行“安装”页给出的 PowerShell 命令，自动下载、校验、安装并启动 agent（默认不开启开机自启）。
   - **手动运行**：将 `hvproxy-agent.exe` 拷贝进 VM 后直接执行。
3. agent 启动后自动连接宿主机，节点随即出现在“概览”和“节点”页；节点离线后会从运行态与列表中清理。

### 为节点配置转发规则

1. 在“节点”页点击目标节点的“配置”，抽屉从右侧滑出；每条规则按“主机侧在上、Agent 侧在下”展示两侧地址。
2. 可修改节点名称、点击“添加规则”配置多条规则；规则 `id` 自动生成且需唯一，名称可留空。
3. 按规则模式填写字段：
   - **代理直连（`proxy`）**：必填 Agent 监听地址（`listen_addr`，默认 `127.0.0.1:8888`），目标地址留空；上游代理可留空。
   - **本地转发（`local`）**：填写宿主机监听地址与虚拟机目标地址。
   - **远程转发（`remote`）**：填写 Agent 监听地址与宿主机目标地址。
4. 每条规则可用“启用”开关临时停用，或点击删除图标移除；允许保存零条规则。
5. 点击“保存”后配置会下发给对应 agent 并写入其 `config.toml`：
   - **成功**：抽屉自动关闭，配置与“已应用 revision”刷新。
   - **失败**（字段校验、agent 应用失败或节点离线等）：抽屉保持打开并显示错误，运行时配置不更新。

### 为节点开启开机自启

“节点”页为每个在线节点提供“开机自启”开关，默认关闭。开启后会在对应 agent 上写入当前用户的 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 项（值名 `hvproxy-agent`），使 `hvproxy-agent.exe` 在用户登录时以相同参数自动启动；关闭时删除该项。节点的 `config.toml` 持久化 `autostart` 字段（默认 `false`）。若 agent 上切换自启失败，则回滚新规则，旧规则与自启状态继续生效。

### 查看状态

- **概览**：实时上下行速率、最近 5 分钟趋势、累计流量、活跃连接数与节点状态。
- **连接**：当前活动隧道（节点、规则、模式、目标、开始时间、持续时长、上下行字节数），支持过滤、搜索与排序。
- **日志**：汇总宿主机与各节点日志，支持过滤、搜索、暂停自动滚动与清空视图。

## 目录结构

```
hvproxy/
├── Cargo.toml            # Rust workspace 根清单
├── crates/
│   ├── proto/            # 公共协议：GUID、控制帧、隧道请求头、常量（hvproxy-proto）
│   ├── hvsock/           # AF_HYPERV 底层封装与异步适配（hvproxy-hvsock）
│   ├── host/             # 宿主机核心库（hvproxy-host，纯库）
│   ├── agent/            # VM 内二进制 hvproxy-agent
│   └── client/           # 桌面客户端 hvproxy-client（Tauri 2），内嵌 host
└── web/                  # 控制台前端（Vite + React + TypeScript + ECharts）
assets/
└── screenshots/          # README 界面截图
```

## 构建

依赖：

- Rust stable（`Cargo.lock` 锁定的部分依赖要求 `rust-version = 1.88`）
- Node 20+ 与 pnpm
- Windows 上运行 `hvproxy-client` 需要 WebView2 Runtime

```bash
# 1. 构建前端，生成 web/dist
pnpm --dir web install && pnpm --dir web build

# 2. 构建 Rust 工作区
cargo build --release --workspace
```

`hvproxy-client` 编译期内嵌 `web/dist`，因此前端必须先于 `cargo build -p hvproxy-client` 构建。产物为 `target/release/hvproxy-client.exe` 与 `target/release/hvproxy-agent.exe`。

## 运行宿主机客户端

```bash
hvproxy-client
```

`--config` 默认为 `./data/host.json`，不存在时自动创建：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `service_guid` | `8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30` | 宿主机监听的 AF_HYPERV 服务 GUID |
| `connect_timeout_ms` | `10000` | 连接目标地址超时（毫秒） |
| `default_upstream_proxy` | `null` | 默认上游 HTTP 代理，`null` 表示直连 |
| `log_filter` | `info` | 日志过滤级别 |
| `install_service_enabled` | `true` | 是否随客户端启动安装分发服务 |
| `install_bind` | `0.0.0.0:18081` | 安装分发服务监听地址 |
| `install_token` | 自动生成 | 安装分发服务访问令牌（32 位十六进制，可在控制台轮换） |

节点级配置由名称、`autostart` 开关（默认 `false`）与转发规则列表（`id`、`name`、`mode`、`listen_addr`、`target_addr`、`upstream_proxy`、`enabled`）组成，**不保存在宿主机**：控制台编辑后即时下发给在线 agent，唯一持久化副本是 agent 可执行目录下的 `config.toml`；节点离线后从列表中清理，不支持为离线节点保存配置。

- 每个节点可配置零条或多条规则，`id` 需唯一且匹配 `[A-Za-z0-9._-]{1,64}`。
- `mode` 取 `proxy`（默认）、`local`、`remote`。
- `local` / `remote` 必须填写 `target_addr`（`host:port`，支持 IPv4、`[IPv6]:port` 与域名），且不能填写 `upstream_proxy`。
- `local` 模式下 `listen_addr` 由宿主机绑定，仅在节点在线、规则启用且应用成功后开始监听。
- `proxy` 模式必须填写 `listen_addr`，`target_addr` 必须为空。
- 配置应用失败时保持旧配置并返回错误，宿主机不更新运行时配置。

### 客户端参数

- `--config <path>`：`host.json` 路径，默认 `./data/host.json`。
- `--print-only`：只打印配置路径与窗口参数，不启动宿主机或窗口。
- `--data-dir <path>`：自定义 WebView 用户数据目录。
- `--window-size W,H`：窗口尺寸，支持 `W,H` 或 `WxH`，默认 `1366,900`。

## Agent 安装分发服务

默认启用，在 `install_bind`（默认 `0.0.0.0:18081`）提供安装页：

- 访问安装页及下载 `install.ps1`、`agent.exe` 均需安装令牌校验（控制台“安装”页可查看与轮换令牌）；未通过校验时只显示令牌输入页。
- 控制台给出的 PowerShell 命令完成下载、SHA-256 校验、安装并启动 agent；开机自启默认关闭，可在“节点”页按节点开启。
- 安装目录默认为管理员下的 `%ProgramFiles%\hvproxy` 或普通用户下的 `%LOCALAPPDATA%\hvproxy`，可用 `HVPROXY_INSTALL_DIR` 覆盖；`--agent-id` 可用 `HVPROXY_AGENT_ID` 传入。
- 安装页显示 Agent 文件大小、SHA-256 与 Service GUID，并可按本机网卡地址生成安装页面地址与 PowerShell 命令。
- 会话有效期 12 小时，下载票据有效期 15 分钟；服务重启或令牌轮换后旧会话与旧票据立即失效。
- 传输为纯 HTTP，仅限可信内网使用。

## 运行 agent（VM 内）

```bash
hvproxy-agent [--service-guid <GUID>] [--vmid parent|loopback] [--agent-id <ID>]
```

- `--service-guid <GUID>`：宿主机 AF_HYPERV 服务 GUID，缺省为 `8f3a6b52-9c1e-4f2d-b7a4-6d2e8c9f1a30`。
- `--vmid parent|loopback`：目标分区，默认 `parent`；`loopback` 用于同机调试。
- `--agent-id <ID>`：代理标识，匹配 `[A-Za-z0-9._-]{1,80}`；缺省使用本机 MachineGuid（失败则用主机名）。

启动后 agent 加载同目录下的 `config.toml`（如存在），连接宿主机完成握手并上报本地配置；之后接收宿主机下发的配置并写回 `config.toml`，重启后继续生效。

## 使用转发与代理

### 本地端口转发（`local`）

宿主机在 `listen_addr` 监听 TCP，连接经隧道交给 agent，由 agent 在 VM 内直连 `target_addr`。

### 远程端口转发（`remote`）

agent 在 `listen_addr` 监听 TCP，连接经隧道交给宿主机，由宿主机直连 `target_addr`。

### 代理直连（`proxy`，HTTP 正向代理）

agent 在 `listen_addr`（默认 `127.0.0.1:8888`）监听 HTTP 代理：

- **HTTPS 请求**：走标准 `CONNECT` 方法。
- **明文 HTTP 请求**：请求行改写为 origin-form，并强制添加 `Connection: close`，每个请求新开一条隧道，不支持 keep-alive 复用。
- 上游代理可在节点 `upstream_proxy` 或宿主机 `default_upstream_proxy` 配置，仅支持 `http://host:port`。

## 测试

```bash
# 前端类型检查并构建
pnpm --dir web build

# 全部单元与集成测试
cargo test --workspace

# 静态检查（要求零 warning）
cargo clippy --workspace --all-targets

# AF_HYPERV 真实 loopback 测试（需 Hyper-V 环境）
cargo test -p hvproxy-hvsock -- --ignored
```

## 已知限制与安全

- **控制台仅本机可用**：只存在于 `hvproxy-client` 原生窗口中，不监听 Web TCP 端口。
- **安装分发服务**：纯 HTTP，仅限可信内网使用，令牌泄露后及时轮换；不提供 TLS 与登录限速。
- **上游 HTTP 代理限制**：仅 `proxy` 模式使用，仅支持 `http://host:port`，不支持认证与 HTTPS/SOCKS 上游代理。
- **节点配置不落盘于宿主机**：重启 `hvproxy-client` 后依赖 agent 重连上报恢复展示与状态。
- **不做 HTTP 内容审查**：隧道承载原始 TCP 字节流，仅 `proxy` 模式的明文 HTTP 请求头会被改写为 `Connection: close`。
- **明文 HTTP 无连接复用**：每个明文 HTTP 请求对应一条新隧道。

# Hermes aTrust

Rust aTrust 协议核心及本地代理。面向上层的标准入口是 `hermes-core`，支持命令行配置 SOCKS5、HTTP、DNS 和可选 TUN，并通过 stdout JSONL 报告就绪地址与生命周期。支持原生 TCP 隧道、IPv4 L3、UDP 数据报、资源分流、远端 DNS、Fake IP，以及已认证会话的运行时接管。

完整参数、进程协议、退出码、会话管理及 Python 托管示例见 [上层对接文档](docs/core-integration.md)。`atrust-probe` 保留为登录和诊断工具。

新的桌面客户端位于 `apps/hermes-desktop`：使用 Tauri 2 + TypeScript，提供纯白大按钮界面、多网关配置、独立 WebView CAS/MFA 登录窗口、认证完成后自动保存会话和核心进程管理；Linux 可原生运行于 Wayland，无需 ChromeDriver。运行、验证与打包见 [Tauri 客户端说明](docs/tauri-desktop.md)。原有 Python/Tk 客户端保留在 `apps/hermes-client`，说明见 [旧版客户端文档](docs/desktop-client.md)。

## 构建与运行

```sh
cargo build --release --locked -p hermes-core -p atrust-probe
```

先通过现有登录流程保存会话，详见 [西电认证联调说明](docs/xidian-atrust-integration.md)。已有有效会话时：

```sh
./target/release/hermes-core --host atrust.xidian.edu.cn \
  --session-file ~/.hermes/xidian-session.json \
  --insecure-node-tls
```

默认监听 5 位高位端口 SOCKS5 `127.0.0.1:21080`、HTTP `127.0.0.1:21081`。SOCKS5 支持 CONNECT 和 UDP ASSOCIATE，HTTP 支持 CONNECT 及普通 HTTP 请求。默认仅放行服务端授权资源；启用 `--unmatched-direct` 时对非授权目标回退物理网络直连，启用 `--pac-bind 127.0.0.1:0` 时额外暴露动态 `/proxy.pac` 自动分流脚本。

`--insecure-node-tls` 仅用于西电数据节点的自签证书；网关控制面仍验证 TLS。其他部署按其证书情况选择是否启用。

可选参数：

- `--tun` / `--tun=false`：启用 / 关闭 TUN；默认关闭，开启后仍提供启用的本地代理。
- `--socks-bind 127.0.0.1:21080 --http-bind 127.0.0.1:21081`：设置代理监听；端口 `0` 自动分配，实际地址通过 `ready` 事件返回。
- `--pac-bind 127.0.0.1:0`：在本地回环地址提供动态 `/proxy.pac`，仅授权域名与 IP 段返回本地代理，其余返回 `DIRECT`。
- `--unmatched-direct`：对未命中授权资源且非 Fake IP 的 TCP 目标走底层网络直连（适合系统代理模式）。
- `--dns-bind 127.0.0.1:5353`：在同一端口提供 UDP/TCP DNS；域名资源可返回 Fake IP。
- `--remote-dns 202.117.112.3:53`：覆盖策略提供的 DNS。DNS 目标仍需服务端资源授权，TCP 回退也需对应的 TCP 授权。
- `--no-http`：只启动 SOCKS5。
- `--no-socks`：关闭 SOCKS5，可用于只提供 HTTP 或仅 TUN。
- `--stdin-control`：允许上层通过 stdin 的 shutdown 命令或 EOF 请求正常退出。
- `--bind-interface eth0`、`--bind-address 192.0.2.10`：显式指定底层出口；接口名和地址应替换为本机实际值。原生数据面接口绑定目前支持 Linux/Android；其他平台应提供自定义底层拨号器。
- `--proxy-auth`：从 `HERMES_PROXY_USERNAME`、`HERMES_PROXY_PASSWORD` 读取本地代理凭据。

新登录保存到同一个会话文件后，运行中的代理默认每 5 秒检查一次变更。它先用独立 Cookie jar 验证新会话和资源表，再替换运行时；验证失败保留原会话。`SIGINT`/`SIGTERM` 会关闭监听、活动代理连接和 L3 任务。

## TUN 模式

Linux 和 Windows 支持 IPv4 资源分流 TUN。使用 `--tun --dry-run` 预览路由，移除 `--dry-run` 后以管理员权限启用。首次建议用 `--include` 缩小目标，配合 `--run-seconds 60` 自动退出。Windows 需要把对应架构的官方 `wintun.dll` 放在程序同目录。

```sh
./target/release/hermes-core --host atrust.xidian.edu.cn \
  --session-file ~/.hermes/xidian-session.json --insecure-node-tls --tun --dry-run

sudo ./target/release/hermes-core --host atrust.xidian.edu.cn \
  --session-file /absolute/path/to/session.json --insecure-node-tls --tun
```

TUN 保留默认路由和系统 DNS，排除局域网、已有具体路由、管理/代理连接、底层节点和 Fake IP 池。Linux 存在额外策略路由时拒绝自动激活。正常退出和异常结束都有路由清理；VIP、资源或出口变化时撤回路由并退出。步骤、透明代理共存边界和原生测试见 [TUN 模式说明](docs/tun-mode.md)。

## 集成边界

- `atrust-client`：资源快照、节点健康、鉴权、TCP/L3、会话接管、事件和统计。
- `atrust-net`：统一 `NetworkStack`/`ProxyConnector`、UDP 数据报适配、DNS 和 Fake IP。
- `hermes-proxy`：本地 SOCKS5、HTTP、DNS 服务。
- `hermes-transport`：可注入 `UnderlayDialer`，以及明确的 HTTP/节点 TLS 策略。

代理模式的资源要求 TCP over L3 时，宿主需通过 `AtrustStack::with_l3_tcp` 提供 TCP/IP 网络栈；`hermes-core` 的代理端口及旧 `serve` 没有内置该栈，会明确拒绝此类连接。TUN 使用操作系统 TCP/IP 栈直接接入 L3。IPv4 分片被拒绝，内置 UDP 适配限制 payload 为 1372 字节。

会话文件接管不延长网关 SID 的寿命，不自动执行 MFA。已有 TCP 隧道由调用方持有；接管后新拨号使用新会话，旧 L3 会话及其数据报连接被关闭，数据报调用方需要重新拨号。

2026-11-04 真实浏览器会话测试通过代理与 TUN 基本收发、路由及清理验证，但真实 TUN 存在正文传输超时和周期资源刷新导致退出的问题，稳定性尚未通过；详见 [实测报告](docs/tun-live-validation-2026-11-04.md)。历史西电实验、当前限制和测试入口见 [运行时说明](docs/proxy-runtime.md)。

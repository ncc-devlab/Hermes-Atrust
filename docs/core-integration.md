# Hermes Core：命令行与上层对接协议

`hermes-core` 是面向桌面客户端、服务管理器和脚本的常驻代理进程。它复用项目的 aTrust 运行时，默认暴露 SOCKS5 和 HTTP 代理，可同时启用 IPv4 资源分流 TUN。`atrust-probe` 继续用于登录、协议实验和诊断。

这里的“通用核心”指统一的启动、监听和进程管理接口；当前上游协议仍为 aTrust，目的地仍受网关资源授权限制，不是任意目的地的直连代理。

## 构建与启动

```sh
cargo build --release --locked -p hermes-core
./target/release/hermes-core --help
./target/release/hermes-core --version

# 默认 SOCKS5 127.0.0.1:21080、HTTP 127.0.0.1:21081
./target/release/hermes-core \
  --host atrust.xidian.edu.cn \
  --session-file /absolute/path/to/session.json \
  --insecure-node-tls

# 显式设置监听地址及端口；关闭 TUN
./target/release/hermes-core \
  --host atrust.xidian.edu.cn --session-file /absolute/path/to/session.json \
  --tun=false --socks-bind 127.0.0.1:7890 --http-bind 127.0.0.1:7891 \
  --insecure-node-tls
```

以上示例沿用西电数据节点的自签证书配置；其他部署按证书实际情况选择 `--insecure-node-tls`。网关 TLS 默认验证，数据节点 TLS 开关与网关独立。

使用 `--socks-bind 127.0.0.1:0 --http-bind 127.0.0.1:0` 可让操作系统分配空闲端口。上层必须从 `ready.data.listeners` 读取实际地址。IPv6 监听使用 `[::1]:1080` 这样的格式；监听参数不接受主机名。

## TUN 与代理并行

```sh
# 在线读取资源并输出计划；不创建 TUN、数据节点会话或代理监听
./target/release/hermes-core \
  --host atrust.xidian.edu.cn --session-file /absolute/path/to/session.json \
  --insecure-node-tls --tun --dry-run

# Linux 管理员权限启动：默认仍提供 SOCKS5 和 HTTP
sudo ./target/release/hermes-core \
  --host atrust.xidian.edu.cn --session-file /absolute/path/to/session.json \
  --insecure-node-tls --tun --run-seconds 60

# 仅 TUN
sudo ./target/release/hermes-core \
  --host atrust.xidian.edu.cn --session-file /absolute/path/to/session.json \
  --insecure-node-tls --tun --no-socks --no-http
```

`--tun` 等同于 `--tun=true`，会实际安装路由，不需要旧诊断命令的 `--apply`。`--tun=false` 是默认值。首次可用 `--include 目标IPv4/32` 缩小到已授权目标。`--dry-run` 需要有效会话及本机路由查询工具，属于在线预览；离线配置检查使用 `--check`。

Linux 需要 `/dev/net/tun`、`ip`、`ss` 和 `CAP_NET_ADMIN`；Windows 需要管理员权限、PowerShell 5.1、NetTCPIP/DnsClient，以及程序同目录下对应架构的 `wintun.dll`。Windows 命令改用 `hermes-core.exe`，参数相同。自动路由后端只支持 Linux、Windows。

TUN 保留默认路由和系统 DNS，扣除本地网络、已有具体路由、管理连接、网关、所有准备阶段解析出的数据节点地址及 Fake IP 池。多个 IP 资源节点组时必须用 `--node-group` 选择 TUN 的组；显式代理仍按各资源所属组拨号，节点名使用启动时固定的地址，禁止引入未保护的新节点。Linux 非标准策略路由会阻止激活。完整路由限制见 [TUN 说明](tun-mode.md)。

## 参数

| 参数 | 默认值 / 语义 |
| --- | --- |
| `--host HOST` | 必填；aTrust 网关主机名或 IP，不带 scheme |
| `--port PORT` | 网关 HTTPS 端口，默认 `443` |
| `--session-file PATH` | 必填；现有 `StoredSession` JSON 文件，建议绝对路径 |
| `--tun[=true\|false]` | 默认 `false`；开启后同时运行 TUN 与启用的监听 |
| `--socks-bind IP:PORT` | `127.0.0.1:21080`，支持端口 `0` |
| `--http-bind IP:PORT` | `127.0.0.1:21081`，支持端口 `0` |
| `--no-socks` / `--no-http` | 关闭对应监听，不能同时显式设置该监听地址 |
| `--pac-bind IP:PORT` | 默认关闭；仅允许回环地址，提供实时 `/proxy.pac`，支持端口 `0` |
| `--unmatched-direct` | 默认关闭；非授权 TCP 目标（非 Fake IP）回退物理网络直连 |
| `--dns-bind IP:PORT` | 默认关闭；同一地址提供 UDP/TCP DNS，支持端口 `0` |
| `--remote-dns IPv4:PORT,...` | 默认采用网关策略 DNS；仍需资源授权 |
| `--proxy-auth` | 从环境读取 SOCKS5/HTTP 凭据；不作用于 DNS |
| `--bind-interface NAME` | 指定底层接口；原生数据面接口绑定支持 Linux/Android |
| `--bind-address IP` | 指定底层源地址 |
| `--insecure-tls` | 关闭网关证书验证，默认关闭此开关 |
| `--insecure-node-tls` | 关闭数据节点证书验证，默认关闭此开关 |
| `--session-poll-seconds N` | 默认 `5`；`0` 禁用会话文件轮询 |
| `--http-timeout-seconds N` | 单次网关请求超时，默认 `120`，最小 `1` |
| `--run-seconds N` | 从就绪开始计时，到期正常退出；默认持续运行 |
| `--stdin-control` | 启用标准输入控制；收到 shutdown 命令或 EOF 时退出 |
| `--check` | 只检查参数、本地会话格式/网关归属和凭据环境，不联网，不证明 SID 有效 |
| `--dry-run` | 仅 `--tun=true`；输出候选路由，不安装、不监听 |
| `--node-group ID` | TUN 节点组 |
| `--include CIDR,...` | TUN 资源范围的交集，不扩大授权 |
| `--exclude CIDR,...` | TUN 额外保护范围 |
| `--mtu N` | TUN MTU，默认 `1400`，范围 `576..1400` |
| `--l3-keepalive` | 代理模式下维持后台 441 IPTUN 会话以触发服务端会话与 VIP 续期 |
| `--keepalive-data-seconds N` | 后台 L3 保活发送最小授权 TCP SYN 探测包的间隔秒数，默认 `1800`（`0` 仅发心跳） |
| `--keepalive-target IPv4:PORT` | 可选；显式指定后台 L3 保活的已授权目标地址 |
| `--log-level FILTER` | 当未设置 `HERMES_LOG` 环境变量时的默认日志级别/过滤表达式（默认 `warn`；`pkexec` 提权场景建议显式传 `info`） |
| `--json-logs` | stderr 中 tracing 日志采用 JSON；TUN 组件仍可能写人类可读诊断 |
| `--log-file PATH` | 额外追加 tracing 日志，不是生命周期事件文件 |
| `--help` / `--version` | 输出帮助/版本并以 `0` 退出 |

未启用 TUN 时，必须至少启用一个 SOCKS5、HTTP 或 DNS 监听。不同启用的监听不能使用相同的非零地址；更复杂的通配地址/双栈冲突由操作系统在绑定时检查。任何监听绑定失败都会清理已创建监听，不发送 `ready`。

### 本地认证与日志环境

```sh
export HERMES_PROXY_USERNAME='local-user'
export HERMES_PROXY_PASSWORD='your-local-password'
export HERMES_LOG='warn'  # 可改 info、debug，或 tracing filter
./target/release/hermes-core --host gateway.example \
  --session-file /absolute/path/to/session.json --proxy-auth
```

用户名和密码各为 1–255 个 UTF-8 字节，不通过命令行传入。默认回环监听；监听局域网地址时，上层应按实际需要启用认证。SOCKS5 用户名密码和 HTTP Basic 不为客户端到本地核心这一段提供加密。DNS 监听没有认证。

## 上层进程协议 v1

推荐把核心作为子进程托管，通过标准 SOCKS5/HTTP 使用数据面，通过 stdout 读取生命周期。当前没有 REST 控制端口，也没有动态修改监听地址的接口；模式、端口、MTU 等改变后重启进程。

正常运行时 stdout **仅包含 UTF-8 JSON Lines**，每行一个对象并立即 flush。stderr 是诊断流，不能作为状态协议解析。上层必须持续消费两个输出流，避免管道满后阻塞核心。`--help`、`--version`、Clap 参数解析错误及内部 watchdog 不属于 JSONL 运行协议。

公共封套：

```json
{"version":1,"event":"ready","pid":12345,"data":{"mode":"proxy","listeners":{"socks5":"127.0.0.1:21080","http":"127.0.0.1:21081","dns":null},"pac_url":null,"tun":null,"proxy_auth":false}}
```

`version` 是事件协议版本，独立于二进制版本。`pid` 是核心进程 ID。消费者应忽略未知事件和字段，并校验支持的协议版本。

| 事件 | `data` 与上层处理 |
| --- | --- |
| `starting` | `mode: "proxy" \| "tun"`；开始在线初始化 |
| `progress` | `stage: "session" \| "resources" \| "listeners"`；正在验证会话、加载资源或绑定端口，仅供进度显示 |
| `config_valid` | `tun`、`session_verified_online: false`；`--check` 成功，随后退出 |
| `route_plan` | `plan`、`policy_routing`、`dry_run`；TUN 的候选计划，不能当作已安装状态 |
| `ready` | `mode`、`listeners`、`tun`、`proxy_auth`；所有启用监听绑定成功，TUN 模式还要求网卡和全部路由安装成功 |
| `authentication_required` | `action: "replace_session_file"` 或 `"login_and_restart"`；上层重新认证 |
| `session_reloaded` | 新会话及资源已验证并接管；代理模式下端口不变 |
| `session_reload_rejected` | `code: "invalid_session"`；保留原运行时，详细原因在 stderr |
| `restart_required` | `reason: "session_file_changed"`；TUN 检测到会话文件变化，清理后以非零状态退出 |
| `command_rejected` | `code: "unknown_command"`；标准输入收到无效/未知命令，进程继续运行 |
| `stopping` | 开始关闭监听；并行 TUN 若已结束，其路由可能已清理 |
| `error` | `code`、可选 `message`；`invalid_config`、`logger_failed` 或 `runtime_failed`。运行失败可带固定 `reason` 分类，见下文 |
| `stopped` | `exit_code: 0 \| 1`；运行流程和清理已结束，应继续等待进程实际退出 |

TUN 就绪时 `data.tun` 示例：

```json
{"name":"hermes-1234abcd","vip":"10.8.0.7","mtu":1400,"route_count":12,"node_group":"group-1"}
```

禁用监听的字段为 `null`。绑定通配地址时回报的是监听地址，上层连接时应选择本机可达的地址。`route_plan` 在获取 VIP 之前输出，实际安装时还会排除 VIP；以 `ready` 的 TUN 信息为准。

`error.reason` 是可选的固定类别：`authentication_required`、`gateway_timeout`、`gateway_connect_failed`、`gateway_http_error`、`invalid_gateway_response`、`listener_address_in_use`，或通用 `runtime_failed`。它不包含服务端消息、URL 或凭据。调用方应兼容缺失或未知的类别；不能依赖此分类代替进程退出码。连接失败后应保留错误原因，避免被紧接着的 `stopped` 或进程退出覆盖。

`ready` 证明初始化完成，不证明每个远端业务目标可达，也不保证之后会话持续有效。启动前的失败可能没有 `starting`；配置错误或强制终止可能没有 `stopped`。TUN 资源变化、VIP 变化、链路异常等由 TUN 监控撤路并最终报告 `error`；不能依赖一定先收到 `authentication_required` 或 `restart_required`。**操作系统进程退出状态始终是最终依据。**

### 停止与退出码

启用 `--stdin-control` 后，写入一行：

```json
{"command":"shutdown"}
```

随后等待 `stopped` 和进程退出。关闭 stdin 也会请求正常退出，因此父进程消失时可触发清理。控制行最大 4096 字节，超长输入或读失败会请求停止。不要启用该选项后将 stdin 连接到空输入或立即关闭，否则会马上停止。未启用时不读取 stdin。

Unix 支持 `SIGINT`、`SIGTERM`；Windows 控制台支持 Ctrl+C，GUI 宿主推荐标准输入命令。`--run-seconds` 从 `ready` 开始计时。初始化阶段的退出请求会被保留，但当前网络准备操作可能先完成或超时，因此宿主应为配置的请求超时和路由清理留出时间。强制杀进程会跳过正常事件和清理流程，TUN 的独立 watchdog 提供额外路由回收。

| 退出码 | 含义 |
| --- | --- |
| `0` | 正常停止、计时结束、检查/预览成功或帮助/版本输出 |
| `1` | 会话/网关/监听/TUN/输出或清理失败；TUN 会话变化要求重启也属于此类 |
| `2` | CLI 参数解析错误、参数组合错误或代理认证环境配置错误 |

TUN 内部 watchdog 使用同一二进制的隐藏子命令；部署时不要在运行期间移动/删除可执行文件。Windows 的 DLL 必须与该二进制位于同一目录。

### Python 托管示例

下面展示动态端口获取和跨平台退出，业务请求应在 `ready` 后进行。正式宿主还应设置启动总时限、持续读取事件，并在会话失效时进入登录流程。

```python
import json
import subprocess

process = subprocess.Popen(
    ["/path/to/hermes-core", "--host", "gateway.example",
     "--session-file", "/absolute/path/to/session.json",
     "--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0",
     "--stdin-control"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    text=True, encoding="utf-8",  # stderr 继承宿主，持续可写
)
try:
    for line in process.stdout:
        event = json.loads(line)
        if event["version"] != 1:
            raise RuntimeError("Unsupported core protocol")
        if event["event"] == "ready":
            ports = event["data"]["listeners"]
            print("SOCKS5:", ports["socks5"], "HTTP:", ports["http"])
            # 在这里通知业务层使用监听地址；示例随后演示关闭。
            process.stdin.write('{"command":"shutdown"}\n')
            process.stdin.flush()
        elif event["event"] == "authentication_required":
            print("需要重新登录")
    if process.wait() != 0:
        raise RuntimeError("Core exited with failure; inspect stderr")
finally:
    if process.poll() is None:
        process.stdin.close()  # EOF 请求停止
        # 等待期间继续 drain stdout，避免阻塞清理。
        for _ in process.stdout:
            pass
        process.wait()
```

## 登录、会话文件与热接管

登录由上层完成，核心不索取密码、不弹浏览器、不自动执行 MFA。当前会话格式沿用 `atrust_auth::StoredSession` version 1（向后兼容可选字段 `passport_token`、`passport_token_expires_unix_ms`、`client_platform`），包含网关归属、Cookie、SID、DeviceID、ConnectionID、SignKey 及可选的 30 天免密令牌；推荐使用该类型的 `capture` / `save` 或现有登录工具生成，不手工拼装。登录入口见 [西电联调说明](xidian-atrust-integration.md)。

当已保存的 `sid` 因无流量超时、达到在线时长上限（`onlineDuration` / 16h）或跨天停机而失效（`75500001` / `75500002`）时，若会话文件内含有有效的 `passport_token`，核心会在启动阶段及代理运行期自动通过 `passportTokenOnline` 静默换发新 `sid`、滚动刷新 30 天有效期并在代理模式下完成运行时无感热切换；仅当免密令牌不可用或亦已失效时才上报 `authentication_required`。

上层写入新会话时，用同目录临时文件及原子替换，保持当前用户可读的权限。Rust `StoredSession::save` 已实现 Unix 0600 和 Windows 当前用户受保护 ACL。

代理模式按文件内容指纹检测变化，不依赖修改时间或长度。发现新内容后，用独立 Cookie jar 验证 `authConfig`、`onlineInfo` 和资源，再切换运行时；失败保留原运行时。同一份被拒绝的内容不会每次轮询重试，上层应在修正/重新登录后再次写入。文件暂时不存在时保留原运行时。

接管不延长 SID 寿命，不保证旧连接延续。已有原生 TCP 隧道仍由原连接持有，新连接使用新会话；旧 L3/UDP 会关闭，业务应重新拨号。

TUN 模式不热接管：文件内容变化会触发撤路和非零退出，上层重新启动。`--session-poll-seconds 0` 关闭文件监视，但不会关闭核心自身的会话失效、资源和网络变化监控。

## 数据面与内嵌边界

- SOCKS5：CONNECT、UDP ASSOCIATE；不支持 BIND。域名请求建议保留域名交给核心，例如 curl 的 `socks5h://127.0.0.1:1080`。
- HTTP：CONNECT 隧道及普通 HTTP 代理请求；HTTPS 通过 CONNECT，不提供 TLS 中间人功能。
- DNS：仅 A 查询，其他类型返回 NODATA；可返回域名资源 Fake IP，不改系统 DNS，不实现 DoH/DoT。
- 未命中服务端资源的目的地被拒绝，不自动直连互联网。UDP payload 上限为 1372 字节；IPv4 分片被拒绝。
- TUN 仅 IPv4 IP 资源；纯域名资源继续使用显式代理。TUN 不劫持 DNS，默认路由保持原样。
- 代理端口没有内置用户态 TCP/IP 栈。要求 TCP over L3 的资源在代理入口会返回不支持；启用 TUN 后此限制仍存在，相关 IP 目标应通过操作系统 TUN 路径访问。

需要在 Rust 中直接集成时，持有 `atrust_client::AtrustClient`，使用 `atrust_net::AtrustStack` / `ProxyDialer` 和 `hermes_proxy::ProxyServer` / `DnsServer`。可通过 `AtrustStack::with_l3_tcp` 注入 L3 TCP 栈，通过 `UnderlayDialer` 接管底层拨号。`hermes_tun::run_with_ready` 提供安装完成回调，回调报错也会执行路由清理。具体接口以仓库 crate 为准；上层跨语言集成推荐使用本页的子进程协议。

## 验证与已知限制

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build -p hermes-core --locked
python3 scripts/test-core.py --binary target/debug/hermes-core

# 显式原生 TUN 测试，两个端点均在隔离 Linux 网络命名空间
sudo python3 scripts/tun-test-peer.py \
  --linux-client "$PWD/target/debug/hermes-core" --core-cli \
  --directory /tmp/hermes-core-tun-test
```

进程契约测试使用本机模拟 HTTPS 网关，无真实登录；覆盖动态端口、SOCKS5/HTTP/DNS、认证、端口冲突、会话更新/拒绝、stdin 命令/EOF、计时停止和 Unix SIGTERM。原生 TUN 测试覆盖就绪事件、代理监听共存、HTTP/UDP/ICMP 收发、正常/强制退出及路由恢复。

2026-11-04 本次验证：工作区 336 项测试通过、1 项真实网关测试保持忽略；6 项进程契约测试通过；新入口的 Linux 隔离 TUN 正常退出和强制退出用例通过；Linux 与 Windows 交叉目标的工作区 Clippy（`-D warnings`）通过。新入口本次未做 Windows 原生运行测试。

本次标准入口不改变已有 aTrust L3 传输实现。2026-11-04 的真实网关 TUN 测试曾出现正文超时和周期刷新撤路，不能把接口整理或模拟网关通过视为真实 TUN 稳定性验收；详见 [实测报告](tun-live-validation-2026-11-04.md)。

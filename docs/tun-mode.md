# IPv4 TUN 模式

Hermes 提供 Linux TUN 和 Windows Wintun 接入。系统 TCP/IP 栈生成的 IPv4 包经资源匹配、逐流鉴权后直接进入 aTrust L3；TCP、UDP、ICMP 使用同一路径，无需内置用户态 TCP/IP 栈。

面向上层的新入口使用 `hermes-core --tun`，同时支持 SOCKS5/HTTP 监听和 JSONL 就绪事件，见 [核心对接文档](core-integration.md)。以下 `atrust-probe tun` 示例保留用于诊断和离线资源预览；它的 `--apply` 在新入口中对应移除 `--dry-run`。

## 使用

先按现有登录流程保存有效会话。TUN 不自动登录或执行 MFA。

```sh
cargo build --release --locked

# 只读预览：不创建网卡、不连接数据节点、不安装路由
./target/release/atrust-probe --host atrust.xidian.edu.cn tun \
  --session-file ~/.hermes/xidian-session.json --insecure-node-tls

# 首次缩小到一个已授权目标，并在 60 秒后自动退出
sudo ./target/release/atrust-probe --host atrust.xidian.edu.cn tun \
  --session-file /absolute/path/to/session.json --insecure-node-tls \
  --include 202.117.115.138/32 --apply --run-seconds 60
```

目标只是历史资源示例，当前是否授权以当前资源表为准。`--insecure-node-tls` 只放宽数据节点证书，控制面默认验证证书。确认短时运行结果后，可去掉 `--include` 和 `--run-seconds`。`Ctrl+C` 退出；Linux 同时处理 `SIGTERM`。

Windows 使用管理员终端，把 [官方 Wintun](https://www.wintun.net/) 对应架构的 `wintun.dll` 放在程序同目录。程序使用该绝对路径加载 DLL。然后执行相同命令：

```powershell
.\atrust-probe.exe --host atrust.xidian.edu.cn tun --session-file C:\Users\you\.hermes\session.json --insecure-node-tls
.\atrust-probe.exe --host atrust.xidian.edu.cn tun --session-file C:\Users\you\.hermes\session.json --insecure-node-tls --include 202.117.115.138/32 --apply --run-seconds 60
```

Linux 需要 `/dev/net/tun`、iproute2 的 `ip`/`ss` 和 `CAP_NET_ADMIN`，通常通过 `sudo` 运行。Windows 需要 PowerShell 5.1、NetTCPIP/DnsClient 模块和管理员权限。自动路由后端当前只支持 Linux、Windows。

| 参数 | 行为 |
|---|---|
| `--resource-file body.json` | 用保存的 `clientResource` 预览；不与 `--apply` 或会话文件组合 |
| `--include CIDR[,CIDR]` | 与服务器资源取交集，只缩小范围 |
| `--exclude CIDR[,CIDR]` | 额外保护代理上游、管理地址或其他网络 |
| `--node-group ID` | 选择一个节点组；IP 资源跨多个组时必须指定 |
| `--mtu 576..1400` | 默认 1400；VIP 使用 Get-IP 返回值，配置为 `/32` |
| `--bind-address IP` | 指定底层连接源地址 |
| `--bind-interface NAME` | Linux 上指定底层接口；Windows 明确拒绝此选项 |
| `--run-seconds N` | 激活后限时运行，随后释放路由 |

## 路由与透明代理

程序保留默认路由、系统 DNS、系统 HTTP 代理、防火墙和其他 VPN 的规则。资源 IP 区间精确转换为 CIDR，扣除以下范围：

- 现有具体路由（前缀长于 `/1`），包括局域网、其他 VPN 和静态路由；
- 本机地址、下一跳、当前 DNS、已有 TCP 连接的 IPv4 对端、`SSH_CONNECTION` 两端；
- 网关、选定数据节点的全部已解析地址、本次 L3 VIP；
- `0.0.0.0/8`、回环、链路本地、多播/保留地址、`198.18.0.0/15` Fake IP 池；
- 用户通过 `--exclude` 指定的地址。

v2Ray/Clash 等工具的默认路由或两条 `/1` 路由可以继续承载其他流量。Hermes 只为剩余资源添加更具体的路由，不覆盖已有同前缀路由。被保护的目标保留原路径，即使它也在 aTrust 资源表中。

网关主机名在激活前解析并固定到 HTTP 客户端，保留原 Host 和 TLS 身份。TUN 控制面不使用环境 HTTP 代理。数据面只允许拨号到已排除的字面量节点地址；新主机名或端口不能绕过限制。绑定源地址本身不能绕过防火墙透明代理。

**Linux 存在额外策略路由时拒绝自动激活。** v2RayA TPROXY、sing-box 等可能通过独立表、mark 或 OUTPUT 链截获流量，普通路由的最长前缀不能证明其共存安全。本版不修改这些规则；可使用独立网络命名空间运行。只在代理中添加直连规则，也不会解除 Hermes 对额外策略路由的拒绝。

Windows 的 WFP/进程级捕获也可能先于普通路由生效，需要在对应代理中排除校园目标和 aTrust 底层连接。隔离测试的 `/1` 共存结果不能替代实际代理配置验证。自定义 Fake IP 池应额外加入 `--exclude`。

计划最多 4096 条路由；单个自动接管资源不宽于 `/8`，资源合计最多 `/5` 地址总量。相邻资源也不合并成宽于 `/8` 的路由，拒绝 `/0`、`/1` 等过宽接管。过宽资源可用 `--include` 缩小。路由只负责引流；端口、协议、appId 和节点组仍按当前资源表检查，未授权包丢弃。

## 故障与清理

启动顺序：准备资源/出口 → 连接 L3 获取 VIP → 创建独有网卡 → 启动独立 watchdog → 安装路由。网卡名为随机的 `hermes-xxxxxxxx`，不复用已有网卡。中途失败也清理本次已添加的路由。

watchdog 收到主进程 EOF，或超过 20 秒没有心跳时，按网卡名称、接口索引和路由标记清理。Linux 使用协议号 186、metric 42760；Windows 使用 ActiveStore、metric 42760。Windows 路由有效期 60 秒，存活时续租；即使两个进程同时被终止，也有到期兜底。不卸载共用的 Wintun 驱动。

每 5 秒检查外部路由/接口、本机地址和 DNS，以及会话和资源。L3 关闭、VIP 变化、会话失效/替换、资源或网络环境变化时撤回路由并退出；重新确认环境后预览并启动。不原地切换 VIP，也不自动重新接管新资源。内容未变的周期刷新不结束 TUN。

退出后目标恢复系统原路径；本版不提供 VPN 断线后的目标阻断。无需恢复整张路由表，也不应执行 `route -f` 或清空其他 VPN 规则。

当前支持 IP 资源和 IPv4。纯域名资源继续通过 SOCKS5/HTTP 代理；TUN 不劫持 DNS，不把一次动态解析结果永久安装为路由，不接管其他代理的 Fake IP。IPv4 分片拒绝，上行 MTU 上限 1400。真实服务端 MTU/下行分支兼容性仍需分别验收。

## 验证

2026-11-04 真实浏览器会话实测：Linux 隔离环境中的路由和基本收发通过，但出现正文传输超时，以及约 300 秒资源刷新后的撤路退出，**真实路径稳定性未通过**。受控对端吞吐不能替代真实网关验收；完整数据见 [实测报告](tun-live-validation-2026-11-04.md)。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings
```

原生脚本不进入默认 CI，需要显式执行。测试对端把原始包送入隔离 Linux 命名空间的真实 TCP/IP 栈，提供 TEST-NET-3 地址上的 HTTP、UDP echo、ICMP。宿主机路由、DNS 不变，不使用真实账户：

```sh
sudo python3 scripts/tun-test-peer.py \
  --linux-client "$PWD/target/debug/atrust-probe" \
  --directory /tmp/hermes-tun-linux-test
```

Linux 客户端也在独立命名空间，启用模拟透明代理的两条 `/1`，验证 HTTP 32 KiB 正文、UDP 1/512/1372 字节、ICMP、正常退出和 SIGKILL 清理，并比对路由基线。

Windows：启动只监听宿主机回环的对端，通过 SSH `-R` 把远端回环 18443/18444 转到本机同名端口。向测试目录复制程序、Wintun DLL、生成的**测试**会话和 PowerShell 脚本，再运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-tun-windows.ps1 -Directory C:\path\to\test
```

Windows 脚本检查收发、MTU 1400、局域网网关可达、正常/强制退出、路由和 DNS 基线。测试机使用用户提供的 `192.168.122.11`。这些属于受控协议对端验证，不代表真实西电网关或实际 v2Ray/WFP 配置的 TUN 验收。

2026-11-04 验证结果：Linux 的 `/1` 模拟代理路由共存、正常退出和 SIGKILL 用例通过；Windows 在 2049 条离散路由下通过上述收发、正常退出和强制结束用例，并恢复路由/DNS 基线。Windows VIP 配置先禁用独有 TUN 的 DAD，再确认地址为 Preferred，防止“网卡已创建但源地址仍 Tentative”的假就绪。Windows 的 5 项会话存储测试通过，覆盖 SID ACL 文件的保存及原子替换。全工作区 333 项测试通过、1 项真实网关测试保持忽略；Linux/Windows Clippy（`-D warnings`）及格式检查通过。保存的西电资源表只读预览生成 436 条候选路由，本机的额外策略路由按预期阻止自动激活。

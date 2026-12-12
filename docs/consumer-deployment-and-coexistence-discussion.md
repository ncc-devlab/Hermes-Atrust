# Hermes-Atrust 面向普通用户“点开即用”与多代理共存方案讨论

> 状态：讨论稿（2026-12-11）  
> 目标：评估将 Hermes-Atrust 打造成面向普通用户的“点开即用”桌面产品的可行性，明确**最小路由接管**、**与 Clash/sing-box 等代理（系统代理 / TUN）共存**，以及**暴露 SOCKS5 / HTTP 代理**的架构选型。  
> 参考对象：`Hermes-Atrust` 现状、`WireGuard / Tailscale` 共存机制、`zju-connect` 架构与实现。

---

## 1. 目标与核心约束

1. **普通用户点开即用**：安装后双击打开、弹窗完成 CAS/MFA 登录、点击连接即可访问校园网资源，尽量不要求用户懂路由表、终端命令或手动配代理。
2. **最小程度接管路由**：绝不接管全局默认路由，不破坏用户原有的上网路径、局域网访问或系统 DNS。
3. **不影响现有代理 / TUN**：无论用户是否使用 Clash / Mihomo / sing-box / v2Ray（系统代理模式或 TUN 模式），都能稳定共存。
4. **允许暴露 SOCKS5 和 HTTP 代理**：为浏览器插件、终端、开发工具或上游代理软件（作为出站节点）提供标准本地代理入口。

---

## 2. 现状与参考方案横向对比

| 维度 | Hermes-Atrust（现状） | zju-connect（参考） | WireGuard / Tailscale（参考） |
|---|---|---|---|
| **默认接入形态** | `hermes-desktop`（Tauri 2）+ `hermes-core` 显式代理（SOCKS5/HTTP），**无系统代理/PAC/TUN 开关** | CLI 核心默认显式代理（SOCKS5/HTTP/SS/DNS），由第三方 GUI 包装；支持 `dial-direct-proxy` 串联 | 系统级 TUN + 窄前缀路由 + Split DNS |
| **本地代理完整性** | 原生 TCP 隧道 + L3 UDP；**无内置用户态 TCP/IP 栈**，遇到强制 `TCP over L3` 资源会拒绝 | **内置 gVisor 用户态协议栈**，非 TUN 代理模式也可完整承接所有 L3 TCP/UDP 资源 | 不内置代理（Tailscale 可选 userspace-networking 暴露 SOCKS5/HTTP） |
| **未命中资源处理** | 本地代理直接拒绝未授权目标 | 支持直连，或通过 **`dial-direct-proxy` 转发给 Clash 等本地代理** | 不进入 TUN，走系统默认路由 |
| **TUN 路由策略** | **高度克制**：仅下发资源精确 CIDR，自动扣除局域网/已有具体路由/节点/Fake-IP，带 watchdog 清理；Linux 有额外策略路由即拒绝 | **较激进**：直接 `route add`，aTrust 下推荐开启 `dns-hijack` + `fake-ip`（`198.18.0.0/16`）；Linux 启用 `sing-tun` AutoRoute（table 1897） | 窄前缀（如 `100.64.0.0/10`）+ 独立路由表 + 高优先级 `ip rule` + Split DNS |
| **底层防环路** | 仅 Linux 支持 `--bind-interface`；Windows 仅支持 `--bind-address` | **三端接口绑定**：Linux `SO_BINDTODEVICE`、Windows `IP_UNICAST_IF`、macOS `IP_BOUND_IF`，支持自动探测物理网卡 | Linux `SO_MARK` + `ip rule`；Windows `IP_UNICAST_IF`；macOS `IP_BOUND_IF` |
| **TUN 域名资源处理** | TUN 不劫持 DNS，纯域名资源必须走 SOCKS5/HTTP 代理 | TUN 内置 `dns-hijack` + `fake-ip`，并用 gVisor `TCPListener` 将需走 TCP Tunnel 的流量从 TUN 切回原生 TCP 隧道 | 系统级 Split DNS（`systemd-resolved` / Windows NRPT / macOS `/etc/resolver`） |
| **与 Clash TUN + Fake-IP 共存** | 代理模式 0 冲突；TUN 模式在 Linux 遇策略路由拒绝启动，且真实链路稳定性未过关（并发超时 + 资源刷新误退出） | 代理模式 0 冲突（且支持 `dial-direct-proxy` 反向串联）；**TUN + Fake-IP 模式与 Clash Fake-IP 正面冲突** | 依赖 Clash 社区默认将 `100.64.0.0/10` 加入直连/排除，遇 Fake-IP 仍需配 `fake-ip-filter` |
| **平台覆盖（TUN）** | Linux / Windows（无 macOS） | Linux / Windows / macOS（含 Android） | 全平台 |

---

## 3. 核心技术难点剖析：为什么“只插路由表”不够？

很多用户希望像 Tailscale 一样“把校园网网段插进路由表就自动共存”，但在存在代理软件的宿主机上，路由表并不是最高优先级的流量裁决者：

### 3.1 当对方代理处于“系统代理模式”
- **流量路径**：浏览器 → `127.0.0.1:7890`（Clash）→ Clash 决定 `DIRECT` 或 `PROXY`。
- **难点**：
  1. 浏览器连接 `127.0.0.1` 是本地回环流量，**完全绕过本机路由表**。
  2. 只要 Clash 规则把校园网域名/IP 判为 `PROXY`，流量直接加密发往代理服务器，本机路由表永远看不到该目标。
  3. 即使 Clash 判为 `DIRECT`，内网专属域名若无法被 Clash 的上游 DNS 正确解析，连接依然会失败。

### 3.2 当对方代理处于“TUN 模式”
- **流量路径**：应用 → DNS 查询 → 策略路由 / WFP / 主路由表 → 进入某张 TUN 网卡。
- **难点**：
  1. **Fake-IP 截胡（最致命）**：Clash/sing-box TUN 默认劫持 DNS 并返回 `198.18.0.0/15` 假 IP。应用向假 IP 发包会直接进入 Clash TUN，**永远不会命中 Hermes 插入的校园网 IP 路由**。
  2. **Linux 策略路由（`ip rule`）碾压 `main` 表**：现代代理在 Linux 上使用高于 `main` 表优先级的 `ip rule` + 独立路由表（或 TPROXY），导致仅插 `main` 表的 `/32` 路由失效。
  3. **Windows WFP 劫持与底层环路**：部分代理通过 WFP 在传输层拦截连接；且若 Hermes 去往校园网关/数据节点的底层流量被 Clash 抓走，会出现嵌套代理延迟激增或路由死循环。
  4. **校园网包含公网 IP/域名**：不同于 Tailscale 的 `100.64.0.0/10` 私有段（已被代理社区默认绕过），高校 aTrust 资源包含大量公网 IP（如 `202.117.x.x`）和公网域名，其他代理不会自动放行。

---

## 4. 可借鉴的优秀设计（来自 zju-connect 与 Tailscale）

### 4.1 强烈建议借鉴
1. **默认“零权限代理模式” + 用户态协议栈兜底（借鉴 `zju-connect`）**
   - 保持默认不开 TUN，无需 root / UAC 提权即可点开即用。
   - 若后续遇到强制 `EnableTCPPrefL3` 的校园资源，可为 `AtrustStack::with_l3_tcp` 接入轻量用户态 TCP/IP 栈（Rust 生态可用 `smoltcp`），消除代理模式下的协议盲区。
2. **`dial-direct-proxy` 链式代理能力（借鉴 `zju-connect`）**
   - 允许 `hermes-core` 的本地代理对**未命中校园网资源**的流量不再一律拒绝，而是提供可配置策略：
     - `reject`（默认，适合作为 Clash 的下游出站，防误分流）；
     - `direct`（直连公网，适合直接作为系统代理/PAC 使用）；
     - `upstream-proxy`（转发给 `http://127.0.0.1:7890` 或 SOCKS5，适合反向串联 Clash）。
3. **三端底层接口绑定（借鉴 `zju-connect` `platformdialer` 与 Tailscale）**
   - 补齐 Windows（`IP_UNICAST_IF`）和 macOS（`IP_BOUND_IF`）的底层出口绑定，保证无论系统里有多少虚拟网卡，Hermes 到网关和数据节点的控制面/数据面流量都能稳定走物理出口。
4. **系统级 Split DNS（借鉴 Tailscale 与 `zju-connect` macOS resolver）**
   - 如果未来增强 TUN 模式，绝不照搬 `zju-connect` 全局改 DNS + 抢占 `198.18.0.0/16` Fake-IP 的激进做法，而是仅针对校园网域名后缀配置系统 Split DNS（Windows NRPT、macOS `/etc/resolver/`、Linux `systemd-resolved`）。

### 4.2 明确不建议照搬的设计
- **不要在 TUN 模式默认启用全局 `dns-hijack` + `198.18.0.0/16` Fake-IP**（`zju-connect` 的做法）：这会与 Clash/Mihomo/sing-box 的 Fake-IP 直接冲突，违背“最小接管路由、不影响其他代理”的核心目标。
- **不要放弃 Hermes 现有的精细路由排除与 watchdog 机制**：相比 `zju-connect` 简单的 `route add`，`crates/hermes-tun` 在安全性、防误伤已有连接和崩溃自清理上已经做得更扎实，应予保留。

---

## 5. 推荐的分层产品方案

面向不同用户群体，提供**一套核心（`hermes-core`）+ 三档接入模式**，默认零冲突、零权限：

### 模式 1：普通用户默认模式 —「本地代理 + 自动 PAC」（推荐默认）
- **适用人群**：没有使用其他代理软件、只想点开就能访问校园网的普通用户。
- **工作方式**：
  1. `hermes-desktop` 登录后启动 `hermes-core`，暴露本地 SOCKS5（如 `127.0.0.1:1080`）和 HTTP（如 `127.0.0.1:1081`）。
  2. `hermes-core` 根据服务端下发的 `clientResource` 实时提供一个本地 HTTP PAC 地址（如 `http://127.0.0.1:1082/proxy.pac`）：**仅校园网域名和 IP 段返回 `PROXY 127.0.0.1:1081`，其余全部 `DIRECT`**。
  3. 桌面端提供一键“自动配置系统代理（PAC）”开关，断开或退出时自动还原系统代理设置。
- **优点**：点开即用、无需管理员权限、不改路由表、不改 DNS、全平台（Windows/macOS/Linux）一致、只接管校园网 HTTP/HTTPS 流量。

### 模式 2：多代理共存模式 —「纯代理出站 / 链式代理」（推荐给 Clash 等用户）
- **适用人群**：同时使用 Clash / Mihomo / sing-box / v2Ray（无论系统代理还是 TUN 模式）的用户。
- **工作方式**：
  - **推荐方向（Clash 在前，Hermes 在后）**：关闭 Hermes 的系统 PAC 和 TUN，固定暴露 SOCKS5/HTTP 端口。桌面端新增**“导出/复制分流规则”**（甚至提供一个本地 rule-provider URL，实时吐出当前 `clientResource` 的域名与 IP CIDR 列表），用户在 Clash 中加一条规则将校园网流量转发到 `127.0.0.1:1080`。
  - **备选方向（Hermes 在前，Clash 在后，借鉴 `zju-connect`）**：开启 `hermes-core` 的未命中转发（`--fallback-proxy http://127.0.0.1:7890`），系统代理指向 Hermes，校园网走 aTrust，其他全部交给 Clash。
- **优点**：**100% 零路由冲突、零 Fake-IP 冲突、零 WFP/策略路由冲突**，且不需要任何管理员权限。

### 模式 3：高级/实验性模式 —「最小化分流 TUN」（按需开启）
- **适用人群**：需要非代理协议（ICMP/ping、SSH/数据库客户端、不支持代理的老旧桌面软件）且愿意授予管理员权限的用户。
- **前提条件（上线前必须修复）**：
  1. 修复 `docs/tun-live-validation-2026-11-04.md` 中记录的**资源刷新误退出 Bug**（比对策略变更时忽略未接管域名的 `resolved_ips` 变化）。
  2. 定位并修复真实链路下 **TUN 并发正文超时 / 丢包问题**（先补齐丢弃原因分类日志）。
  3. 补齐桌面端提权（Windows UAC + 内嵌 `wintun.dll`、Linux `pkexec`/polkit）和三端底层接口绑定。
  4. 明确 UI 提示共存边界：若本机同时开启了 Clash TUN + Fake-IP，提示用户在对方代理中放行校园网域名/IP 及网关节点，否则 TUN 无法截获被 Fake-IP 改写的域名流量。

---

## 6. 建议的演进路线（Milestone）

### Phase 1：快速达成“普通用户点开即用 + 完美共存”（低风险、全平台）
- [ ] **`hermes-core`**：增加本地动态 PAC 端点（基于当前 `ClientResources` 生成）及分流规则导出接口（Clash/Mihomo rule-provider 格式）。
- [ ] **`hermes-core`**：为本地代理增加可配置的未命中处理策略（`reject` / `direct` / `upstream-proxy`）。
- [ ] **`hermes-desktop`**：
  - 增加预设常用网关模板（减少首次配置门槛）；
  - 增加“系统 PAC 一键开关”（带异常退出还原）；
  - 增加“代理地址一键复制 / 导出 Clash 规则”面板；
  - 完成 Windows（WebView2 + NSIS）与 macOS（WKWebView + DMG）实机登录与打包验证。

### Phase 2：补齐代理模式短板与三端底层绑定
- [ ] **`hermes-transport`**：补齐 Windows（`IP_UNICAST_IF`）和 macOS（`IP_BOUND_IF`）的物理接口绑定，对齐 `zju-connect` 的 `platformdialer`。
- [ ] **`atrust-net`**：评估集成 `smoltcp` 作为 `AtrustStack::with_l3_tcp` 的默认用户态协议栈，使纯代理模式也能无痛支持 `EnableTCPPrefL3` 资源。

### Phase 3：打磨分流 TUN 至可交付状态（可选高级功能）
- [ ] **`crates/hermes-tun`**：修复域名 `resolved_ips` 变动触发 TUN 撤路退出的问题；增加包过滤丢弃原因指标，排查并解决真实链路正文超时。
- [ ] **`crates/hermes-tun`**：评估 Linux 独立路由表 + `SO_MARK` 策略路由，以及系统 Split DNS（NRPT / `/etc/resolver` / `systemd-resolved`），在**不引入全局 Fake-IP 冲突**的前提下提升 TUN 共存能力。
- [ ] **`apps/hermes-desktop`**：集成提权与实验性 TUN 开关，并在检测到冲突代理环境时给出清晰指引。

---

## 7. 已拍板架构决策与落地进展（2026-12-12 更新）

1. **对外界代理保持无知（Proxy-Agnostic）**：不做外部代理探测、不做 Fake-IP 迁就适配或复杂规则同步器，专注把 Hermes 自身的本地端口、系统 PAC 分流和最小化 TUN 路由做干净。
2. **默认 5 位高位端口**：`hermes-core` 与 `hermes-desktop` 默认监听改为 SOCKS5 `127.0.0.1:21080`、HTTP `127.0.0.1:21081`（位于 IANA 用户端口区且低于系统临时端口段，避免与 `1080` / `7890` 等常见工具冲突）。
3. **默认本地代理 + 显式三选一模式开关**：
   - **本地代理（默认）**：零权限、零系统改动，仅开放本地 SOCKS5/HTTP 端口；
   - **系统代理**：`hermes-core` 提供动态 `/proxy.pac`（`--pac-bind 127.0.0.1:0 --unmatched-direct`），`hermes-desktop` 自动设置用户级系统 PAC 并带原子备份与异常重启恢复；
   - **TUN 路由**：一键切换 `hermes-core --tun`（Linux 支持 `pkexec` 提权与无二次弹窗优雅撤路），同时保留本地代理端口。
4. **已完成的底层与阶段一落地项**：
   - [x] 修复 `crates/hermes-tun` 周期资源刷新（`resolved_ips` 变化）误退出问题（`5b5f326`）；
   - [x] 修复 `crates/hermes-tun` 控制面阻塞与出站乱序/64 包硬丢弃问题，改为收发控制三任务解耦 + 按流 FIFO 并发调度 + 入站分片放行 + `TCP_NODELAY` + 9 类丢包细分指标（`5b5f326`）；
   - [x] 落地 5 位默认端口（`21080`/`21081`）、`hermes-core` 动态 PAC 服务与 `--unmatched-direct`、`hermes-desktop` 跨平台系统 PAC 备份/自愈及三档模式显式切换 UI。
5. **后续演进项（Phase 2）**：
   - [ ] `hermes-transport`：补齐 Windows（`IP_UNICAST_IF`）与 macOS（`IP_BOUND_IF`）底层物理网卡绑定及默认物理出口探测；
   - [ ] `hermes-tun`：评估系统级校园域名后缀 Split DNS（NRPT / `/etc/resolver` / `systemd-resolved`）与 Linux 独立路由表策略路由兼容；
   - [ ] Windows / macOS 实机打包（NSIS / DMG）与真实校园链路复测。

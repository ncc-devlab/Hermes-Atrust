# Hermes Tauri 桌面客户端

`apps/hermes-desktop` 使用 Tauri 2、TypeScript 和 Vite。界面采用纯白底色、蓝色强调色和大按钮，支持多网关配置、CAS 登录域发现、独立 WebView 登录、SOCKS5/HTTP 代理和核心正常退出。使用系统窗口装饰，Linux 通过 GTK3 / WebKitGTK 原生运行于 Wayland，无需 Python、Chrome 或 ChromeDriver。

网络与代理由独立 `hermes-core` 子进程承担，继续采用 stdout JSONL / stdin shutdown 协议。桌面端对外界代理保持无知，默认监听 5 位高位端口（SOCKS5 `21080`、HTTP `21081`），并在连接卡片中提供显式的三档接入模式开关：

- **本地代理（默认）**：仅开放本地 SOCKS5 / HTTP 端口，不修改系统代理、路由或 DNS；
- **系统代理**：由 `hermes-core` 提供基于实时资源快照的动态 `/proxy.pac`（并开启非授权目标直连兜底），桌面端自动配置系统用户级 PAC，在断开、关窗或异常退出重启时自动还原；
- **TUN 路由**：启用 `hermes-core --tun` 最小化接管受权 IPv4 网段路由（同时开放本地代理端口）；Linux 未授予 `CAP_NET_ADMIN` 时自动通过 `pkexec` 请求系统授权，仍通过 stdin 正常停止与撤路。

## 开发与启动

需要 Rust、Node.js 22.12+ 和平台对应的 [Tauri 构建依赖](https://v2.tauri.app/start/prerequisites/)。Linux 需要 GTK3、WebKitGTK 4.1 的运行库与开发包。例如 Debian/Ubuntu：

```sh
sudo apt install build-essential libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev patchelf
```

在仓库根目录构建核心，再启动开发窗口：

```sh
cargo build --locked -p hermes-core
cd apps/hermes-desktop
npm ci
npm run desktop:dev
```

也可构建包含静态界面的调试二进制，不依赖开发服务器：

```sh
npm --prefix apps/hermes-desktop run build
cargo build --locked -p hermes-desktop -p hermes-core \
  --features hermes-desktop/custom-protocol
GDK_BACKEND=wayland ./target/debug/hermes-desktop
```

`GDK_BACKEND=wayland` 仅用于 Linux；其他平台直接运行对应二进制。核心默认从桌面程序所在目录查找。可用 `HERMES_CORE_BIN=/absolute/path/to/hermes-core` 指定其他核心，用 `HERMES_CONFIG_DIR=/path/to/test-config` 隔离测试配置。现有 CLI 工作区的构建命令应明确指定 `-p hermes-core -p atrust-probe`，无需安装桌面依赖；构建全部工作区时先构建前端资源。

## 登录与连接

1. 填写配置名称及 HTTPS 网关地址，点击“读取登录域”，选择 CAS 登录域；也可以直接输入登录域 ID。
2. 点击“网页登录”。在新增的应用窗口内完成账号、验证码和全部 MFA。认证页面保持原有行为，中间 CAS 跳转继续在 WebView 中执行。
3. 登录窗口内置双重凭证获取与 30 天免密令牌签发机制：
   - **主通道（WebView 门户响应直收）**：在所配置网关同源页面内接管门户激活协议（`/v1/detect`、`/v1/service/init`、`/v1/service/start`）及 `/passport/v1/public/ticketExchange` 响应，拿到一次性 `sidTicket` 后立即在独立客户端会话中调用 `sessionIdExchange` 换取正式 `sid`。
   - **兜底通道（原生 Cookie 收割）**：每 2 秒通过原生 WebView Cookie API 检查网关 Cookie（含 `HttpOnly`）并支持点击“立即检查”手动重试；当门户未触发激活协议或票据兑换未通过时自动接管。
   - 两条路径均必须通过 `authConfig`（已登录）和 `onlineInfo`（返回在线账号）双重确认，随后自动调用 `passportTokenExchange` 申请 30 天免密续期凭证，一并原子写入 `0600` 会话文件并关闭登录窗口。
4. 点击“连接”。界面依次显示会话验证（若原 `sid` 已过期且存有 30 天免密凭证，核心将自动通过 `passportTokenOnline` 静默换发新会话并滚动刷新有效期）、资源加载和端口启动进度；收到核心 `ready` 后显示已连接与实际监听地址，并在“连接日志”页实时展示桌面端、认证与核心诊断输出。端口冲突、网关超时和会话失效等失败原因会在核心退出后保留。端口设为 `0` 时使用操作系统分配的端口。
5. 点击“断开连接”或关闭客户端，发送 shutdown / stdin EOF，等待核心完成清理并真实退出。启动阶段也可以停止；网络初始化尚未返回时可能等待一次 30 秒请求超时。

关闭登录窗口、“取消”或 15 分钟超时都会取消当前登录；已有会话保留。出现 SID 或进入 portal 页面都不足以认定 MFA 完成；客户端要求 authConfig 和 onlineInfo 两项验证均成功。验证期间取消和关窗保持响应，迟到的网络结果不能覆盖原有会话或新的登录尝试。登录域发现会保留服务端类型，界面仅列出可用 CAS 域；其他登录方法暂未实现。

主窗口只加载本地资源（开发时为指定本地 Vite 地址）。远程登录窗口使用独立临时 WebView 会话，没有桌面控制权限；Cookie、SID 和身份信息不返回 TypeScript，也不写入公共状态。常见 `target=_blank` / `window.open` 的 HTTPS 跳转被导向当前登录窗口；依赖复杂 opener 通信的弹窗、设备认证、Passkey 或限制嵌入式浏览器的部署需另外验证。WebKitGTK、WebView2 和 WKWebView 的网页兼容性也需要分别实测。

默认验证网关及数据节点的证书。两个自签证书开关分别作用于两段 TLS。Linux 仅在所配置网关的 HTTPS origin 发生证书错误时，为该主机登记 WebKit 证书例外；例外局限于当前临时登录会话，其他主机的身份提供方仍验证证书。Windows / macOS 的登录窗口当前要求系统信任网关证书，不支持此例外。

## 配置和会话

沿用旧客户端的目录：Linux 为 `$XDG_CONFIG_HOME/hermes` / `~/.config/hermes`，Windows 为 `%LOCALAPPDATA%\Hermes`，macOS 为 `~/Library/Application Support/Hermes`。

`profiles.json` 保持原来的数组格式，不保存凭据。`sessions/` 文件名兼容旧客户端，按规范化后的主机、端口、登录域分区。载入时验证文件内的网关和登录域归属；新会话在线验证后使用现有 `StoredSession` 原子保存，Unix 文件模式为 0600，Windows 使用当前用户 ACL。错误或取消不会覆盖旧会话。损坏的配置文件会提示错误，不自动重置。

同一配置目录一次运行一个客户端；不要同时打开新旧界面修改配置或登录。界面运行期间锁定配置更改，停止连接或结束登录后再切换网关。

## 分发

在每个目标操作系统上运行：

```sh
cd apps/hermes-desktop
npm ci
npm run desktop:build
```

脚本先构建当前平台的 release 核心，再将其作为 Tauri sidecar 打包。Linux 生成 deb / rpm，Windows 生成 NSIS，macOS 生成 DMG，输出位于工作区 `target/release/bundle/`。主界面嵌入程序，接收方无需 Node.js 或 Rust；仍需要对应平台的 WebView 运行时。安装包没有代码签名和自动更新。

Linux 当前不默认生成 AppImage，避免部分打包工具强制设置 X11 后端。系统包依赖 WebKitGTK 4.1；不能仅凭开发环境启动成功就声称所有发行版、显卡和合成器均已兼容。

## 验证

```sh
npm --prefix apps/hermes-desktop run build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --locked -p hermes-desktop -p hermes-core \
  --features hermes-desktop/custom-protocol
python3 scripts/test-desktop.py --binary target/debug/hermes-desktop
```

`scripts/test-desktop.py` 在真实 Wayland 会话启动 WebKitWebDriver 和客户端，清除 `DISPLAY` 并强制 `GDK_BACKEND=wayland`。使用临时 HTTPS 网关、临时配置和模拟 CAS/MFA，不读取真实登录信息。覆盖纯白界面和多个窗口尺寸、登录域发现、远程窗口权限隔离、MFA 完成前拒绝保存、仅 authConfig 成功但 onlineInfo 未通过时拒绝保存、HttpOnly Cookie 自动提取、0600 会话保存、真实核心动态端口、正常停止，以及网络验证期间取消且迟到结果不覆盖旧会话。截图与原生运行日志默认位于 `/tmp/hermes-desktop-validation/`。

Rust 测试额外覆盖旧配置/会话文件名兼容、损坏配置保留、登录域归属、未知事件兼容、错误协议停止、启动期间停止，以及 stdout EOF 后等待进程实际退出。

2026-11-04 初版验证（本轮补测前）已在本机 KDE Wayland / GTK 3.24.52 / WebKitGTK 2.54.2 通过上述本地模拟登录与真实核心连接测试，包括关窗清理。完整 Rust 工作区测试 342 项通过、1 项忽略，Clippy 与旧客户端 11 项测试通过。Linux deb/rpm 已构建，检查了随包核心、图标和桌面入口，并直接使用 deb 解出的程序再次通过原生集成测试，尚未安装到系统。

真实网关自动完成检测、GNOME/其他合成器、中文输入法、多屏分数缩放、Windows/macOS 原生运行和安装包仍需分别验证；模拟测试本身不代表真实 CAS/MFA 或网络数据面已经通过。

2026-11-04 补充：已完成本机真实 Xidian CAS/MFA 会话验证，HTTP 与 SOCKS5 两条代理均取得完整校园 HTTPS 页面。本轮未复现先前“无法连接”的现象；自动完成机制通过本地模拟 MFA 的原生测试，真实登录的新自动完成流程仍需单独复验。详情见 [桌面联调记录](desktop-live-validation-2026-11-04.md)。

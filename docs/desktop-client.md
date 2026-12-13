# Hermes 桌面客户端

这是保留的 Python/Tk 客户端。新的 Tauri 2 + TypeScript 客户端支持独立 WebView 登录与原生 Wayland，见 [Tauri 客户端说明](tauri-desktop.md)。两者兼容相同的配置和会话文件。

`apps/hermes-client` 是 Python 3.10+ / Tk 8.6+ 桌面界面，使用同一份代码适配 Windows、Linux、macOS。它通过 stdout JSONL / stdin 管理原生 `hermes-core` 子进程，通过 `atrust-probe` 复用项目现有的 CAS/MFA 网页认证。没有本地 HTTP 控制端口，界面不接收密码。

## 启动

先构建当前操作系统的 Rust 二进制：

```sh
cargo build --release --locked -p hermes-core -p atrust-probe
python3 apps/hermes-client/main.py --bin-dir target/release
```

Windows 把 `python3` 换成 `py -3`。Tk 是 Python 的可选组件，可用 `python3 -m tkinter` 检查；Linux 通常需要发行版的 `python3-tk` 或 `python3-tkinter` 包。macOS 使用附带 Tk 的 Python 安装，Windows Python 安装时包含 Tcl/Tk。界面使用可缩放的系统字体、原生剪贴板和自适应布局，最小窗口为 640×630。

网页登录需要已安装的 Chrome / Chromium 和版本匹配、支持 WebDriver BiDi 的 ChromeDriver。把 ChromeDriver 放入 PATH，或启动时传入：

```sh
python3 apps/hermes-client/main.py --driver /absolute/path/to/chromedriver
```

## 使用

1. 新建配置，输入 HTTPS 网关地址（可带端口），按“读取登录域”。也可直接填写管理员提供的登录域 ID。
2. 选择登录域，按“网页登录”。在独立浏览器窗口完成账号、验证码及全部 MFA 步骤，然后关闭该登录窗口。客户端验证并保存会话后显示登录成功。
3. 按“连接”。只有收到核心 `ready` 事件后才显示已连接，并展示实际 SOCKS5 / HTTP 监听地址。端口 `0` 表示自动分配。
4. 在需要访问工作网络的应用中配置这些代理地址。客户端不修改系统代理、默认路由和 DNS。
5. 按“停止”或关闭客户端，通过 stdin 请求核心退出并等待清理。网络初始化期间关闭窗口也会等待核心完成退出，可能需要一次网关请求超时。

可同时保存多个网关配置；运行期间锁定配置修改，先停止再切换。网页登录当前适用于仓库已有的 **CAS 登录域**；非 CAS 登录方法仍会显示在发现列表中，但不能通过此按钮完成。没有自动填写账号密码或自动执行 MFA。会话失效后停止连接、重新网页登录再连接。各部署的 CAS 页面兼容性需要实际联调。

“允许网关自签证书”和“允许数据节点自签证书”分别控制两段 TLS，默认关闭。仅在部署确实使用相应自签证书时启用。

## 存储与进程

配置默认保存位置：

| 系统 | 目录 |
| --- | --- |
| Windows | `%LOCALAPPDATA%\Hermes` |
| Linux | `$XDG_CONFIG_HOME/hermes` 或 `~/.config/hermes` |
| macOS | `~/Library/Application Support/Hermes` |

可通过 `--config-dir PATH` 覆盖。`profiles.json` 只保存网关、域 ID、端口与证书开关；`sessions/` 按标准化后的主机、端口、登录域计算独立文件名，不会把同一网关不同登录域的会话混用。新会话先写入独立候选文件，经归属检查后原子替换旧会话，失败保留旧文件。会话文件沿用 Rust 存储器的 Unix 0600 / Windows 当前用户 ACL。每次登录使用临时浏览器配置，结束后关闭 WebDriver 会话并清理配置。

客户端持续消费核心 stdout，丢弃诊断 stderr，界面仅显示公共状态，既不输出 Cookie/SID，也不启用登录 trace。未知事件被忽略，不支持的协议版本触发正常停止。stdout EOF 后等待真实退出码，不把单个 `stopped` 事件作为进程退出依据。

## 三端分发

在每个目标系统上构建对应的 Rust 二进制，再执行：

```sh
python3 scripts/package-client.py
```

输出 `dist/hermes-client-<system>-<arch>.zip`，包含界面、两个原生二进制、启动脚本和文档。接收方仍需 Python/Tk、Chrome 和 ChromeDriver；这是便携目录包，尚未提供独立安装程序、代码签名或自动更新。Windows 用 `start.cmd`，macOS 用 `start.command`，Linux 用 `start.sh`。`--output` 可指定新目录，脚本拒绝覆盖已有包。

三端均使用显式代理模式。当前界面没有 TUN 开关；核心 TUN 仅支持 Linux、Windows，不能据此声称 macOS 支持 TUN。

## 验证

```sh
python3 -m unittest discover -s tests/client -v
python3 tests/client/smoke_gui.py
# Linux 无桌面时：xvfb-run -a python3 tests/client/smoke_gui.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/test-core.py --binary target/debug/hermes-core --probe-binary target/debug/atrust-probe
```

本次在 Linux 通过客户端 11 项测试、模拟网关 7 项契约测试、桌面窗口启动与布局检查、Rust 工作区测试及 Clippy；Windows 交叉目标的工作区 Clippy 也通过。覆盖配置、域/网关会话隔离、登录候选会话验证、动态端口和启动期间停止。Windows / macOS 尚未进行原生界面实测；真实 CAS/MFA 登录需要用户在对应部署上完成，本次没有代替用户登录，也未验证全部登录域。核心现有数据面限制见 [核心对接说明](core-integration.md)。

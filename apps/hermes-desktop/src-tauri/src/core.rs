//! Own the proxy process through the core's v1 JSONL and stdin contract.

use crate::{
    AppState, Listeners, ResourceEntry, TunStatus,
    model::{Profile, Result},
};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub fn binary() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("HERMES_CORE_BIN") {
        let path = PathBuf::from(path);
        if path.is_absolute() && path.is_file() {
            return Ok(path);
        }
        return Err("HERMES_CORE_BIN 必须指向核心的绝对路径".into());
    }
    let executable = std::env::current_exe().map_err(|_| "无法定位核心")?;
    let name = if cfg!(windows) {
        "hermes-core.exe"
    } else {
        "hermes-core"
    };
    let path = executable.parent().ok_or("无法定位核心目录")?.join(name);
    if path.is_file() {
        return Ok(path);
    }
    Err("找不到 hermes-core，请先构建核心或设置 HERMES_CORE_BIN".into())
}

pub fn start(state: &AppState, profile: Profile) -> Result<()> {
    start_with_binary(state, profile, binary()?)
}

#[cfg(target_os = "linux")]
fn linux_has_net_admin(binary: &Path) -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && rest.split_whitespace().nth(1) == Some("0")
            {
                return true;
            }
            if let Some(rest) = line.strip_prefix("CapEff:")
                && let Ok(mask) = u64::from_str_radix(rest.trim(), 16)
                && (mask & (1 << 12)) != 0
            {
                return true;
            }
        }
    }
    Command::new("getcap")
        .arg(binary)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| String::from_utf8_lossy(&out.stdout).contains("cap_net_admin"))
}

fn build_command(binary: &Path, args: &[String], enable_tun: bool) -> (Command, bool) {
    #[cfg(target_os = "linux")]
    if enable_tun
        && std::env::var_os("HERMES_NO_PKEXEC").is_none()
        && !linux_has_net_admin(binary)
        && Command::new("pkexec").arg("--version").output().is_ok()
    {
        let mut cmd = Command::new("pkexec");
        cmd.arg(binary).args(args);
        return (cmd, true);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = enable_tun;

    let mut cmd = Command::new(binary);
    cmd.args(args);
    (cmd, false)
}

#[derive(Clone, Copy)]
struct LaunchOptions {
    auto_proxy: bool,
    enable_tun: bool,
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn infer_stderr_level(line: &str) -> &'static str {
    let upper = line.to_ascii_uppercase();
    if upper.contains(" ERROR ") || upper.starts_with("ERROR") {
        "error"
    } else if upper.contains(" WARN ") || upper.starts_with("WARN") {
        "warn"
    } else {
        "info"
    }
}

/// Strips redundant RFC3339 timestamp + level prefixes emitted by `tracing`
/// (e.g. `2026-12-13T08:54:01.123456Z  INFO `) because the UI already renders
/// dedicated timestamp and level badges.
fn clean_tracing_line(line: &str) -> String {
    let bytes = line.as_bytes();
    if bytes.len() > 21
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && let Some((ts, rest)) = line.split_once(' ')
        && ts.ends_with('Z')
    {
        let rest = rest.trim_start();
        for prefix in ["ERROR ", "WARN ", "INFO ", "DEBUG ", "TRACE "] {
            if let Some(body) = rest.strip_prefix(prefix) {
                return body.trim_start().to_owned();
            }
        }
        return rest.to_owned();
    }
    line.to_owned()
}

fn start_with_binary(state: &AppState, profile: Profile, binary: PathBuf) -> Result<()> {
    profile.verify_session(&state.directory)?;
    let endpoint = profile.endpoint()?;
    let options = LaunchOptions {
        auto_proxy: profile.auto_proxy,
        enable_tun: profile.enable_tun,
    };
    let mut args = vec![
        "--host".into(),
        endpoint.host().to_owned(),
        "--port".into(),
        endpoint.port().to_string(),
        "--stdin-control".into(),
        "--session-file".into(),
        profile
            .session_path(&state.directory)?
            .to_string_lossy()
            .into_owned(),
        "--socks-bind".into(),
        format!("127.0.0.1:{}", profile.socks_port),
        "--http-bind".into(),
        format!("127.0.0.1:{}", profile.http_port),
        "--http-timeout-seconds".into(),
        "120".into(),
        "--log-level".into(),
        "info".into(),
    ];
    if options.auto_proxy {
        args.extend([
            "--pac-bind".into(),
            "127.0.0.1:0".into(),
            "--unmatched-direct".into(),
        ]);
    }
    if options.enable_tun {
        args.push("--tun".into());
    } else {
        args.push("--l3-keepalive".into());
    }
    if profile.insecure_tls {
        args.push("--insecure-tls".into());
    }
    if profile.insecure_node_tls {
        args.push("--insecure-node-tls".into());
    }
    let (mut command, used_pkexec) = build_command(&binary, &args, options.enable_tun);
    if std::env::var_os("HERMES_LOG").is_none() {
        command.env("HERMES_LOG", "info");
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "核心启动失败，请检查二进制和权限")?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    state.log(
        "info",
        "desktop",
        format!(
            "启动核心连接 {}（自动代理: {}，TUN: {}）",
            endpoint.host(),
            if options.auto_proxy { "开" } else { "关" },
            if options.enable_tun { "开" } else { "关" }
        ),
    );
    if used_pkexec {
        state.log("info", "desktop", "TUN 模式已请求 pkexec 管理员授权");
    }
    {
        let mut inner = state.inner.lock().unwrap();
        inner.core = child.stdin.take();
        inner.core_running = true;
        inner.core_error = false;
        inner.last_stats_at = None;
        inner.last_rx_bytes = 0;
        inner.last_tx_bytes = 0;
        inner.snapshot.phase = "starting";
        inner.snapshot.auto_proxy = options.auto_proxy;
        inner.snapshot.enable_tun = options.enable_tun;
        inner.snapshot.is_error = false;
        inner.snapshot.message = if used_pkexec {
            "请在系统授权窗口中确认管理员权限…".into()
        } else {
            "正在建立连接…".into()
        };
        inner.snapshot.listeners = Listeners::default();
        inner.snapshot.tun = None;
        inner.snapshot.connected_since_ms = None;
        inner.snapshot.rx_bps = 0;
        inner.snapshot.tx_bps = 0;
        inner.snapshot.rx_bytes = 0;
        inner.snapshot.tx_bytes = 0;
        inner.snapshot.resource_total = 0;
        inner.snapshot.resources.clear();
    }
    let stderr_state = state.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        loop {
            let mut bytes = Vec::new();
            let result = std::io::Read::take(&mut reader, 4096).read_until(b'\n', &mut bytes);
            match result {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let raw = String::from_utf8_lossy(&bytes);
                    let cleaned = strip_ansi(raw.trim());
                    if !cleaned.is_empty() {
                        let level = infer_stderr_level(&cleaned);
                        stderr_state.log(level, "core", clean_tracing_line(&cleaned));
                    }
                }
            }
        }
    });
    let state = state.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            // Bounded line reads; a broken core must not consume unbounded memory.
            let mut bytes = Vec::new();
            let result = std::io::Read::take(&mut reader, 524_289).read_until(b'\n', &mut bytes);
            match result {
                Ok(0) => break,
                Ok(_) if bytes.len() <= 524_288 => {
                    match serde_json::from_slice::<CoreEvent>(&bytes) {
                        Ok(event) if event.version == 1 => {
                            if let Err(reason) = apply_event(&state, options, event) {
                                state.log("error", "desktop", reason.clone());
                                {
                                    let mut inner = state.inner.lock().unwrap();
                                    inner.core_error = true;
                                    inner.snapshot.is_error = true;
                                    inner.snapshot.message = reason;
                                }
                                stop(&state);
                            }
                        }
                        _ => {
                            state.log("error", "desktop", "核心协议无效，正在停止连接");
                            stop(&state);
                            state.message("stopping", "核心协议无效，正在停止连接");
                        }
                    }
                }
                _ => {
                    state.log("error", "desktop", "核心输出异常，正在停止连接");
                    stop(&state);
                    state.message("stopping", "核心输出异常，正在停止连接");
                    break;
                }
            }
        }
        drop(reader);
        // stdout EOF is not proof of process exit. Always reap the real child.
        let status = child.wait().ok();
        let _ = crate::sysproxy::restore(&state.directory);
        let success = status.is_some_and(|s| s.success());
        let pkexec_cancelled = used_pkexec
            && status
                .and_then(|s| s.code())
                .is_some_and(|c| c == 126 || c == 127);
        let exit_log = if success {
            ("info", "核心进程已正常退出，连接已停止".to_owned())
        } else if pkexec_cancelled {
            (
                "warn",
                "管理员授权已取消或未通过，TUN 路由未启动".to_owned(),
            )
        } else {
            (
                "error",
                format!(
                    "核心进程异常退出（退出码: {}）",
                    status
                        .and_then(|s| s.code())
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "信号终止".into())
                ),
            )
        };
        let mut inner = state.inner.lock().unwrap();
        inner.core = None;
        inner.core_running = false;
        inner.last_stats_at = None;
        inner.last_rx_bytes = 0;
        inner.last_tx_bytes = 0;
        inner.snapshot.phase = "idle";
        inner.snapshot.listeners = Listeners::default();
        inner.snapshot.tun = None;
        inner.snapshot.connected_since_ms = None;
        inner.snapshot.rx_bps = 0;
        inner.snapshot.tx_bps = 0;
        inner.snapshot.rx_bytes = 0;
        inner.snapshot.tx_bytes = 0;
        inner.snapshot.resource_total = 0;
        inner.snapshot.resources.clear();
        if !inner.core_error {
            if success {
                inner.snapshot.message = "连接已停止".into();
                inner.snapshot.is_error = false;
            } else if pkexec_cancelled {
                inner.snapshot.message = "管理员授权已取消或未通过，TUN 路由未启动".into();
                inner.snapshot.is_error = true;
            } else {
                inner.snapshot.message = "核心已退出，请检查会话、网络和代理端口".into();
                inner.snapshot.is_error = true;
            }
        }
        drop(inner);
        state.log(exit_log.0, "desktop", exit_log.1);
    });
    Ok(())
}

pub fn stop(state: &AppState) {
    let had_core = {
        let mut inner = state.inner.lock().unwrap();
        if let Some(mut stdin) = inner.core.take() {
            inner.snapshot.phase = "stopping";
            if !inner.core_error {
                inner.snapshot.message = "正在关闭连接…".into();
            }
            let _ = stdin.write_all(b"{\"command\":\"shutdown\"}\n");
            let _ = stdin.flush();
            // Dropping stdin also requests cleanup if the command write failed.
            true
        } else {
            false
        }
    };
    if had_core {
        let _ = crate::sysproxy::restore(&state.directory);
    }
}

#[derive(Deserialize)]
struct CoreEvent {
    version: u32,
    event: String,
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Deserialize)]
struct CoreData {
    listeners: CoreListeners,
    #[serde(default)]
    pac_url: Option<String>,
    #[serde(default)]
    tun: Option<CoreTun>,
}

#[derive(Default, Deserialize)]
struct CoreListeners {
    socks5: Option<std::net::SocketAddr>,
    http: Option<std::net::SocketAddr>,
}

#[derive(Deserialize)]
struct CoreTun {
    name: String,
    vip: String,
    route_count: usize,
}

#[derive(Deserialize)]
struct CoreResources {
    #[serde(default)]
    total: usize,
    #[serde(default)]
    items: Vec<ResourceEntry>,
}

#[derive(Deserialize)]
struct CoreStats {
    #[serde(default)]
    tx_bytes: u64,
    #[serde(default)]
    rx_bytes: u64,
}

fn apply_event(state: &AppState, options: LaunchOptions, event: CoreEvent) -> Result<()> {
    if event.event == "ready" {
        if state.inner.lock().unwrap().snapshot.phase == "stopping" {
            return Ok(());
        }
        let data: CoreData =
            serde_json::from_value(event.data).map_err(|_| "核心就绪事件无效，正在停止连接")?;
        if options.auto_proxy {
            let pac_url = data
                .pac_url
                .as_deref()
                .ok_or("核心未返回 PAC 地址，正在停止连接")?;
            crate::sysproxy::apply(&state.directory, pac_url)?;
        }
        let mut inner = state.inner.lock().unwrap();
        if inner.snapshot.phase == "stopping" {
            drop(inner);
            let _ = crate::sysproxy::restore(&state.directory);
            return Ok(());
        }
        inner.snapshot.phase = "connected";
        inner.snapshot.auto_proxy = options.auto_proxy;
        inner.snapshot.enable_tun = options.enable_tun;
        inner.snapshot.connected_since_ms = Some(unix_now_ms());
        inner.last_stats_at = Some(Instant::now());
        inner.snapshot.message = match (options.auto_proxy, options.enable_tun) {
            (true, true) => "系统自动代理与 TUN 路由已同时就绪",
            (true, false) => "系统自动代理（PAC）已启用，受权资源自动分流",
            (false, true) => "TUN 分流路由已就绪，同时开放本地代理端口",
            (false, false) => "本地代理已就绪，可使用下方的本地代理端口",
        }
        .into();
        inner.snapshot.listeners = Listeners {
            socks5: data.listeners.socks5.map(|s| s.to_string()),
            http: data.listeners.http.map(|s| s.to_string()),
            pac_url: data.pac_url,
        };
        inner.snapshot.tun = data.tun.map(|t| TunStatus {
            name: t.name,
            vip: t.vip,
            route_count: t.route_count,
        });
        let summary = format!(
            "连接就绪（SOCKS5: {}，HTTP: {}{}）",
            inner.snapshot.listeners.socks5.as_deref().unwrap_or("无"),
            inner.snapshot.listeners.http.as_deref().unwrap_or("无"),
            inner
                .snapshot
                .tun
                .as_ref()
                .map(|t| format!("，TUN: {} / {} ({} 条路由)", t.name, t.vip, t.route_count))
                .unwrap_or_default()
        );
        drop(inner);
        state.log("info", "desktop", summary);
        return Ok(());
    }

    let mut log_item: Option<(&'static str, String)> = None;
    let mut inner = state.inner.lock().unwrap();
    match event.event.as_str() {
        "resources" => {
            if let Ok(payload) = serde_json::from_value::<CoreResources>(event.data) {
                let total = payload.total.max(payload.items.len());
                if total != inner.snapshot.resource_total {
                    log_item = Some(("info", format!("已同步 {total} 条网关授权资源")));
                }
                inner.snapshot.resource_total = total;
                inner.snapshot.resources = payload.items;
            }
        }
        "stats" => {
            if let Ok(payload) = serde_json::from_value::<CoreStats>(event.data) {
                let now = Instant::now();
                if let Some(prev_at) = inner.last_stats_at {
                    let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                    if elapsed > 0.05 {
                        let drx = payload.rx_bytes.saturating_sub(inner.last_rx_bytes);
                        let dtx = payload.tx_bytes.saturating_sub(inner.last_tx_bytes);
                        inner.snapshot.rx_bps = (drx as f64 / elapsed).round() as u64;
                        inner.snapshot.tx_bps = (dtx as f64 / elapsed).round() as u64;
                    }
                }
                inner.last_stats_at = Some(now);
                inner.last_rx_bytes = payload.rx_bytes;
                inner.last_tx_bytes = payload.tx_bytes;
                inner.snapshot.rx_bytes = payload.rx_bytes;
                inner.snapshot.tx_bytes = payload.tx_bytes;
            }
        }
        "progress" if inner.snapshot.phase == "starting" => {
            let msg = match event.data.get("stage").and_then(|value| value.as_str()) {
                Some("session") => "正在验证已保存的登录会话…",
                Some("resources") => "正在加载网关资源，请稍候…",
                Some("listeners") => "正在启动本地服务与网络配置…",
                _ => "正在建立连接…",
            };
            inner.snapshot.message = msg.into();
            log_item = Some(("info", msg.into()));
        }
        "authentication_required" => {
            return Err("会话已失效，请重新网页登录".into());
        }
        "error" => {
            inner.core_error = true;
            inner.snapshot.is_error = true;
            let msg = match event.data.get("reason").and_then(|value| value.as_str()) {
                Some("authentication_required") => "会话已失效或 MFA 未完成，请重新网页登录",
                Some("gateway_timeout") => "网关请求超时，请检查网络后重试",
                Some("gateway_connect_failed") => "无法连接网关，请检查网络、系统代理和证书信任",
                Some("gateway_http_error") => "网关返回 HTTP 错误，请检查网关地址与服务状态",
                Some("invalid_gateway_response") => "网关响应格式异常，请检查网关地址",
                Some("listener_address_in_use") => {
                    "本地代理端口已被占用，请修改端口或设为 0 自动分配"
                }
                Some("permission_denied") => {
                    "权限不足：TUN 模式需要管理员权限（Windows 请以管理员身份运行）"
                }
                Some("tun_policy_routing") => {
                    "检测到宿主机存在自定义策略路由，已拒绝自动启用 TUN，请改用代理模式"
                }
                Some("tun_wintun_missing") => "缺少 wintun.dll，请将其放置在程序同目录后重试",
                Some("tun_empty_routes") => {
                    "当前账号无可接管的 IPv4 路由资源，请改用本地代理或系统代理模式"
                }
                _ => "连接异常，请检查会话、网络及代理端口后重试",
            };
            inner.snapshot.message = msg.into();
            log_item = Some(("error", msg.into()));
        }
        "restart_required" => {
            if event.data.get("reason").and_then(|v| v.as_str()) == Some("session_renewed_restart")
            {
                return Err("TUN 会话已通过免密凭证自动续期，请点击重新连接生效".into());
            }
            return Err("连接已断开，请重新连接".into());
        }
        "session_reloaded" => {
            let msg = if event.data.get("source").and_then(|v| v.as_str()) == Some("passport_token")
            {
                "检测到原会话到期，已通过 30 天免密凭证自动续期并无感切换"
            } else {
                "已热加载更新后的网关登录会话"
            };
            log_item = Some(("info", msg.into()));
        }
        "route_plan" => {
            if let Some(count) = event
                .data
                .pointer("/plan/routes")
                .and_then(|v| v.as_array())
                .map(Vec::len)
            {
                log_item = Some((
                    "info",
                    format!("已生成 TUN 分流路由计划（共 {count} 条网段）"),
                ));
            }
        }
        "session_reload_rejected" => {
            inner.core_error = true;
            inner.snapshot.is_error = true;
            inner.snapshot.message = "新会话验证未通过，请重新网页登录".into();
            log_item = Some(("error", "新会话验证未通过，请重新网页登录".into()));
        }
        _ => {}
    }
    drop(inner);
    if let Some((level, msg)) = log_item {
        state.log(level, "desktop", msg);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use atrust_auth::{LoginMethod, SessionMaterial, StoredSession};
    use hermes_model::{DeviceId, SecretString};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex, atomic::AtomicBool};
    use std::time::{Duration, Instant};

    fn fixture(script: &str) -> (tempfile::TempDir, AppState, Profile, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile {
            address: "https://gateway.example".into(),
            domain: "cas".into(),
            auto_proxy: false,
            enable_tun: false,
            ..Profile::default()
        };
        let material = SessionMaterial::from_cookie_sid(
            &SecretString::new("fixture-sid").unwrap(),
            "sid",
            false,
            DeviceId::new("fixture-device").unwrap(),
            None,
            None,
        )
        .unwrap();
        let stored = StoredSession::capture(
            &profile.endpoint().unwrap(),
            LoginMethod::Cas,
            Some("cas".into()),
            &[],
            &material,
        );
        let session = profile.session_path(directory.path()).unwrap();
        std::fs::create_dir_all(session.parent().unwrap()).unwrap();
        stored.save(&session).unwrap();
        let binary = directory.path().join("fake-core");
        std::fs::write(&binary, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = Arc::new(crate::Shared {
            directory: directory.path().to_owned(),
            inner: Mutex::default(),
            gate: tokio::sync::Mutex::new(()),
            closing: AtomicBool::new(false),
            exit_ready: AtomicBool::new(false),
        });
        (directory, state, profile, binary)
    }

    fn wait(state: &AppState, done: impl Fn(&crate::Runtime) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if done(&state.inner.lock().unwrap()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "core state timed out: {:?}",
            state.inner.lock().unwrap().snapshot
        );
    }

    #[test]
    fn shutdown_during_startup_ignores_late_ready_and_reaps_after_stdout_eof() {
        let (_directory, state, profile, binary) = fixture(
            "sleep 0.1\nprintf '%s\\n' '{\"version\":1,\"event\":\"ready\",\"data\":{\"listeners\":{\"socks5\":\"127.0.0.1:43210\"}}}'\nread -r shutdown\n[ \"$shutdown\" = '{\"command\":\"shutdown\"}' ] || exit 8\nexec 1>&-\nsleep 0.2",
        );
        start_with_binary(&state, profile, binary).unwrap();
        stop(&state);
        std::thread::sleep(Duration::from_millis(180));
        {
            let inner = state.inner.lock().unwrap();
            assert!(
                inner.core_running,
                "stdout EOF must not be reported as process exit"
            );
            assert_eq!(inner.snapshot.phase, "stopping");
            assert!(inner.snapshot.listeners.socks5.is_none());
        }
        wait(&state, |inner| !inner.core_running);
        assert_eq!(state.inner.lock().unwrap().snapshot.message, "连接已停止");
    }

    #[test]
    fn unsupported_protocol_requests_graceful_shutdown() {
        let (_directory, state, profile, binary) = fixture(
            "printf '%s\\n' '{\"version\":2,\"event\":\"ready\"}'\nread -r shutdown\n[ \"$shutdown\" = '{\"command\":\"shutdown\"}' ] || exit 8",
        );
        start_with_binary(&state, profile, binary).unwrap();
        wait(&state, |inner| !inner.core_running);
        assert_eq!(state.inner.lock().unwrap().snapshot.message, "连接已停止");
    }

    #[test]
    fn unknown_events_are_ignored_without_parsing_their_payload() {
        let (_directory, state, _profile, _binary) = fixture("exit 0");
        let event: CoreEvent = serde_json::from_str(
            r#"{"version":1,"event":"future","data":{"listeners":["new-shape"]}}"#,
        )
        .unwrap();
        apply_event(
            &state,
            LaunchOptions {
                auto_proxy: false,
                enable_tun: false,
            },
            event,
        )
        .unwrap();
        assert_eq!(state.inner.lock().unwrap().snapshot.phase, "idle");
    }

    #[test]
    fn failure_reason_survives_process_exit_without_exposing_payload() {
        let (_directory, state, profile, binary) = fixture(
            "printf '%s\\n' '{\"version\":1,\"event\":\"error\",\"data\":{\"reason\":\"listener_address_in_use\",\"message\":\"secret\"}}'\nexit 1",
        );
        start_with_binary(&state, profile, binary).unwrap();
        wait(&state, |inner| !inner.core_running);
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.snapshot.phase, "idle");
        assert!(inner.snapshot.message.contains("端口已被占用"));
        assert!(!inner.snapshot.message.contains("secret"));
    }

    #[test]
    fn stored_session_cannot_cross_login_domains() {
        let (_directory, state, mut profile, binary) = fixture("exit 9");
        // Even when copied into the expected filename, the embedded domain must match.
        let old = profile.session_path(&state.directory).unwrap();
        profile.domain = "other".into();
        std::fs::copy(old, profile.session_path(&state.directory).unwrap()).unwrap();
        assert!(start_with_binary(&state, profile, binary).is_err());
        assert!(!state.inner.lock().unwrap().core_running);
    }

    #[test]
    fn authentication_required_stops_core_and_preserves_error_message() {
        let (_directory, state, profile, binary) = fixture(
            "printf '%s\\n' '{\"version\":1,\"event\":\"ready\",\"data\":{\"listeners\":{\"socks5\":\"127.0.0.1:43210\"}}}'\nprintf '%s\\n' '{\"version\":1,\"event\":\"authentication_required\",\"data\":{\"action\":\"replace_session_file\"}}'\nread -r shutdown\n[ \"$shutdown\" = '{\"command\":\"shutdown\"}' ] || exit 8",
        );
        start_with_binary(&state, profile, binary).unwrap();
        wait(&state, |inner| !inner.core_running);
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.snapshot.phase, "idle");
        assert!(inner.snapshot.is_error);
        assert!(inner.snapshot.message.contains("会话已失效"));
        assert!(inner.snapshot.listeners.socks5.is_none());
    }

    #[test]
    fn default_profile_enables_auto_proxy_and_five_digit_ports() {
        let profile = Profile::default();
        assert!(profile.auto_proxy);
        assert!(!profile.enable_tun);
        assert_eq!(profile.socks_port, 21080);
        assert_eq!(profile.http_port, 21081);
    }

    #[test]
    fn legacy_mode_migrates_to_independent_flags() {
        let local: Profile = serde_json::from_str(r#"{"mode":"local_proxy"}"#).unwrap();
        assert!(!local.auto_proxy && !local.enable_tun);
        let sys: Profile = serde_json::from_str(r#"{"mode":"system_proxy"}"#).unwrap();
        assert!(sys.auto_proxy && !sys.enable_tun);
        let tun: Profile = serde_json::from_str(r#"{"mode":"tun"}"#).unwrap();
        assert!(!tun.auto_proxy && tun.enable_tun);
        let both: Profile =
            serde_json::from_str(r#"{"auto_proxy":true,"enable_tun":true}"#).unwrap();
        assert!(both.auto_proxy && both.enable_tun);
    }

    #[test]
    fn resources_and_stats_events_update_snapshot() {
        let (_directory, state, _profile, _binary) = fixture("exit 0");
        let opts = LaunchOptions {
            auto_proxy: false,
            enable_tun: false,
        };
        let res_event: CoreEvent = serde_json::from_str(
            r#"{"version":1,"event":"resources","data":{"total":1,"items":[{"kind":"domain","target":"*.xidian.edu.cn","ports":"*","protocol":"tcp","app_id":"a1","tcp_prefers_l3":false}]}}"#,
        )
        .unwrap();
        apply_event(&state, opts, res_event).unwrap();
        let stats_event: CoreEvent = serde_json::from_str(
            r#"{"version":1,"event":"stats","data":{"tx_bytes":1024,"rx_bytes":4096}}"#,
        )
        .unwrap();
        apply_event(&state, opts, stats_event).unwrap();
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.snapshot.resource_total, 1);
        assert_eq!(inner.snapshot.resources.len(), 1);
        assert_eq!(inner.snapshot.resources[0].target, "*.xidian.edu.cn");
        assert_eq!(inner.snapshot.tx_bytes, 1024);
        assert_eq!(inner.snapshot.rx_bytes, 4096);
    }

    #[test]
    fn core_stderr_and_lifecycle_logs_are_captured_with_ansi_stripped() {
        let (_directory, state, profile, binary) = fixture(
            "printf '\\033[33mWARN\\033[0m tunnel retry\\n' >&2\nprintf 'ERROR dial failed\\n' >&2\nexit 0",
        );
        start_with_binary(&state, profile, binary).unwrap();
        wait(&state, |inner| {
            !inner.core_running
                && inner
                    .logs
                    .iter()
                    .any(|entry| entry.source == "core" && entry.message.contains("dial failed"))
        });
        let inner = state.inner.lock().unwrap();
        assert!(
            inner.logs.iter().any(|e| e.source == "core"
                && e.level == "warn"
                && e.message == "WARN tunnel retry")
        );
        assert!(
            inner.logs.iter().any(|e| e.source == "core"
                && e.level == "error"
                && e.message == "ERROR dial failed")
        );
        assert!(inner.logs.iter().any(|e| e.source == "desktop"));
    }

    #[test]
    fn cleans_tracing_timestamp_prefix_and_records_silent_session_reload() {
        assert_eq!(
            clean_tracing_line("2026-12-13T08:54:01.123456Z  INFO hermes_core: 核心已就绪"),
            "hermes_core: 核心已就绪"
        );
        assert_eq!(clean_tracing_line("WARN tunnel retry"), "WARN tunnel retry");

        let (_directory, state, _profile, _binary) = fixture("exit 0");
        let reloaded: CoreEvent = serde_json::from_str(
            r#"{"version":1,"event":"session_reloaded","data":{"source":"passport_token"}}"#,
        )
        .unwrap();
        apply_event(
            &state,
            LaunchOptions {
                auto_proxy: false,
                enable_tun: false,
            },
            reloaded,
        )
        .unwrap();
        let inner = state.inner.lock().unwrap();
        assert!(
            inner
                .logs
                .iter()
                .any(|e| e.message.contains("30 天免密凭证自动续期"))
        );
    }
}

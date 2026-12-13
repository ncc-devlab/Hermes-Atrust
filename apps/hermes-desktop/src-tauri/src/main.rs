#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auth;
mod core;
mod model;
mod sysproxy;

use model::{Profile, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tauri::{Manager, State, WebviewWindow};

const MAX_LOG_ENTRIES: usize = 500;
const REPO_URL: &str = "https://github.com/ncc-devlab/Hermes-Atrust";

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub level: &'static str,
    pub source: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppInfo {
    pub version: &'static str,
    pub repo_url: &'static str,
    pub license: &'static str,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Listeners {
    pub socks5: Option<String>,
    pub http: Option<String>,
    pub pac_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TunStatus {
    pub name: String,
    pub vip: String,
    pub route_count: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ResourceEntry {
    pub kind: String,
    pub target: String,
    pub ports: String,
    pub protocol: String,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub tcp_prefers_l3: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    phase: &'static str,
    auto_proxy: bool,
    enable_tun: bool,
    message: String,
    is_error: bool,
    listeners: Listeners,
    tun: Option<TunStatus>,
    login_open: bool,
    connected_since_ms: Option<u64>,
    rx_bps: u64,
    tx_bps: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    resource_total: usize,
    resources: Vec<ResourceEntry>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            phase: "idle",
            auto_proxy: true,
            enable_tun: false,
            message: "选择网关，登录后即可连接".into(),
            is_error: false,
            listeners: Listeners::default(),
            tun: None,
            login_open: false,
            connected_since_ms: None,
            rx_bps: 0,
            tx_bps: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            resource_total: 0,
            resources: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Runtime {
    snapshot: Snapshot,
    login: Option<auth::PendingLogin>,
    core: Option<std::process::ChildStdin>,
    core_running: bool,
    core_error: bool,
    last_stats_at: Option<Instant>,
    last_rx_bytes: u64,
    last_tx_bytes: u64,
    logs: VecDeque<LogEntry>,
    next_log_id: u64,
}

#[derive(Debug)]
pub struct Shared {
    directory: PathBuf,
    inner: Mutex<Runtime>,
    gate: tokio::sync::Mutex<()>,
    closing: AtomicBool,
    exit_ready: AtomicBool,
}

type AppState = Arc<Shared>;

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Shared {
    fn ensure_idle(&self) -> Result<()> {
        let inner = self.inner.lock().unwrap();
        if self.closing.load(Ordering::SeqCst) || inner.core_running || inner.login.is_some() {
            return Err("请先停止连接或结束登录".into());
        }
        Ok(())
    }

    fn message(&self, phase: &'static str, message: &str) {
        let mut inner = self.inner.lock().unwrap();
        inner.snapshot.phase = phase;
        inner.snapshot.message = message.into();
        inner.snapshot.is_error = false;
    }

    pub fn log(&self, level: &'static str, source: &'static str, message: impl Into<String>) {
        let text = message.into();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.next_log_id += 1;
        let id = inner.next_log_id;
        inner.logs.push_back(LogEntry {
            id,
            timestamp_ms: unix_now_ms(),
            level,
            source,
            message: trimmed.to_owned(),
        });
        while inner.logs.len() > MAX_LOG_ENTRIES {
            inner.logs.pop_front();
        }
    }
}

fn main_only(window: &WebviewWindow) -> Result<()> {
    if window.label() != "main" {
        return Err("此窗口无权控制客户端".into());
    }
    Ok(())
}

#[tauri::command]
fn status(window: WebviewWindow, state: State<'_, AppState>) -> Result<Snapshot> {
    main_only(&window)?;
    Ok(state.inner.lock().unwrap().snapshot.clone())
}

#[tauri::command]
fn get_logs(
    window: WebviewWindow,
    state: State<'_, AppState>,
    since_id: Option<u64>,
) -> Result<Vec<LogEntry>> {
    main_only(&window)?;
    let requested = since_id.unwrap_or(0);
    let inner = state.inner.lock().unwrap();
    let since = if requested > inner.next_log_id {
        0
    } else {
        requested
    };
    Ok(inner
        .logs
        .iter()
        .filter(|entry| entry.id > since)
        .cloned()
        .collect())
}

#[tauri::command]
fn clear_logs(window: WebviewWindow, state: State<'_, AppState>) -> Result<()> {
    main_only(&window)?;
    state.inner.lock().unwrap().logs.clear();
    Ok(())
}

#[tauri::command]
fn app_info(window: WebviewWindow) -> Result<AppInfo> {
    main_only(&window)?;
    Ok(AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        repo_url: REPO_URL,
        license: "MIT",
    })
}

#[tauri::command]
fn open_repo_url(window: WebviewWindow) -> Result<()> {
    main_only(&window)?;
    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("xdg-open").arg(REPO_URL).spawn();
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(REPO_URL).spawn();
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("cmd")
        .args(["/C", "start", "", REPO_URL])
        .spawn();
    status.map_err(|_| "无法调用系统浏览器，请点击复制链接后手动打开")?;
    Ok(())
}

#[tauri::command]
fn load_profiles(window: WebviewWindow, state: State<'_, AppState>) -> Result<Vec<Profile>> {
    main_only(&window)?;
    model::read_profiles(&state.directory)
}

#[tauri::command]
async fn save_profiles(
    window: WebviewWindow,
    state: State<'_, AppState>,
    profiles: Vec<Profile>,
) -> Result<()> {
    main_only(&window)?;
    let _guard = state.gate.lock().await;
    state.ensure_idle()?;
    model::write_profiles(&state.directory, &profiles)
}

#[tauri::command]
async fn discover(
    window: WebviewWindow,
    state: State<'_, AppState>,
    profile: Profile,
) -> Result<Vec<auth::Method>> {
    main_only(&window)?;
    let _guard = state.gate.lock().await;
    state.ensure_idle()?;
    state.log(
        "info",
        "auth",
        format!("正在读取网关登录域：{}", profile.address.trim()),
    );
    state.message("discovering", "正在读取网关登录方式…");
    let result = auth::discover(&profile).await;
    match &result {
        Ok(methods) => state.log(
            "info",
            "auth",
            format!("已发现 {} 个登录方式", methods.len()),
        ),
        Err(err) => state.log("error", "auth", format!("读取登录域失败：{err}")),
    }
    state.message(
        "idle",
        if result.is_ok() {
            "请选择 CAS 登录域，然后打开网页登录"
        } else {
            "无法读取登录方式，请检查网关和证书设置"
        },
    );
    result
}

#[tauri::command]
async fn start_login(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    profile: Profile,
) -> Result<()> {
    main_only(&window)?;
    let _guard = state.gate.lock().await;
    state.ensure_idle()?;
    state.log(
        "info",
        "auth",
        format!("打开网页登录窗口（{}）", profile.address.trim()),
    );
    let result = auth::start(&app, &state, profile).await;
    if let Err(message) = &result {
        state.log("error", "auth", format!("启动网页登录失败：{message}"));
        state.message("idle", message);
    }
    result
}

#[tauri::command]
async fn finish_login(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    main_only(&window)?;
    let result = auth::finish(&app, &state).await;
    match &result {
        Ok(()) => state.log("info", "auth", "网页登录会话验证完成"),
        Err(err) => state.log("warn", "auth", format!("会话检查未完成：{err}")),
    }
    result
}

#[tauri::command]
async fn cancel_login(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    main_only(&window)?;
    let _guard = state.gate.lock().await;
    auth::cancel(&app, &state);
    state.log("info", "auth", "已取消网页登录");
    Ok(())
}

#[tauri::command]
async fn start_core(
    window: WebviewWindow,
    state: State<'_, AppState>,
    profile: Profile,
) -> Result<()> {
    main_only(&window)?;
    let _guard = state.gate.lock().await;
    state.ensure_idle()?;
    core::start(&state, profile)
}

#[tauri::command]
fn stop_core(window: WebviewWindow, state: State<'_, AppState>) -> Result<()> {
    main_only(&window)?;
    state.log("info", "desktop", "收到断开连接请求");
    core::stop(&state);
    Ok(())
}

fn main() {
    let directory = model::data_directory().expect("user configuration directory");
    sysproxy::recover_stale(&directory);
    let state = Arc::new(Shared {
        directory,
        inner: Mutex::default(),
        gate: tokio::sync::Mutex::new(()),
        closing: AtomicBool::new(false),
        exit_ready: AtomicBool::new(false),
    });
    state.log(
        "info",
        "desktop",
        format!("Hermes 桌面客户端 v{} 已启动", env!("CARGO_PKG_VERSION")),
    );
    let app = tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            load_profiles,
            save_profiles,
            discover,
            start_login,
            finish_login,
            cancel_login,
            start_core,
            stop_core,
            status,
            get_logs,
            clear_logs,
            app_info,
            open_repo_url
        ])
        .setup(|app| {
            let config = app
                .config()
                .app
                .windows
                .iter()
                .find(|w| w.label == "main")
                .unwrap();
            tauri::WebviewWindowBuilder::from_config(app, config)?
                .on_navigation(|url| {
                    // The control UI always stays on bundled assets (or the exact dev server).
                    url.scheme() == "tauri"
                        || (url.scheme() == "http" && url.host_str() == Some("tauri.localhost"))
                        || (cfg!(debug_assertions)
                            && url.origin().ascii_serialization() == "http://127.0.0.1:1420")
                })
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("start Hermes desktop");
    app.run(|app, event| {
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            let state = app.state::<AppState>();
            if state.exit_ready.load(Ordering::SeqCst) {
                return;
            }
            api.prevent_exit();
            if state.closing.swap(true, Ordering::SeqCst) {
                return;
            }
            let shared = state.inner().clone();
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _guard = shared.gate.lock().await;
                auth::cancel(&handle, &shared);
                core::stop(&shared);
                while shared.inner.lock().unwrap().core_running {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                shared.exit_ready.store(true, Ordering::SeqCst);
                handle.exit(0);
            });
        }
    });
}

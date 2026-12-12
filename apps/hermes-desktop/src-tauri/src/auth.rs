//! Native WebView login; gateway credentials never cross the UI IPC boundary.

use crate::{
    AppState,
    model::{Profile, Result},
};
use atrust_auth::{
    AuthClient, AuthConfigOptions, AuthError, LoginMethod, LoginState, SessionMaterial,
    StoredSession, extract_sid_from_cookies,
};
use hermes_model::DeviceId;
use hermes_transport::{
    GatewayCookie, HttpTransport, HttpTransportError, ReqwestTransport, ReqwestTransportConfig,
    TlsPolicy,
};
use serde::Serialize;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder, webview::NewWindowResponse};

#[derive(Clone, Debug)]
pub struct PendingLogin {
    profile: Profile,
    label: String,
    verifying: Arc<AtomicBool>,
}

#[derive(Debug, Serialize)]
pub struct Method {
    login_domain: String,
    auth_type: String,
    auth_name: String,
}

fn client(profile: &Profile) -> Result<(Arc<ReqwestTransport>, AuthClient)> {
    let config = ReqwestTransportConfig {
        timeout: Duration::from_secs(30),
        tls_policy: if profile.insecure_tls {
            TlsPolicy::DangerousAcceptInvalidCertificates
        } else {
            TlsPolicy::Verify
        },
        ..ReqwestTransportConfig::default()
    };
    let transport = Arc::new(ReqwestTransport::new(&config).map_err(|_| "无法初始化网关连接")?);
    let client = AuthClient::new(profile.endpoint()?, transport.clone());
    Ok((transport, client))
}

pub async fn discover(profile: &Profile) -> Result<Vec<Method>> {
    let (_, client) = client(profile)?;
    let config = client
        .auth_config(AuthConfigOptions::default())
        .await
        .map_err(|error| gateway_error("读取登录域", &error))?;
    Ok(config
        .methods
        .into_iter()
        .map(|method| Method {
            login_domain: method.login_domain,
            auth_type: method.auth_type,
            auth_name: method.auth_name,
        })
        .collect())
}

pub async fn start(app: &tauri::AppHandle, state: &AppState, profile: Profile) -> Result<()> {
    profile.validate()?;
    #[cfg(not(target_os = "linux"))]
    if profile.insecure_tls {
        return Err("此平台的登录窗口使用系统证书信任，请先安装网关证书再登录".into());
    }
    state.message("login_preparing", "正在准备网页登录…");
    let (_, client) = client(&profile)?;
    let config = client
        .auth_config(AuthConfigOptions {
            modified: false,
            need_ticket: true,
        })
        .await
        .map_err(|error| gateway_error("准备登录", &error))?;
    let challenge = client
        .prepare_cas(&config, profile.domain.trim())
        .map_err(|_| "此登录域不支持 CAS 网页登录，请重新读取并选择 CAS 登录域")?;
    let label = format!("login-{:016x}", rand::random::<u64>());
    let handle = app.clone();
    let popup_label = label.clone();
    let window = WebviewWindowBuilder::new(
        app,
        &label,
        WebviewUrl::External("about:blank".parse().unwrap()),
    )
    .title("Hermes · 请完成登录及全部 MFA 验证")
    .inner_size(1000.0, 760.0)
    .min_inner_size(480.0, 480.0)
    .decorations(true)
    .incognito(true)
    .on_navigation(|url| url.scheme() == "https" || url.as_str() == "about:blank")
    .on_new_window(move |url, _| {
        // Keep common target=_blank redirects in the same isolated login view.
        if url.scheme() == "https" {
            if let Some(window) = handle.get_webview_window(&popup_label) {
                let _ = window.navigate(url);
            }
        }
        NewWindowResponse::Deny
    })
    .on_download(|_, _| false)
    .build()
    .map_err(|_| "无法打开登录窗口，请检查系统 WebView 组件")?;
    #[cfg(target_os = "linux")]
    if profile.insecure_tls {
        let origin = profile.origin()?;
        window
            .with_webview(move |webview| {
                use webkit2gtk::{WebContextExt, WebViewExt};
                webview.inner().connect_load_failed_with_tls_errors(
                    move |view, uri, certificate, _| {
                        let allowed =
                            url::Url::parse(uri).is_ok_and(|url| url.origin() == origin.origin());
                        if allowed {
                            if let Some(context) = view.context() {
                                context.allow_tls_certificate_for_host(
                                    certificate,
                                    origin.host_str().unwrap(),
                                );
                                view.load_uri(uri);
                                return true;
                            }
                        }
                        false
                    },
                );
            })
            .map_err(|_| "无法配置网关证书例外")?;
    }
    {
        let mut inner = state.inner.lock().unwrap();
        inner.login = Some(PendingLogin {
            profile,
            label: label.clone(),
            verifying: Arc::new(AtomicBool::new(false)),
        });
        inner.snapshot.phase = "login";
        inner.snapshot.login_open = true;
        inner.snapshot.message = "请在登录窗口完成账号及 MFA 验证，成功后将自动保存会话".into();
    }
    let shared = state.clone();
    let handle = app.clone();
    let event_label = label.clone();
    window.on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            let shared = shared.clone();
            let handle = handle.clone();
            let label = event_label.clone();
            tauri::async_runtime::spawn(async move {
                let _guard = shared.gate.lock().await;
                if is_current(&shared, &label) {
                    cancel(&handle, &shared);
                }
            });
        }
    });
    if window.navigate(challenge.login_url).is_err() {
        cancel(app, state);
        return Err("无法载入登录页面，请重试".into());
    }
    let shared = state.clone();
    let handle = app.clone();
    let watch_label = label.clone();
    tauri::async_runtime::spawn(async move {
        while is_current(&shared, &watch_label) {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !is_current(&shared, &watch_label) {
                break;
            }
            // Read the native cookie jar, including HttpOnly. A SID alone is not
            // completion: both authConfig and onlineInfo must confirm the session.
            if let Err(message) = try_finish(&handle, &shared, true).await {
                let mut inner = shared.inner.lock().unwrap();
                if inner
                    .login
                    .as_ref()
                    .is_some_and(|login| login.label == watch_label)
                    && inner.snapshot.phase == "login"
                {
                    inner.snapshot.message = format!("{message}；将继续自动检查");
                }
            }
        }
    });
    let shared = state.clone();
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(900)).await;
        let _guard = shared.gate.lock().await;
        if is_current(&shared, &label) {
            cancel(&handle, &shared);
            shared.message("idle", "登录已超时，请重新打开网页登录");
        }
    });
    Ok(())
}

fn is_current(state: &AppState, label: &str) -> bool {
    state
        .inner
        .lock()
        .unwrap()
        .login
        .as_ref()
        .is_some_and(|login| login.label == label)
}

pub async fn finish(app: &tauri::AppHandle, state: &AppState) -> Result<()> {
    let label = state
        .inner
        .lock()
        .unwrap()
        .login
        .as_ref()
        .map(|login| login.label.clone());
    let result = try_finish(app, state, false).await;
    if let Err(message) = &result {
        let mut inner = state.inner.lock().unwrap();
        if inner.login.as_ref().map(|login| &login.label) == label.as_ref() && label.is_some() {
            inner.snapshot.phase = "login";
            inner.snapshot.message = message.clone();
        }
    }
    result
}

struct VerificationGuard(Arc<AtomicBool>);

impl Drop for VerificationGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

async fn try_finish(app: &tauri::AppHandle, state: &AppState, automatic: bool) -> Result<()> {
    let pending = state
        .inner
        .lock()
        .unwrap()
        .login
        .clone()
        .ok_or("请先打开网页登录")?;
    if pending.verifying.swap(true, Ordering::SeqCst) {
        return Err("正在检查登录状态，请稍候".into());
    }
    let _verification = VerificationGuard(pending.verifying.clone());
    let window = app
        .get_webview_window(&pending.label)
        .ok_or("登录窗口已关闭，请重新登录")?;
    if !automatic {
        let mut inner = state.inner.lock().unwrap();
        if inner
            .login
            .as_ref()
            .is_none_or(|login| login.label != pending.label)
        {
            return Err("登录已取消，未保存会话".into());
        }
        inner.snapshot.phase = "login_verifying";
        inner.snapshot.message = "正在验证网关会话…".into();
    }
    let origin = pending.profile.origin()?;
    let cookies = read_cookies(&window, origin).await?;
    let stored = verify_cookies(&pending.profile, &cookies).await?;
    // Verification performs network I/O without holding the command gate, so
    // cancelling/closing stays responsive. Commit only to the same live attempt.
    let _guard = state.gate.lock().await;
    if !is_current(state, &pending.label)
        || state.closing.load(Ordering::SeqCst)
        || app.get_webview_window(&pending.label).is_none()
    {
        return Err("登录已取消，未保存会话".into());
    }
    let path = pending.profile.session_path(&state.directory)?;
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|_| "无法创建会话目录")?;
    stored
        .save(&path)
        .map_err(|_| "无法安全保存会话，请检查配置目录权限")?;
    {
        let mut inner = state.inner.lock().unwrap();
        inner.login = None;
        inner.snapshot.login_open = false;
        inner.snapshot.phase = "idle";
        inner.snapshot.message = "登录及 MFA 验证成功，会话已自动保存，可以连接".into();
    }
    let _ = window.destroy();
    Ok(())
}

#[cfg(target_os = "linux")]
async fn read_cookies(
    window: &tauri::WebviewWindow,
    origin: url::Url,
) -> Result<Vec<GatewayCookie>> {
    use webkit2gtk::{CookieManagerExt, WebViewExt, WebsiteDataManagerExt, gio};

    // Bypass wry's webkitgtk cookies_for_url, which spins a nested gtk::main_iteration()
    // loop on the UI thread and can hang if the cookie manager or async callback stalls.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let url = origin.to_string();
    window
        .with_webview(move |webview| {
            let Some(manager) = webview
                .inner()
                .website_data_manager()
                .and_then(|data| data.cookie_manager())
            else {
                let _ = tx.send(Err("无法访问登录窗口的 Cookie 存储".into()));
                return;
            };
            manager.cookies(&url, None::<&gio::Cancellable>, move |result| {
                let mapped = result
                    .map(|cookies| {
                        cookies
                            .into_iter()
                            .map(|mut cookie| GatewayCookie {
                                name: cookie.name().map(Into::into).unwrap_or_default(),
                                value: cookie.value().map(Into::into).unwrap_or_default(),
                                domain: cookie.domain().map(Into::into),
                                path: cookie.path().map(Into::into),
                                secure: cookie.is_secure(),
                                http_only: cookie.is_http_only(),
                            })
                            .collect()
                    })
                    .map_err(|_| "无法读取登录会话，请重试".into());
                let _ = tx.send(mapped);
            });
        })
        .map_err(|_| "无法读取登录会话，请重试")?;
    tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .map_err(|_| "读取登录会话超时，请重试".to_string())?
        .map_err(|_| "无法读取登录会话，请重试".to_string())?
}

#[cfg(not(target_os = "linux"))]
async fn read_cookies(
    window: &tauri::WebviewWindow,
    origin: url::Url,
) -> Result<Vec<GatewayCookie>> {
    // This async command runs off the UI thread, as required by WebView2's cookie API.
    let cookies = window
        .cookies_for_url(origin)
        .map_err(|_| "无法读取登录会话，请重试")?;
    Ok(cookies
        .into_iter()
        .map(|cookie| GatewayCookie {
            name: cookie.name().into(),
            value: cookie.value().into(),
            domain: cookie.domain().map(str::to_owned),
            path: cookie.path().map(str::to_owned),
            secure: cookie.secure().unwrap_or(false),
            http_only: cookie.http_only().unwrap_or(false),
        })
        .collect())
}

async fn verify_cookies(profile: &Profile, cookies: &[GatewayCookie]) -> Result<StoredSession> {
    extract_sid_from_cookies(cookies)
        .map_err(|_| "还没有有效会话，请在登录窗口完成全部验证后重试")?;
    let (transport, client) = client(profile)?;
    let origin = profile.origin()?;
    transport
        .import_gateway_cookies(&origin, cookies)
        .map_err(|_| "网关会话不匹配，请重新登录")?;
    let config = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await
        .map_err(|error| gateway_error("验证会话", &error))?;
    if config.login_state != LoginState::LoggedIn {
        return Err("正在等待账号登录及 MFA 验证完成".into());
    }
    let username = client
        .online_info(&config)
        .await
        .map_err(|error| gateway_error("确认在线状态", &error))?;
    let live_cookies = transport.session_cookies(&origin);
    let source = extract_sid_from_cookies(&live_cookies).map_err(|_| "服务端未返回有效会话")?;
    let device =
        DeviceId::new(hex::encode(rand::random::<[u8; 32]>())).map_err(|_| "无法创建设备标识")?;
    let material = SessionMaterial::from_cookie_sid(
        &source.value,
        source.cookie_name,
        source.sid_sig_present,
        device,
        Some(username),
        None,
    )
    .map_err(|_| "登录会话格式无效")?;
    Ok(StoredSession::capture(
        &profile.endpoint()?,
        LoginMethod::Cas,
        Some(profile.domain.trim().into()),
        &live_cookies,
        &material,
    ))
}

pub fn cancel(app: &tauri::AppHandle, state: &AppState) {
    let pending = {
        let mut inner = state.inner.lock().unwrap();
        let pending = inner.login.take();
        if pending.is_some() {
            inner.snapshot.phase = "idle";
            inner.snapshot.message = "登录已取消，原有会话已保留".into();
            inner.snapshot.login_open = false;
        }
        pending
    };
    if let Some(pending) = pending {
        if let Some(window) = app.get_webview_window(&pending.label) {
            let _ = window.destroy();
        }
    }
}

fn gateway_error(action: &str, error: &AuthError) -> String {
    let detail = match error {
        AuthError::Transport(HttpTransportError::Timeout { .. }) => {
            "网关请求超时，请检查网络或代理"
        }
        AuthError::Transport(HttpTransportError::Request(error)) if error.is_timeout() => {
            "网关请求超时，请检查网络或代理"
        }
        AuthError::Transport(HttpTransportError::Request(error)) if error.is_connect() => {
            "无法建立网关连接，请检查网络、系统代理和证书信任"
        }
        AuthError::UnexpectedStatus(status) => {
            return format!("{action}失败：网关返回 HTTP {status}");
        }
        AuthError::AuthenticationRejected { code, .. } => {
            return format!("{action}未通过：认证状态码 {code}，请完成 MFA 或重新登录");
        }
        AuthError::MissingOnlineUsername => "尚未确认在线账号，请完成全部 MFA 验证",
        AuthError::InvalidResponse(_) | AuthError::InvalidSessionResponse(_) => {
            "网关响应格式异常，请检查地址是否为 aTrust 网关"
        }
        _ => "网关请求失败，请检查网络和证书设置",
    };
    format!("{action}：{detail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_errors_never_echo_upstream_content() {
        let error = AuthError::AuthenticationRejected {
            code: 75500002,
            message: "private-server-content".into(),
        };
        let message = gateway_error("验证会话", &error);
        assert!(message.contains("75500002"));
        assert!(!message.contains("private-server-content"));
        assert!(
            gateway_error("读取登录域", &AuthError::UnexpectedStatus(503)).contains("HTTP 503")
        );
    }
}

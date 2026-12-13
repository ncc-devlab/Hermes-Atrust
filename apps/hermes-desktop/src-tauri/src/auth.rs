//! Native WebView login; gateway credentials never cross the UI IPC boundary.

use crate::{
    AppState,
    model::{Profile, Result},
};
use atrust_auth::{
    AuthClient, AuthConfigOptions, AuthConfiguration, AuthError, AuthProtocolProfile, LoginMethod,
    LoginState, PASSPORT_TOKEN_LIFETIME_MS, SessionMaterial, StoredSession,
    extract_sid_from_cookies,
};
use hermes_model::{DeviceId, SecretString, SignKey};
use hermes_transport::{
    GatewayCookie, HttpTransport, HttpTransportError, ReqwestTransport, ReqwestTransportConfig,
    TlsPolicy,
};
use serde::Serialize;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder, webview::NewWindowResponse};

const HANDOFF_HOST: &str = "127.0.0.1";
const HANDOFF_PORT: u16 = 1;
const HANDOFF_PREFIX: &str = "/__hermes_handoff__/";

type PriorSignKey = Arc<(SignKey, bool)>;

#[derive(Clone)]
pub struct PendingLogin {
    profile: Profile,
    label: String,
    device_id: DeviceId,
    prior_sign_key: Option<PriorSignKey>,
    verifying: Arc<AtomicBool>,
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingLogin")
            .field("profile", &self.profile)
            .field("label", &self.label)
            .field("device_id", &"[REDACTED]")
            .field(
                "prior_sign_key",
                &self.prior_sign_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("verifying", &self.verifying)
            .finish()
    }
}

#[derive(Debug)]
enum WebviewHandoff {
    SidTicket(SecretString),
    OnlineReady,
}

#[derive(Clone, Copy)]
enum CredentialSource {
    WebviewResponse,
    CookieFallback,
}

impl CredentialSource {
    fn summary(self, has_passport_token: bool) -> String {
        let mode = match self {
            Self::WebviewResponse => "已从 WebView 门户响应直接接收凭证并建立会话",
            Self::CookieFallback => "已通过 WebView Cookie 凭证收割兜底建立会话",
        };
        if has_passport_token {
            format!("{mode}（已签发 30 天免密续期凭证）")
        } else {
            mode.to_owned()
        }
    }
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0)
}

fn resolve_prior_identity(
    state: &AppState,
    profile: &Profile,
) -> Result<(DeviceId, Option<PriorSignKey>)> {
    if let Ok(path) = profile.session_path(&state.directory)
        && let Ok(endpoint) = profile.endpoint()
        && let Ok(stored) = StoredSession::load(&path)
        && stored.ensure_gateway(&endpoint).is_ok()
        && let Ok(material) = stored.to_material()
    {
        return Ok((
            material.device_id,
            Some(Arc::new((material.sign_key, material.sign_key_provisional))),
        ));
    }
    let device =
        DeviceId::new(hex::encode(rand::random::<[u8; 32]>())).map_err(|_| "无法创建设备标识")?;
    Ok((device, None))
}

fn parse_webview_handoff(url: &url::Url, expected_token: &str) -> Option<WebviewHandoff> {
    if url.scheme() != "https"
        || url.host_str() != Some(HANDOFF_HOST)
        || url.port() != Some(HANDOFF_PORT)
    {
        return None;
    }
    let token = url.path().strip_prefix(HANDOFF_PREFIX)?;
    if expected_token.is_empty() || token != expected_token {
        return None;
    }
    let mut kind = None;
    let mut value = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "kind" => kind = Some(v.into_owned()),
            "value" => value = Some(v.into_owned()),
            _ => {}
        }
    }
    match kind.as_deref()? {
        "sid_ticket" => {
            let raw = value?;
            if raw.trim().is_empty() || raw.len() > 4096 {
                return None;
            }
            SecretString::new(raw).ok().map(WebviewHandoff::SidTicket)
        }
        "online_ready" => Some(WebviewHandoff::OnlineReady),
        _ => None,
    }
}

fn build_webview_bridge_script(
    expected_origin: &str,
    device_guid: &str,
    client_platform: &str,
    handoff_token: &str,
) -> String {
    let origin_lit = serde_json::to_string(expected_origin).expect("string literal");
    let guid_lit = serde_json::to_string(device_guid).expect("string literal");
    let platform_lit = serde_json::to_string(client_platform).expect("string literal");
    let token_lit = serde_json::to_string(handoff_token).expect("string literal");
    format!(
        r#"(function() {{
  "use strict";
  const EXPECTED_ORIGIN = {origin_lit};
  const DEVICE_GUID = {guid_lit};
  const CLIENT_PLATFORM = {platform_lit};
  const HANDOFF_TOKEN = {token_lit};
  if (!window.location || window.location.origin !== EXPECTED_ORIGIN) {{
    return;
  }}

  const origFetch = typeof window.fetch === "function" ? window.fetch.bind(window) : null;
  const OrigXHR = window.XMLHttpRequest;
  const deliveredTickets = new Set();
  let ticketDelivered = false;
  let onlineNotified = false;
  let exchangeAttempted = false;
  let lastCsrfToken = "";

  function recordHeaders(headers) {{
    if (!headers) return;
    try {{
      if (typeof Headers !== "undefined" && headers instanceof Headers) {{
        const v = headers.get("x-csrf-token");
        if (v) lastCsrfToken = v;
      }} else if (Array.isArray(headers)) {{
        for (const pair of headers) {{
          if (pair && String(pair[0]).toLowerCase() === "x-csrf-token" && pair[1]) {{
            lastCsrfToken = String(pair[1]);
          }}
        }}
      }} else if (typeof headers === "object") {{
        for (const k of Object.keys(headers)) {{
          if (k.toLowerCase() === "x-csrf-token" && headers[k]) {{
            lastCsrfToken = String(headers[k]);
          }}
        }}
      }}
    }} catch (_) {{}}
  }}

  function parseUrl(raw) {{
    try {{
      return new URL(String(raw), window.location.href);
    }} catch (_) {{
      return null;
    }}
  }}

  function isLocalAgent(parsed) {{
    if (!parsed || parsed.protocol !== "https:") return false;
    if (parsed.hostname === "127.0.0.1") {{
      return parsed.port === "54630" || parsed.port === "54641" || parsed.port === "54652";
    }}
    if (parsed.hostname === "localhost.sangfor.com.cn") {{
      return parsed.port === "54631" || parsed.port === "54642" || parsed.port === "54653";
    }}
    return false;
  }}

  function extractTicket(payload) {{
    if (!payload || typeof payload !== "object") return "";
    if (typeof payload.sidTicket === "string" && payload.sidTicket) {{
      return payload.sidTicket;
    }}
    if (payload.data && typeof payload.data === "object" && typeof payload.data.sidTicket === "string" && payload.data.sidTicket) {{
      return payload.data.sidTicket;
    }}
    return "";
  }}

  function deliver(kind, value) {{
    if (kind === "sid_ticket") {{
      if (!value || deliveredTickets.has(value)) return;
      deliveredTickets.add(value);
      ticketDelivered = true;
    }} else if (kind === "online_ready") {{
      if (ticketDelivered || onlineNotified) return;
      onlineNotified = true;
    }}
    setTimeout(function() {{
      try {{
        window.location.assign(
          "https://127.0.0.1:1/__hermes_handoff__/" +
            HANDOFF_TOKEN +
            "?kind=" +
            encodeURIComponent(kind) +
            "&value=" +
            encodeURIComponent(value || "")
        );
      }} catch (_) {{}}
    }}, 15);
  }}

  function parseJsonSafe(raw) {{
    if (!raw) return null;
    if (typeof raw === "object") return raw;
    if (typeof raw === "string") {{
      try {{
        return JSON.parse(raw);
      }} catch (_) {{}}
    }}
    return null;
  }}

  function handleLocalAgent(pathname, rawBody) {{
    const body = parseJsonSafe(rawBody);
    if (pathname === "/v1/detect") {{
      return {{ code: 0, message: "detect successfully", data: {{ pubkey: "" }} }};
    }}
    if (pathname === "/v1/service/init") {{
      return {{
        code: 0,
        message: "ok",
        data: {{
          status: "logout",
          sidTicket: "",
          addr: EXPECTED_ORIGIN,
          guid: DEVICE_GUID,
          username: "",
          domain: "",
          tunnelStatus: "init",
          capacities: {{
            antiMIMTAttack: {{ version: "1.0" }},
            workspace: {{ version: "1.0" }},
            localClientVersion: {{ version: "1.0" }}
          }},
          clientVersion: "2.5.16.50",
          passportTokenEnable: 1
        }}
      }};
    }}
    if (pathname === "/v1/service/reportEnvBeforeLogin") {{
      return {{ code: -1, message: "fallback to browser reportEnv" }};
    }}
    if (pathname === "/v1/service/start") {{
      const ticket = extractTicket(body);
      if (ticket) {{
        deliver("sid_ticket", ticket);
      }}
      return {{ code: 0, message: "ok", data: {{}} }};
    }}
    if (pathname === "/v1/update/check") {{
      return {{ code: 0, message: "ok", data: {{ status: "updating" }} }};
    }}
    return {{
      code: 0,
      message: "ok",
      data: {{ status: "logout", tunnelStatus: "avail", data: {{ tunnelStatus: "avail" }} }}
    }};
  }}

  function inspectGatewayJson(pathname, json) {{
    if (!json || typeof json !== "object") return;
    if (json.data && json.data.security && typeof json.data.security.csrfToken === "string" && json.data.security.csrfToken) {{
      lastCsrfToken = json.data.security.csrfToken;
    }}
    if (json.code !== 0 && json.code !== undefined) return;

    if (pathname === "/passport/v1/public/ticketExchange") {{
      const ticket = extractTicket(json);
      if (ticket) {{
        deliver("sid_ticket", ticket);
      }}
      return;
    }}

    if (pathname.indexOf("/passport/v1/auth/") === 0 && json.data && !json.data.nextService) {{
      const ticket = extractTicket(json);
      if (ticket) {{
        deliver("sid_ticket", ticket);
        return;
      }}
    }}

    if (
      pathname === "/passport/v1/user/onlineInfo" &&
      json.data &&
      typeof json.data.username === "string" &&
      json.data.username.length > 0 &&
      json.data.isOnline !== false &&
      json.data.isOnline !== 0
    ) {{
      if (ticketDelivered || exchangeAttempted) return;
      exchangeAttempted = true;
      setTimeout(function() {{
        if (ticketDelivered) return;
        if (!origFetch) {{
          deliver("online_ready", "1");
          return;
        }}
        const headers = {{ "content-type": "application/json;charset=utf-8" }};
        if (lastCsrfToken) {{
          headers["x-csrf-token"] = lastCsrfToken;
        }}
        origFetch(
          EXPECTED_ORIGIN +
            "/passport/v1/public/ticketExchange?clientType=SDPClient&platform=" +
            encodeURIComponent(CLIENT_PLATFORM) +
            "&lang=en-US",
          {{
            method: "POST",
            credentials: "include",
            headers: headers,
            body: "{{}}"
          }}
        )
          .then(function(resp) {{ return resp.ok ? resp.json() : null; }})
          .then(function(exchangeJson) {{
            const ticket = extractTicket(exchangeJson);
            if (exchangeJson && exchangeJson.code === 0 && ticket) {{
              deliver("sid_ticket", ticket);
            }} else {{
              deliver("online_ready", "1");
            }}
          }})
          .catch(function() {{
            deliver("online_ready", "1");
          }});
      }}, 180);
    }}
  }}

  if (origFetch) {{
    window.fetch = function(input, init) {{
      const rawUrl = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
      if (init && init.headers) recordHeaders(init.headers);
      if (input && typeof input === "object" && input.headers) recordHeaders(input.headers);
      const parsed = parseUrl(rawUrl);
      if (isLocalAgent(parsed)) {{
        const bodyText = init && init.body ? init.body : null;
        const reply = JSON.stringify(handleLocalAgent(parsed.pathname, bodyText));
        return Promise.resolve(
          new Response(reply, {{
            status: 200,
            statusText: "OK",
            headers: {{ "content-type": "application/json" }}
          }})
        );
      }}
      return origFetch(input, init).then(function(resp) {{
        try {{
          if (parsed && parsed.origin === EXPECTED_ORIGIN && parsed.pathname.indexOf("/passport/v1/") === 0 && resp.ok) {{
            resp.clone().json().then(function(json) {{
              inspectGatewayJson(parsed.pathname, json);
            }}).catch(function() {{}});
          }}
        }} catch (_) {{}}
        return resp;
      }});
    }};
  }}

  if (OrigXHR && OrigXHR.prototype) {{
    const origOpen = OrigXHR.prototype.open;
    const origSetHeader = OrigXHR.prototype.setRequestHeader;
    const origSend = OrigXHR.prototype.send;

    OrigXHR.prototype.open = function(method, url) {{
      const parsed = parseUrl(url);
      this.__hermesUrl = parsed;
      this.__hermesLocalAgent = isLocalAgent(parsed);
      if (this.__hermesLocalAgent) {{
        return origOpen.call(this, "GET", "about:blank", true);
      }}
      if (parsed && parsed.origin === EXPECTED_ORIGIN && parsed.pathname.indexOf("/passport/v1/") === 0) {{
        const xhr = this;
        xhr.addEventListener("load", function() {{
          try {{
            if (xhr.status >= 200 && xhr.status < 300) {{
              const payload = xhr.responseType === "json" ? xhr.response : parseJsonSafe(xhr.responseText);
              inspectGatewayJson(parsed.pathname, payload);
            }}
          }} catch (_) {{}}
        }});
      }}
      return origOpen.apply(this, arguments);
    }};

    OrigXHR.prototype.setRequestHeader = function(name, value) {{
      if (name && String(name).toLowerCase() === "x-csrf-token" && value) {{
        lastCsrfToken = String(value);
      }}
      if (this.__hermesLocalAgent) {{
        return;
      }}
      return origSetHeader.apply(this, arguments);
    }};

    OrigXHR.prototype.send = function(body) {{
      if (!this.__hermesLocalAgent) {{
        return origSend.apply(this, arguments);
      }}
      const xhr = this;
      const parsed = xhr.__hermesUrl;
      const replyObj = handleLocalAgent(parsed ? parsed.pathname : "", body);
      const replyText = JSON.stringify(replyObj);
      setTimeout(function() {{
        try {{
          const responseVal = xhr.responseType === "json" ? replyObj : replyText;
          Object.defineProperty(xhr, "readyState", {{ value: 4, configurable: true }});
          Object.defineProperty(xhr, "status", {{ value: 200, configurable: true }});
          Object.defineProperty(xhr, "statusText", {{ value: "OK", configurable: true }});
          Object.defineProperty(xhr, "responseText", {{ value: replyText, configurable: true }});
          Object.defineProperty(xhr, "response", {{ value: responseVal, configurable: true }});
          Object.defineProperty(xhr, "responseURL", {{ value: parsed ? parsed.href : "", configurable: true }});
          xhr.getAllResponseHeaders = function() {{ return "content-type: application/json\r\n"; }};
          xhr.getResponseHeader = function(h) {{
            return h && String(h).toLowerCase() === "content-type" ? "application/json" : null;
          }};
          xhr.dispatchEvent(new Event("readystatechange"));
          xhr.dispatchEvent(new ProgressEvent("load"));
          xhr.dispatchEvent(new ProgressEvent("loadend"));
        }} catch (_) {{}}
      }}, 0);
    }};
  }}
}})();"#,
    )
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
    let client = AuthClient::with_profile(
        profile.endpoint()?,
        transport.clone(),
        AuthProtocolProfile::for_current_os(),
    );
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
    let (device_id, prior_sign_key) = resolve_prior_identity(state, &profile)?;
    let origin = profile.origin()?;
    let expected_origin = origin.origin().ascii_serialization();
    let handoff_token = hex::encode(rand::random::<[u8; 32]>());
    let bridge_script = build_webview_bridge_script(
        &expected_origin,
        device_id.as_str(),
        AuthProtocolProfile::current_os_platform(),
        &handoff_token,
    );
    let (handoff_tx, mut handoff_rx) = tokio::sync::mpsc::unbounded_channel();
    let nav_token = handoff_token;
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
    .initialization_script(&bridge_script)
    .on_navigation(move |url| {
        if let Some(signal) = parse_webview_handoff(url, &nav_token) {
            let _ = handoff_tx.send(signal);
            return false;
        }
        url.scheme() == "https" || url.as_str() == "about:blank"
    })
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
            device_id,
            prior_sign_key,
            verifying: Arc::new(AtomicBool::new(false)),
        });
        inner.snapshot.phase = "login";
        inner.snapshot.login_open = true;
        inner.snapshot.message = "请在登录窗口完成账号及 MFA 验证，成功后将自动接收凭证".into();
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
    // Primary channel: event-driven WebView portal response reception (sidTicket / onlineInfo).
    let shared = state.clone();
    let handle = app.clone();
    let handoff_label = label.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(signal) = handoff_rx.recv().await {
            if !is_current(&shared, &handoff_label) {
                break;
            }
            match signal {
                WebviewHandoff::SidTicket(sid_ticket) => {
                    shared.log(
                        "info",
                        "auth",
                        "已捕获 WebView 门户激活凭证响应，正在兑换网关会话…",
                    );
                    if let Err(message) =
                        try_finish_with_ticket(&handle, &shared, &handoff_label, &sid_ticket).await
                    {
                        shared.log("warn", "auth", format!("WebView 凭证处理未完成：{message}"));
                    }
                }
                WebviewHandoff::OnlineReady => {
                    shared.log(
                        "info",
                        "auth",
                        "检测到 WebView 在线状态响应，立即触发 Cookie 凭证收割兜底…",
                    );
                    let _ = try_finish(&handle, &shared, true).await;
                }
            }
        }
    });
    // Fallback channel ("兜底"): periodic native Cookie jar harvesting (including HttpOnly).
    let shared = state.clone();
    let handle = app.clone();
    let watch_label = label.clone();
    tauri::async_runtime::spawn(async move {
        while is_current(&shared, &watch_label) {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !is_current(&shared, &watch_label) {
                break;
            }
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

async fn try_finish_with_ticket(
    app: &tauri::AppHandle,
    state: &AppState,
    label: &str,
    sid_ticket: &SecretString,
) -> Result<()> {
    let pending = {
        let inner = state.inner.lock().unwrap();
        match inner.login.as_ref() {
            Some(login) if login.label == label => login.clone(),
            _ => return Ok(()),
        }
    };
    // If a periodic cookie poll is currently mid-flight, wait briefly rather
    // than discarding an authoritative portal sidTicket.
    for _ in 0..120 {
        if !is_current(state, label) {
            return Ok(());
        }
        if !pending.verifying.swap(true, Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !is_current(state, label) {
            return Ok(());
        }
    }
    let _verification = VerificationGuard(pending.verifying.clone());
    if !is_current(state, label) {
        return Ok(());
    }
    let window = app
        .get_webview_window(&pending.label)
        .ok_or("登录窗口已关闭，请重新登录")?;

    match verify_sid_ticket(
        &pending.profile,
        sid_ticket,
        pending.device_id.clone(),
        pending.prior_sign_key.clone(),
    )
    .await
    {
        Ok((stored, has_passport_token)) => {
            commit_verified_session(
                app,
                state,
                &pending,
                &window,
                stored,
                CredentialSource::WebviewResponse,
                has_passport_token,
            )
            .await
        }
        Err(ticket_err) => {
            state.log(
                "warn",
                "auth",
                format!(
                    "WebView 响应凭证兑换未通过（{ticket_err}），自动回退至 Cookie 凭证收割兜底"
                ),
            );
            let origin = pending.profile.origin()?;
            let cookies = read_cookies(&window, origin).await?;
            let (stored, has_passport_token) = verify_cookies(
                &pending.profile,
                &cookies,
                pending.device_id.clone(),
                pending.prior_sign_key.clone(),
            )
            .await?;
            commit_verified_session(
                app,
                state,
                &pending,
                &window,
                stored,
                CredentialSource::CookieFallback,
                has_passport_token,
            )
            .await
        }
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
    let (stored, has_passport_token) = verify_cookies(
        &pending.profile,
        &cookies,
        pending.device_id.clone(),
        pending.prior_sign_key.clone(),
    )
    .await?;
    commit_verified_session(
        app,
        state,
        &pending,
        &window,
        stored,
        CredentialSource::CookieFallback,
        has_passport_token,
    )
    .await
}

async fn commit_verified_session(
    app: &tauri::AppHandle,
    state: &AppState,
    pending: &PendingLogin,
    window: &tauri::WebviewWindow,
    stored: StoredSession,
    source: CredentialSource,
    has_passport_token: bool,
) -> Result<()> {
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
    let summary = source.summary(has_passport_token);
    state.log("info", "auth", summary.clone());
    {
        let mut inner = state.inner.lock().unwrap();
        inner.login = None;
        inner.snapshot.login_open = false;
        inner.snapshot.phase = "idle";
        inner.snapshot.message = if has_passport_token {
            "登录及 MFA 验证成功，已保存会话与 30 天免密续期凭证，可以连接".into()
        } else {
            "登录及 MFA 验证成功，会话已自动保存，可以连接".into()
        };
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

async fn verify_sid_ticket(
    profile: &Profile,
    sid_ticket: &SecretString,
    device_id: DeviceId,
    prior_sign_key: Option<Arc<(SignKey, bool)>>,
) -> Result<(StoredSession, bool)> {
    let (transport, client) = client(profile)?;
    let pre_config = client
        .auth_config(AuthConfigOptions {
            modified: false,
            need_ticket: true,
        })
        .await
        .map_err(|error| gateway_error("初始化凭证兑换", &error))?;
    client
        .session_id_exchange(&pre_config, sid_ticket)
        .await
        .map_err(|error| gateway_error("兑换门户凭证", &error))?;
    let config = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await
        .map_err(|error| gateway_error("验证兑换会话", &error))?;
    if config.login_state != LoginState::LoggedIn {
        return Err("门户凭证尚未处于登录态，等待全部 MFA 完成".into());
    }
    finalize_verified_session(
        profile,
        &transport,
        &client,
        &config,
        device_id,
        prior_sign_key.as_deref(),
    )
    .await
}

async fn verify_cookies(
    profile: &Profile,
    cookies: &[GatewayCookie],
    device_id: DeviceId,
    prior_sign_key: Option<Arc<(SignKey, bool)>>,
) -> Result<(StoredSession, bool)> {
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
    finalize_verified_session(
        profile,
        &transport,
        &client,
        &config,
        device_id,
        prior_sign_key.as_deref(),
    )
    .await
}

async fn finalize_verified_session(
    profile: &Profile,
    transport: &ReqwestTransport,
    client: &AuthClient,
    config: &AuthConfiguration,
    device_id: DeviceId,
    prior_sign_key: Option<&(SignKey, bool)>,
) -> Result<(StoredSession, bool)> {
    let username = client
        .online_info(config)
        .await
        .map_err(|error| gateway_error("确认在线状态", &error))?;
    let passport_exchange = client
        .passport_token_exchange(config, &device_id)
        .await
        .ok();
    let origin = profile.origin()?;
    let live_cookies = transport.session_cookies(&origin);
    let source = extract_sid_from_cookies(&live_cookies).map_err(|_| "服务端未返回有效会话")?;
    let non_provisional_key = prior_sign_key.and_then(|(key, provisional)| {
        (!provisional)
            .then(|| SignKey::from_hex(&key.to_hex_lower()).ok())
            .flatten()
    });
    let mut material = SessionMaterial::from_cookie_sid(
        &source.value,
        source.cookie_name,
        source.sid_sig_present,
        device_id,
        Some(username),
        non_provisional_key,
    )
    .map_err(|_| "登录会话格式无效")?;
    if let Some((existing_key, true)) = prior_sign_key
        && let Ok(reused_key) = SignKey::from_hex(&existing_key.to_hex_lower())
    {
        material = SessionMaterial::from_parts(
            material.sid,
            material.device_id,
            material.connection_id,
            reused_key,
            material.username,
            true,
            material.sid_cookie_name,
            material.sid_sig_present,
        );
    }
    let mut stored = StoredSession::capture(
        &profile.endpoint()?,
        LoginMethod::Cas,
        Some(profile.domain.trim().into()),
        &live_cookies,
        &material,
    );
    let has_passport_token = if let Some(exchanged) = passport_exchange {
        let expires_ms = unix_now_ms() + PASSPORT_TOKEN_LIFETIME_MS;
        stored = stored.with_passport_token(
            &exchanged.passport_token,
            expires_ms,
            client.profile().platform,
        );
        true
    } else {
        false
    };
    Ok((stored, has_passport_token))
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

    #[test]
    fn webview_handoff_validates_loopback_origin_and_per_window_token() {
        let token = "a1b2c3d4";
        let valid_ticket_url = url::Url::parse(
            "https://127.0.0.1:1/__hermes_handoff__/a1b2c3d4?kind=sid_ticket&value=ticket-73-bytes",
        )
        .unwrap();
        match parse_webview_handoff(&valid_ticket_url, token) {
            Some(WebviewHandoff::SidTicket(secret)) => {
                assert_eq!(secret.expose(), "ticket-73-bytes");
            }
            other => panic!("expected SidTicket, got {other:?}"),
        }

        let online_url = url::Url::parse(
            "https://127.0.0.1:1/__hermes_handoff__/a1b2c3d4?kind=online_ready&value=1",
        )
        .unwrap();
        assert!(matches!(
            parse_webview_handoff(&online_url, token),
            Some(WebviewHandoff::OnlineReady)
        ));

        let wrong_token_url = url::Url::parse(
            "https://127.0.0.1:1/__hermes_handoff__/wrong-token?kind=sid_ticket&value=ticket",
        )
        .unwrap();
        assert!(parse_webview_handoff(&wrong_token_url, token).is_none());

        let external_url = url::Url::parse(
            "https://gateway.example:1/__hermes_handoff__/a1b2c3d4?kind=sid_ticket&value=ticket",
        )
        .unwrap();
        assert!(parse_webview_handoff(&external_url, token).is_none());

        let empty_ticket_url = url::Url::parse(
            "https://127.0.0.1:1/__hermes_handoff__/a1b2c3d4?kind=sid_ticket&value=",
        )
        .unwrap();
        assert!(parse_webview_handoff(&empty_ticket_url, token).is_none());
    }

    #[test]
    fn bridge_script_guards_expected_gateway_origin() {
        let script = build_webview_bridge_script(
            "https://atrust.xidian.edu.cn",
            "device-guid-1",
            "Linux",
            "token-secret",
        );
        assert!(script.contains("window.location.origin !== EXPECTED_ORIGIN"));
        assert!(script.contains("\"https://atrust.xidian.edu.cn\""));
        assert!(script.contains("/v1/service/start"));
        assert!(script.contains("/passport/v1/public/ticketExchange"));
    }
}

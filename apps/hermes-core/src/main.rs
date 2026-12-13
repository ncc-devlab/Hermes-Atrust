mod cli;
mod control;
mod events;
mod keepalive;
mod listeners;
mod tun;

use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atrust_auth::{
    AuthClient, AuthConfigOptions, AuthConfiguration, AuthProtocolProfile, LoginMethod, LoginState,
    PASSPORT_TOKEN_LIFETIME_MS, SessionMaterial, StoredSession, extract_sid_from_cookies,
};
use atrust_client::{AtrustClient, AtrustClientConfig, EventDelivery, HermesEvent};
use clap::Parser;
use hermes_model::GatewayEndpoint;
use hermes_transport::{
    HttpTransport, ReqwestTransport, ReqwestTransportConfig, TlsPolicy, UnderlayOptions,
};
use serde_json::json;
use tokio::sync::watch;

use cli::Cli;
use events::emit;
use listeners::Listeners;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // RouteLease relaunches this executable with the shared private protocol.
    if cli.command.is_some() {
        return match hermes_tun::watchdog().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("TUN watchdog: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(error) = cli
        .validate()
        .and_then(|()| listeners::credentials(cli.proxy_auth).map(|_| ()))
    {
        let _ = emit("error", json!({"code":"invalid_config", "message":error}));
        eprintln!("{error}");
        return ExitCode::from(2);
    }
    let default_filter = cli
        .log_level
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "warn".to_owned());
    let logger = hermes_logging::LoggerConfig {
        default_filter,
        format: if cli.json_logs {
            hermes_logging::LogFormat::Json
        } else {
            hermes_logging::LogFormat::Compact
        },
        ansi: false,
        log_file: cli.log_file.clone(),
        ..Default::default()
    };
    if let Err(error) = hermes_logging::init(&logger) {
        let _ = emit("error", json!({"code":"logger_failed"}));
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    let (stop, receiver) = watch::channel(false);
    let signal_stop = stop.clone();
    let signal = tokio::spawn(async move {
        if let Err(error) = control::signal().await {
            tracing::error!(%error, "signal handler failed");
        }
        signal_stop.send_replace(true);
    });
    if cli.stdin_control {
        control::stdin_control(stop.clone());
    }
    let result = run(&cli, stop, receiver).await;
    signal.abort();
    match result {
        Ok(()) => {
            if emit("stopped", json!({"exit_code":0})).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            // Protocol consumers branch on the code, not implementation-specific
            // errors or gateway responses. Diagnostic detail stays on stderr.
            tracing::error!(%error, "core failed");
            let _ = emit(
                "error",
                json!({"code":"runtime_failed", "reason":events::failure_reason(error.as_ref()), "message":"Core failed; inspect stderr for details"}),
            );
            let _ = emit("stopped", json!({"exit_code":1}));
            ExitCode::FAILURE
        }
    }
}

fn tls(insecure: bool) -> TlsPolicy {
    if insecure {
        TlsPolicy::DangerousAcceptInvalidCertificates
    } else {
        TlsPolicy::Verify
    }
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0)
}

fn can_persist_session_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(file_meta), Ok(proc_meta)) =
            (std::fs::metadata(path), std::fs::metadata("/proc/self"))
        {
            // Avoid clobbering a desktop user's 0600 session file with root
            // ownership when TUN mode runs under pkexec.
            if proc_meta.uid() == 0 && file_meta.uid() != 0 {
                return false;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    true
}

fn auth_profile_for(stored: &StoredSession) -> AuthProtocolProfile {
    stored
        .client_platform
        .as_deref()
        .map(AuthProtocolProfile::for_platform)
        .unwrap_or_else(AuthProtocolProfile::for_current_os)
}

fn load_session(path: &Path, endpoint: &GatewayEndpoint) -> Result<StoredSession, Error> {
    let stored = StoredSession::load(path)?;
    stored.ensure_gateway(endpoint)?;
    stored.to_material()?;
    Ok(stored)
}

struct RestoredSession {
    auth: Arc<AuthClient>,
    configuration: AuthConfiguration,
    material: SessionMaterial,
    seen: Option<u64>,
}

async fn verify_cookie_session(
    auth: &AuthClient,
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    stored: &StoredSession,
) -> Result<(AuthConfiguration, String), atrust_auth::AuthError> {
    let origin = url::Url::parse(&format!("https://{endpoint}/"))
        .map_err(atrust_auth::AuthError::InvalidUrl)?;
    transport
        .import_gateway_cookies(&origin, &stored.gateway_cookies())
        .map_err(atrust_auth::AuthError::Transport)?;
    let configuration = auth
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    if configuration.login_state != LoginState::LoggedIn {
        return Err(atrust_auth::AuthError::MissingOnlineUsername);
    }
    let username = auth.online_info(&configuration).await?;
    Ok((configuration, username))
}

fn should_attempt_passport_recovery(error: &atrust_auth::AuthError) -> bool {
    error.is_session_invalid()
        || matches!(
            error,
            atrust_auth::AuthError::AuthenticationRejected { .. }
                | atrust_auth::AuthError::MissingOnlineUsername
        )
}

async fn recover_with_passport_token(
    endpoint: &GatewayEndpoint,
    path: &Path,
    stored: &StoredSession,
    transport_config: &ReqwestTransportConfig,
    underlay: &UnderlayOptions,
    pins: &[(String, Vec<SocketAddr>)],
) -> Result<RestoredSession, Error> {
    let Some(token) = stored.passport_token_secret()? else {
        return Err("stored session has no passportToken for silent recovery".into());
    };
    let old_material = stored.to_material()?;
    let can_persist = can_persist_session_file(path);
    let profile = auth_profile_for(stored);
    let fresh_transport = Arc::new(ReqwestTransport::new_with_pinned_underlay(
        transport_config,
        underlay,
        pins,
    )?);
    let fresh_auth = Arc::new(AuthClient::with_profile(
        endpoint.clone(),
        fresh_transport.clone(),
        profile.clone(),
    ));
    let pre_config = fresh_auth
        .auth_config(AuthConfigOptions {
            modified: false,
            need_ticket: true,
        })
        .await?;
    // Rotate the token only when we can safely persist the new token to disk.
    let outcome = fresh_auth
        .passport_token_online(&pre_config, &token, &old_material.device_id, can_persist)
        .await?;
    let configuration = fresh_auth
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    let username = match fresh_auth.online_info(&configuration).await {
        Ok(name) => name,
        Err(error) => {
            if let Some(fallback) = outcome.username.or_else(|| stored.username.clone()) {
                fallback
            } else {
                return Err(error.into());
            }
        }
    };
    let origin = url::Url::parse(&format!("https://{endpoint}/"))?;
    let live_cookies = fresh_transport.session_cookies(&origin);
    let source = extract_sid_from_cookies(&live_cookies)?;
    let preserved_key = (!old_material.sign_key_provisional).then_some(old_material.sign_key);
    let mut new_material = SessionMaterial::from_cookie_sid(
        &source.value,
        source.cookie_name,
        source.sid_sig_present,
        old_material.device_id,
        Some(username),
        preserved_key,
    )?;
    if old_material.sign_key_provisional {
        let existing_key = stored.to_material()?.sign_key;
        new_material = SessionMaterial::from_parts(
            new_material.sid,
            new_material.device_id,
            new_material.connection_id,
            existing_key,
            new_material.username,
            true,
            new_material.sid_cookie_name,
            new_material.sid_sig_present,
        );
    }
    let effective_token = outcome.passport_token.unwrap_or(token);
    let expires_ms = unix_now_ms() + PASSPORT_TOKEN_LIFETIME_MS;
    let updated = StoredSession::capture(
        endpoint,
        stored.login_method,
        stored.login_domain.clone(),
        &live_cookies,
        &new_material,
    )
    .with_passport_token(&effective_token, expires_ms, profile.platform);
    let seen = if can_persist {
        if let Err(error) = updated.save(path) {
            tracing::warn!(%error, "免密续期成功，但写入会话文件失败，本次连接将继续使用内存新会话");
            fingerprint(path).ok()
        } else {
            fingerprint(path).ok()
        }
    } else {
        tracing::info!("当前以提权子进程运行，已在内存中完成免密会话恢复并保留原会话文件属主");
        fingerprint(path).ok()
    };
    tracing::info!(
        gateway = %endpoint,
        platform = profile.platform,
        persisted = can_persist,
        "已通过 30 天免密凭证自动恢复网关登录会话"
    );
    Ok(RestoredSession {
        auth: fresh_auth,
        configuration,
        material: new_material,
        seen,
    })
}

async fn restore_or_recover(
    endpoint: &GatewayEndpoint,
    path: &Path,
    transport_config: &ReqwestTransportConfig,
    underlay: &UnderlayOptions,
    pins: &[(String, Vec<SocketAddr>)],
) -> Result<RestoredSession, Error> {
    let mut stored = load_session(path, endpoint)?;
    let mut seen = fingerprint(path).ok();
    let profile = auth_profile_for(&stored);
    let transport = Arc::new(ReqwestTransport::new_with_pinned_underlay(
        transport_config,
        underlay,
        pins,
    )?);
    let auth = Arc::new(AuthClient::with_profile(
        endpoint.clone(),
        transport.clone(),
        profile.clone(),
    ));
    match verify_cookie_session(&auth, &transport, endpoint, &stored).await {
        Ok((configuration, username)) => {
            let mut material = stored.to_material()?;
            if material.username.is_none() {
                material.username = Some(username);
            }
            if stored.passport_token.is_none()
                && stored.login_method == LoginMethod::Cas
                && can_persist_session_file(path)
            {
                match auth
                    .passport_token_exchange(&configuration, &material.device_id)
                    .await
                {
                    Ok(exchanged) => {
                        let expires_ms = unix_now_ms() + PASSPORT_TOKEN_LIFETIME_MS;
                        stored = stored.with_passport_token(
                            &exchanged.passport_token,
                            expires_ms,
                            profile.platform,
                        );
                        if stored.save(path).is_ok() {
                            seen = fingerprint(path).ok();
                            tracing::info!(
                                gateway = %endpoint,
                                "已为当前有效会话自动获取并持久化 30 天免密续期凭证"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            gateway = %endpoint,
                            %error,
                            "当前网关或策略未签发 passportToken，保留 SID 会话"
                        );
                    }
                }
            }
            tracing::info!(
                gateway = %endpoint,
                passport_token_ready = stored.passport_token.is_some(),
                "网关登录会话验证通过"
            );
            Ok(RestoredSession {
                auth,
                configuration,
                material,
                seen,
            })
        }
        Err(error) => {
            if stored.passport_token.is_some() && should_attempt_passport_recovery(&error) {
                tracing::info!(
                    gateway = %endpoint,
                    "已保存的 SID 会话已过期，正在尝试使用 30 天免密凭证静默续期…"
                );
                match recover_with_passport_token(
                    endpoint,
                    path,
                    &stored,
                    transport_config,
                    underlay,
                    pins,
                )
                .await
                {
                    Ok(recovered) => return Ok(recovered),
                    Err(recover_error) => {
                        tracing::warn!(
                            gateway = %endpoint,
                            %recover_error,
                            "30 天免密凭证静默续期未通过，需重新进行网页登录"
                        );
                    }
                }
            }
            Err(error.into())
        }
    }
}

fn fingerprint(path: &Path) -> io::Result<u64> {
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    std::fs::read(path)?.hash(&mut hash);
    Ok(hash.finish())
}

async fn run(
    cli: &Cli,
    stop: watch::Sender<bool>,
    receiver: watch::Receiver<bool>,
) -> Result<(), Error> {
    let endpoint = GatewayEndpoint::new(cli.host.clone().expect("clap requires host"), cli.port)?;
    let path = cli.session_file.as_deref().expect("clap requires session");
    let credentials = listeners::credentials(cli.proxy_auth)?;
    load_session(path, &endpoint)?;
    if cli.check {
        emit(
            "config_valid",
            json!({"tun":cli.tun, "session_verified_online":false}),
        )?;
        return Ok(());
    }
    emit(
        "starting",
        json!({"mode":if cli.tun {"tun"} else {"proxy"}}),
    )?;
    tracing::info!(
        gateway = %endpoint,
        mode = if cli.tun { "tun" } else { "proxy" },
        l3_keepalive = cli.l3_keepalive,
        "核心正在启动连接"
    );
    let underlay = UnderlayOptions {
        local_address: cli.bind_address,
        interface: cli.bind_interface.clone(),
    };
    let transport_config = ReqwestTransportConfig {
        tls_policy: tls(cli.insecure_tls),
        timeout: Duration::from_secs(cli.http_timeout_seconds),
        max_response_body: 32 * 1024 * 1024,
    };
    let gateway_addresses = if cli.tun {
        tokio::net::lookup_host((endpoint.host(), endpoint.port()))
            .await?
            .collect::<Vec<_>>()
    } else {
        vec![]
    };
    let pins = if cli.tun {
        vec![(endpoint.host().to_owned(), gateway_addresses.clone())]
    } else {
        vec![]
    };
    emit("progress", json!({"stage":"session"}))?;
    let RestoredSession {
        auth,
        configuration,
        material,
        seen,
    } = restore_or_recover(&endpoint, path, &transport_config, &underlay, &pins).await?;
    let config = AtrustClientConfig::new(endpoint.clone(), tls(cli.insecure_node_tls))
        .with_underlay(Arc::new(hermes_transport::SystemUnderlay::new(
            underlay.clone(),
        )));
    emit("progress", json!({"stage":"resources"}))?;
    let preparation = if cli.tun {
        let resources = auth.client_resource(&configuration).await?;
        Some(
            tun::prepare(
                cli,
                &endpoint,
                resources,
                &gateway_addresses,
                underlay.clone(),
                config.clone(),
            )
            .await?,
        )
    } else {
        None
    };
    if let Some(prepared) = &preparation {
        emit(
            "route_plan",
            json!({"plan":prepared.plan, "policy_routing":prepared.baseline.policy_routing, "dry_run":cli.dry_run}),
        )?;
        if cli.dry_run {
            return Ok(());
        }
        if prepared.baseline.policy_routing {
            return Err(
                "automatic TUN activation refused: nonstandard Linux policy routing".into(),
            );
        }
        if prepared.plan.routes.is_empty() {
            return Err("no TUN routes remain after exclusions".into());
        }
    }
    if *receiver.borrow() {
        return Ok(());
    }
    let config = preparation
        .as_ref()
        .map(|p| p.config.clone())
        .unwrap_or(config);
    let runtime = AtrustClient::start(auth, configuration, material, config).await?;
    let result = async {
        emit("progress", json!({"stage":"listeners"}))?;
        let listeners = Listeners::bind(runtime.clone(), cli, &underlay, credentials).await?;
        let serving = serve(
            cli,
            runtime.clone(),
            &listeners,
            preparation,
            &endpoint,
            &transport_config,
            &underlay,
            seen,
            stop,
            receiver,
        )
        .await;
        let notification = emit("stopping", json!({}));
        let cleanup = listeners.shutdown().await;
        serving
            .and(cleanup.map_err(Into::into))
            .and(notification.map_err(Into::into))
    }
    .await;
    runtime.shutdown().await;
    result
}

fn format_ports(min: u16, max: u16) -> String {
    if (min == 0 || min == 1) && max == 65535 {
        "*".into()
    } else if min == max {
        min.to_string()
    } else {
        format!("{min}-{max}")
    }
}

fn format_ip_range(min: std::net::Ipv4Addr, max: std::net::Ipv4Addr) -> String {
    if min == max {
        return min.to_string();
    }
    let start = u32::from(min);
    let end = u32::from(max);
    let span = end.saturating_sub(start);
    let size = u64::from(span) + 1;
    if size.is_power_of_two() {
        let host_bits = size.trailing_zeros();
        let mask = if host_bits >= 32 {
            0
        } else {
            !((1u32 << host_bits) - 1)
        };
        if (start & mask) == start {
            return format!("{min}/{}", 32 - host_bits);
        }
    }
    format!("{min}-{max}")
}

fn emit_resources(resources: &atrust_auth::ClientResources) -> io::Result<()> {
    const MAX_ITEMS: usize = 300;
    let total = resources.domain_resources.len() + resources.ip_resources.len();
    let mut items = Vec::with_capacity(total.min(MAX_ITEMS));
    for item in &resources.domain_resources {
        if items.len() >= MAX_ITEMS {
            break;
        }
        items.push(json!({
            "kind": "domain",
            "target": item.host,
            "ports": format_ports(item.port_min, item.port_max),
            "protocol": item.protocol.as_str(),
            "app_id": item.app_id,
            "tcp_prefers_l3": item.tcp_prefers_l3,
        }));
    }
    for item in &resources.ip_resources {
        if items.len() >= MAX_ITEMS {
            break;
        }
        items.push(json!({
            "kind": "ip",
            "target": format_ip_range(item.ip_min, item.ip_max),
            "ports": format_ports(item.port_min, item.port_max),
            "protocol": item.protocol.as_str(),
            "app_id": item.app_id,
            "tcp_prefers_l3": item.tcp_prefers_l3,
        }));
    }
    emit("resources", json!({ "total": total, "items": items }))
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    cli: &Cli,
    runtime: Arc<AtrustClient>,
    listeners: &Listeners,
    preparation: Option<tun::Preparation>,
    endpoint: &GatewayEndpoint,
    transport_config: &ReqwestTransportConfig,
    underlay: &UnderlayOptions,
    seen: Option<u64>,
    stop: watch::Sender<bool>,
    receiver: watch::Receiver<bool>,
) -> Result<(), Error> {
    let initial_resources = runtime.resources().await;
    let ready = |tun: serde_json::Value| -> io::Result<()> {
        let addrs = listeners.addresses();
        let pac = listeners.pac_url();
        tracing::info!(
            mode = if cli.tun { "tun" } else { "proxy" },
            socks5 = addrs
                .get("socks5")
                .and_then(|v| v.as_str())
                .unwrap_or("disabled"),
            http = addrs
                .get("http")
                .and_then(|v| v.as_str())
                .unwrap_or("disabled"),
            pac_url = pac.as_deref().unwrap_or("disabled"),
            ip_resources = initial_resources.resources().ip_resources.len(),
            domain_resources = initial_resources.resources().domain_resources.len(),
            "核心服务已就绪并开始转发授权流量"
        );
        emit(
            "ready",
            json!({
                "mode": if cli.tun { "tun" } else { "proxy" },
                "listeners": addrs,
                "pac_url": pac,
                "tun": tun,
                "proxy_auth": cli.proxy_auth
            }),
        )?;
        let _ = emit_resources(initial_resources.resources());
        if let Some(seconds) = cli.run_seconds {
            let stop = stop.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(u64::from(seconds))).await;
                stop.send_replace(true);
            });
        }
        Ok(())
    };
    let monitor = monitor(
        cli,
        runtime.clone(),
        listeners,
        endpoint,
        transport_config,
        underlay,
        seen,
        receiver.clone(),
    );
    if let Some(mut prepared) = preparation {
        if !hermes_tun::same_tun_policy(
            &prepared.resources,
            runtime.resources().await.resources(),
            &prepared.plan,
        ) {
            return Err("resources changed during preparation; restart core".into());
        }
        let l3 = runtime
            .connect_node_group(&prepared.plan.node_group)
            .await?;
        prepared
            .exclusions
            .push(hermes_tun::Ipv4Net::from(l3.vip()));
        let plan = hermes_tun::plan_routes(
            &prepared.resources,
            &prepared.plan.node_group,
            &cli.include,
            &prepared.exclusions,
        )?;
        let name = format!("hermes-{:08x}", rand::random::<u32>());
        let tun_info = json!({"name":name, "vip":l3.vip().to_string(), "mtu":cli.mtu, "route_count":plan.routes.len(), "node_group":plan.node_group});
        let task = hermes_tun::run_with_ready(
            runtime.clone(),
            l3,
            plan,
            prepared.baseline,
            hermes_tun::TunOptions {
                name,
                mtu: cli.mtu,
                run_for: None,
            },
            control::stopped(receiver),
            || ready(tun_info),
        );
        tokio::pin!(task);
        tokio::select! {
            result = &mut task => result.map_err(Into::into),
            result = monitor => {
                stop.send_replace(true);
                // Never drop an active TUN future: await route/device cleanup.
                let cleanup = task.await;
                result.and(cleanup.map_err(Into::into))
            }
        }
    } else {
        ready(serde_json::Value::Null)?;
        if cli.l3_keepalive {
            let keepalive = keepalive::run(
                runtime.clone(),
                cli.keepalive_data_seconds,
                cli.keepalive_target,
                receiver.clone(),
            );
            tokio::pin!(monitor);
            tokio::pin!(keepalive);
            tokio::select! {
                result = &mut monitor => {
                    stop.send_replace(true);
                    keepalive.await;
                    result
                }
                () = &mut keepalive => monitor.await,
            }
        } else {
            monitor.await
        }
    }
}

async fn try_live_passport_recovery(
    cli: &Cli,
    runtime: &Arc<AtrustClient>,
    endpoint: &GatewayEndpoint,
    transport_config: &ReqwestTransportConfig,
    underlay: &UnderlayOptions,
) -> Result<Option<u64>, Error> {
    let path = cli.session_file.as_deref().expect("session path");
    let stored = load_session(path, endpoint)?;
    if stored.passport_token.is_none() {
        return Err("no passportToken persisted for live silent renewal".into());
    }
    tracing::info!(
        gateway = %endpoint,
        "检测到运行期会话到期，正在使用 30 天免密凭证自动续期…"
    );
    let recovered =
        recover_with_passport_token(endpoint, path, &stored, transport_config, underlay, &[])
            .await?;
    if !cli.tun {
        runtime
            .replace_session(recovered.auth, recovered.configuration, recovered.material)
            .await?;
        tracing::info!(
            gateway = %endpoint,
            "免密会话热切换完成，代理与隧道连接将继续保持在线"
        );
    }
    Ok(recovered.seen)
}

#[allow(clippy::too_many_arguments)]
async fn monitor(
    cli: &Cli,
    runtime: Arc<AtrustClient>,
    listeners: &Listeners,
    endpoint: &GatewayEndpoint,
    transport_config: &ReqwestTransportConfig,
    underlay: &UnderlayOptions,
    mut seen: Option<u64>,
    receiver: watch::Receiver<bool>,
) -> Result<(), Error> {
    let stop = control::stopped(receiver);
    tokio::pin!(stop);
    let mut events = runtime.events();
    let mut poll = tokio::time::interval(Duration::from_secs(cli.session_poll_seconds.max(1)));
    let mut health = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            biased;
            result = &mut stop => return result.map_err(Into::into),
            _ = health.tick() => {
                if listeners.is_finished() { return Err("local listener terminated unexpectedly".into()); }
                let (tx_bytes, rx_bytes) = listeners.traffic_snapshot();
                let _ = emit("stats", json!({ "tx_bytes": tx_bytes, "rx_bytes": rx_bytes }));
            }
            delivery = events.recv() => match delivery {
                Some(EventDelivery::Event(event)) => match &*event {
                    HermesEvent::SessionInvalidated { reason } => {
                        tracing::warn!(%reason, "网关通知当前 SID 会话已失效");
                        let recovery = tokio::select! {
                            result = &mut stop => return result.map_err(Into::into),
                            result = try_live_passport_recovery(
                                cli,
                                &runtime,
                                endpoint,
                                transport_config,
                                underlay,
                            ) => result,
                        };
                        match recovery {
                            Ok(next_seen) => {
                                seen = next_seen;
                                if cli.tun {
                                    emit("restart_required", json!({"reason":"session_renewed_restart"}))?;
                                    return Err("TUN session renewed via passportToken; restart required".into());
                                }
                                emit("session_reloaded", json!({"source":"passport_token"}))?;
                            }
                            Err(error) => {
                                tracing::warn!(%error, "运行期免密自动续期未成功，需要用户重新登录");
                                emit("authentication_required", json!({"action":if cli.tun {"login_and_restart"} else {"replace_session_file"}}))?;
                            }
                        }
                    }
                    HermesEvent::ResourcePublished { generation, ip_resources, domain_resources, node_groups } => {
                        tracing::info!(
                            generation,
                            ip_resources,
                            domain_resources,
                            node_groups,
                            "已刷新网关授权资源表"
                        );
                        let snapshot = runtime.resources().await;
                        let _ = emit_resources(snapshot.resources());
                    }
                    HermesEvent::L3SessionEstablished { node_group_id, node_host, node_port, vip } => {
                        tracing::info!(
                            node_group = %node_group_id,
                            node = %format!("{node_host}:{node_port}"),
                            %vip,
                            "L3 隧道会话已建立"
                        );
                    }
                    HermesEvent::L3VipChanged { node_group_id, previous, current } => {
                        tracing::warn!(
                            node_group = %node_group_id,
                            %previous,
                            %current,
                            "L3 虚拟 IP 已变更"
                        );
                    }
                    HermesEvent::L3Reconnecting { node_group_id, reason, remaining_retries } => {
                        tracing::warn!(
                            node_group = %node_group_id,
                            reason,
                            remaining_retries,
                            "L3 隧道连接中断，正在尝试重连"
                        );
                    }
                    HermesEvent::ResourceRefreshFailed { consecutive_failures, error, .. } => {
                        tracing::warn!(
                            consecutive_failures,
                            %error,
                            "网关授权资源定时刷新失败，暂继续使用上一版资源缓存"
                        );
                    }
                    _ => {}
                },
                Some(EventDelivery::Lagged {skipped}) => {
                    // Proxy connections do not depend on event delivery. A burst
                    // of flow diagnostics must not terminate a healthy service.
                    // TUN independently enforces its stricter event contract.
                    tracing::warn!(skipped, "core event observer lagged");
                    if runtime.check_session().await.is_err() {
                        match try_live_passport_recovery(
                            cli,
                            &runtime,
                            endpoint,
                            transport_config,
                            underlay,
                        )
                        .await
                        {
                            Ok(next_seen) => {
                                seen = next_seen;
                                if cli.tun {
                                    emit("restart_required", json!({"reason":"session_renewed_restart"}))?;
                                    return Err("TUN session renewed via passportToken; restart required".into());
                                }
                                emit("session_reloaded", json!({"source":"passport_token"}))?;
                            }
                            Err(_) => {
                                emit("authentication_required", json!({"action":if cli.tun {"login_and_restart"} else {"replace_session_file"}}))?;
                            }
                        }
                    }
                }
                None => return Err("core lifecycle event stream closed".into()),
            },
            _ = poll.tick(), if cli.session_poll_seconds != 0 => {
                let path = cli.session_file.as_deref().expect("session path");
                let current = fingerprint(path).ok();
                if current.is_none() || current == seen { continue; }
                seen = current;
                if cli.tun {
                    emit("restart_required", json!({"reason":"session_file_changed"}))?;
                    return Err("TUN session file changed; restart with new session".into());
                }
                let replacement = async {
                    let restored = restore_or_recover(
                        endpoint,
                        path,
                        transport_config,
                        underlay,
                        &[],
                    )
                    .await?;
                    runtime
                        .replace_session(restored.auth, restored.configuration, restored.material)
                        .await?;
                    Ok::<_, Error>(restored.seen)
                };
                let result = tokio::select! {
                    result = &mut stop => return result.map_err(Into::into),
                    result = replacement => result,
                };
                match result {
                    Ok(next_seen) => {
                        if let Some(updated_seen) = next_seen {
                            seen = Some(updated_seen);
                        }
                        tracing::info!("检测到会话文件更新，已完成热加载");
                        emit("session_reloaded", json!({}))?;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "session reload rejected; retaining current session");
                        emit("session_reload_rejected", json!({"code":"invalid_session"}))?;
                    }
                }
            }
        }
    }
}

mod cli;
mod control;
mod events;
mod keepalive;
mod listeners;
mod tun;

use std::hash::{Hash, Hasher};
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use atrust_auth::{
    AuthClient, AuthConfigOptions, AuthConfiguration, SessionMaterial, StoredSession,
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
    let logger = hermes_logging::LoggerConfig {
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

fn load_session(path: &Path, endpoint: &GatewayEndpoint) -> Result<StoredSession, Error> {
    let stored = StoredSession::load(path)?;
    stored.ensure_gateway(endpoint)?;
    stored.to_material()?;
    Ok(stored)
}

async fn restore(
    auth: &AuthClient,
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    path: &Path,
) -> Result<(AuthConfiguration, SessionMaterial), Error> {
    let stored = load_session(path, endpoint)?;
    transport.import_gateway_cookies(
        &url::Url::parse(&format!("https://{endpoint}/"))?,
        &stored.gateway_cookies(),
    )?;
    let configuration = auth
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    auth.online_info(&configuration).await?;
    Ok((configuration, stored.to_material()?))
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
    let seen = fingerprint(path).ok();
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
    let transport = Arc::new(ReqwestTransport::new_with_pinned_underlay(
        &transport_config,
        &underlay,
        &pins,
    )?);
    let auth = Arc::new(AuthClient::new(endpoint.clone(), transport.clone()));
    emit("progress", json!({"stage":"session"}))?;
    let (configuration, material) = restore(&auth, &transport, &endpoint, path).await?;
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
        emit(
            "ready",
            json!({
                "mode": if cli.tun { "tun" } else { "proxy" },
                "listeners": listeners.addresses(),
                "pac_url": listeners.pac_url(),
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
                Some(EventDelivery::Event(event)) if matches!(*event, HermesEvent::SessionInvalidated {..}) => {
                    emit("authentication_required", json!({"action":if cli.tun {"login_and_restart"} else {"replace_session_file"}}))?;
                }
                Some(EventDelivery::Event(event)) if matches!(*event, HermesEvent::ResourcePublished {..}) => {
                    let snapshot = runtime.resources().await;
                    let _ = emit_resources(snapshot.resources());
                }
                Some(EventDelivery::Lagged {skipped}) => {
                    // Proxy connections do not depend on event delivery. A burst
                    // of flow diagnostics must not terminate a healthy service.
                    // TUN independently enforces its stricter event contract.
                    tracing::warn!(skipped, "core event observer lagged");
                    if runtime.check_session().await.is_err() {
                        emit("authentication_required", json!({"action":if cli.tun {"login_and_restart"} else {"replace_session_file"}}))?;
                    }
                }
                None => return Err("core lifecycle event stream closed".into()),
                _ => {}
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
                    let transport = Arc::new(ReqwestTransport::new_with_underlay(transport_config, underlay)?);
                    let auth = Arc::new(AuthClient::new(endpoint.clone(), transport.clone()));
                    let (configuration, material) = restore(&auth, &transport, endpoint, path).await?;
                    runtime.replace_session(auth, configuration, material).await?;
                    Ok::<_, Error>(())
                };
                let result = tokio::select! {
                    result = &mut stop => return result.map_err(Into::into),
                    result = replacement => result,
                };
                match result {
                    Ok(()) => emit("session_reloaded", json!({}))?,
                    Err(error) => {
                        tracing::warn!(%error, "session reload rejected; retaining current session");
                        emit("session_reload_rejected", json!({"code":"invalid_session"}))?;
                    }
                }
            }
        }
    }
}

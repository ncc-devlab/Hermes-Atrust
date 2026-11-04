use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use atrust_client::AtrustClient;
use atrust_l3::L3Session;

use crate::{NetworkState, RoutePlan};

#[derive(Clone, Debug)]
pub struct TunOptions {
    /// Fresh, unique name. Existing interfaces must never be reused.
    pub name: String,
    pub mtu: u16,
    pub run_for: Option<Duration>,
}

pub async fn run(
    client: Arc<AtrustClient>,
    session: Arc<L3Session>,
    plan: RoutePlan,
    baseline: NetworkState,
    options: TunOptions,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    run_with_ready(
        client,
        session,
        plan,
        baseline,
        options,
        shutdown,
        || Ok(()),
    )
    .await
}

/// Invokes `ready` only after the device and all routes are installed. A failed
/// notification follows the same awaited route cleanup as a runtime failure.
#[cfg(any(target_os = "linux", windows))]
pub async fn run_with_ready(
    client: Arc<AtrustClient>,
    session: Arc<L3Session>,
    plan: RoutePlan,
    baseline: NetworkState,
    options: TunOptions,
    shutdown: impl Future<Output = io::Result<()>>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use crate::RouteLease;
    use atrust_client::{EventDelivery, HermesEvent};
    use tokio::task::JoinSet;

    if !(576..=1400).contains(&options.mtu) {
        return Err(io::Error::other("TUN MTU must be between 576 and 1400"));
    }
    if session.is_closed() {
        return Err(io::Error::other("L3 session closed before TUN activation"));
    }
    if baseline.policy_routing {
        return Err(io::Error::other(
            "nonstandard Linux policy routing detected; automatic TUN activation is disabled; use an isolated network namespace or configure proxy bypass first",
        ));
    }
    if baseline.interfaces.contains(&options.name) {
        return Err(io::Error::other(
            "refusing to reuse an existing TUN interface",
        ));
    }
    if baseline
        .exclusions()
        .iter()
        .any(|net| net.contains(&session.vip()))
    {
        return Err(io::Error::other(
            "L3 VIP overlaps a protected local network/address",
        ));
    }
    if plan.routes.is_empty() || plan.routes.iter().any(|net| net.contains(&session.vip())) {
        return Err(io::Error::other(
            "empty route plan or VIP not excluded from routes",
        ));
    }
    let before_create = NetworkState::read(None).await?;
    if !baseline.same_routing(&before_create) {
        return Err(io::Error::other(
            "network changed during TUN preparation; rerun the route preview",
        ));
    }
    let snapshot = client.resources().await;
    let epoch = client.session_epoch();
    let vip = session.vip();
    let mut events = client.events();
    let name = options.name.clone();
    let device = tokio::task::spawn_blocking(move || {
        let builder = tun_rs::DeviceBuilder::new().name(name).mtu(options.mtu);
        #[cfg(target_os = "linux")]
        let builder = builder.ipv4(vip, 32, None);
        #[cfg(windows)]
        let builder = builder
            .wintun_file(
                std::env::current_exe()?
                    .with_file_name("wintun.dll")
                    .to_string_lossy()
                    .into_owned(),
            )
            .delete_driver(false);
        // Creating the sync device does not need a Tokio reactor; wrapping it
        // happens on the runtime thread below.
        builder.build_sync()
    })
    .await
    .map_err(io::Error::other)??;
    let device = Arc::new(tun_rs::AsyncDevice::new(device)?);
    #[cfg(windows)]
    crate::platform::prepare_windows_interface(&options.name, device.if_index()?, vip).await?;
    let mut lease = RouteLease::start(options.name.clone(), device.if_index()?, vip, &plan).await?;
    if let Err(error) = lease.install().await {
        let cleanup = lease.close().await;
        return Err(io::Error::other(format!(
            "TUN route installation failed: {error}; cleanup: {cleanup:?}"
        )));
    }
    eprintln!(
        "TUN {} ready: VIP {vip}/32, MTU {}, {} routes; default route and DNS preserved",
        options.name,
        options.mtu,
        plan.routes.len()
    );
    let mut heartbeat = tokio::time::interval(Duration::from_secs(3));
    let mut check_network = tokio::time::interval(Duration::from_secs(5));
    let mut sends = JoinSet::new();
    let mut buffer = vec![0; 65535];
    let mut drops = 0u64;
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut failures = 0u64;
    let deadline = tokio::time::Instant::now()
        + options
            .run_for
            .unwrap_or(Duration::from_secs(365 * 24 * 3600));
    tokio::pin!(shutdown);
    let outcome = async {
        ready()?;
        loop {
            tokio::select! {
                biased;
                result = &mut shutdown => break result,
                _ = tokio::time::sleep_until(deadline) => break Ok(()),
                _ = heartbeat.tick() => { lease.heartbeat().await?; }
                _ = check_network.tick() => {
                    client.check_session().await.map_err(io::Error::other)?;
                    if session.vip()!=vip || client.session_epoch()!=epoch {
                        break Err(io::Error::other("TUN VIP/session changed; routes withdrawn; restart TUN"));
                    }
                    let current = NetworkState::read(Some(&options.name)).await?;
                    if !baseline.same_routing(&current) {
                        break Err(io::Error::other("network routes/interfaces changed; TUN routes withdrawn; rerun preview"));
                    }
                    let current = client.resources().await;
                    if current.resources() != snapshot.resources() {
                        break Err(io::Error::other("resource policy changed; TUN routes withdrawn; rerun preview"));
                    }
                }
                delivery = events.recv() => match delivery {
                    Some(EventDelivery::Lagged { .. }) | None => break Err(io::Error::other("TUN lifecycle events lost; withdrawing routes")),
                    Some(EventDelivery::Event(event)) => match &*event {
                        HermesEvent::L3VipChanged {..} | HermesEvent::SessionReplaced | HermesEvent::SessionInvalidated {..} =>
                            break Err(io::Error::other("TUN session/VIP invalidated; routes withdrawn; restart after login")),
                        _ => {}
                    }
                },
                packet = session.recv_packet() => {
                    let Some(packet) = packet else { break Err(io::Error::other("L3 session closed; TUN routes withdrawn")); };
                    if valid_inbound(&packet,vip) {
                        if device.send(&packet).await? != packet.len() { break Err(io::Error::other("short TUN write")); }
                        received += 1;
                    } else { drops+=1; }
                }
                result = sends.join_next(), if !sends.is_empty() => {
                    match result {
                        Some(Ok(Ok(_))) => sent += 1,
                        Some(Ok(Err(error))) => {
                            failures+=1;
                            if failures.is_power_of_two() { tracing::warn!(event="tun.send_failed", failures, %error); }
                        }
                        Some(Err(error)) => break Err(io::Error::other(error)),
                        None => {}
                    }
                }
                size = device.recv(&mut buffer) => {
                    let size = size?;
                    let packet = &buffer[..size];
                    let flow = if valid_outbound(packet,vip,options.mtu,&plan) { atrust_l3::parse_ipv4_flow(packet).ok() } else {None};
                    if let Some(flow) = flow && sends.len()<64 {
                        let protocol = atrust_auth::FlowProtocol::from_number(flow.protocol.as_u8()).expect("IPv4 supported protocol");
                        let route = client.route(&flow.dst_addr.to_string(),flow.dst_port,protocol).await;
                        if route.is_some_and(|r|r.node_group_id==plan.node_group) {
                            let client = client.clone(); let packet = packet.to_vec();
                            sends.spawn(async move { client.send_ipv4(&packet).await });
                            continue;
                        }
                    }
                    drops+=1;
                    tracing::debug!(event="tun.outbound_rejected", packet_len=size, mtu=options.mtu, %vip,
                        flow=?atrust_l3::parse_ipv4_flow(packet));
                    if drops.is_power_of_two() { tracing::warn!(event="tun.packet_dropped",drops); }
                }
            }
        }
    }.await;
    sends.abort_all();
    while sends.join_next().await.is_some() {}
    let cleanup = lease.close().await;
    drop(device);
    eprintln!(
        "TUN stopped: {sent} packets sent, {received} received, {drops} dropped, {failures} send failures"
    );
    match (outcome, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "{error}; route cleanup: {cleanup}"
        ))),
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub async fn run_with_ready(
    _: Arc<AtrustClient>,
    _: Arc<L3Session>,
    _: RoutePlan,
    _: NetworkState,
    _: TunOptions,
    _: impl Future<Output = io::Result<()>>,
    _: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native TUN supports Linux and Windows",
    ))
}

fn valid_outbound(packet: &[u8], vip: std::net::Ipv4Addr, mtu: u16, plan: &RoutePlan) -> bool {
    packet.len() <= mtu as usize
        && valid_ipv4(packet)
        && atrust_l3::parse_ipv4_flow(packet).is_ok_and(|flow| {
            flow.src_addr == vip && plan.routes.iter().any(|r| r.contains(&flow.dst_addr))
        })
}

fn valid_inbound(packet: &[u8], vip: std::net::Ipv4Addr) -> bool {
    valid_ipv4(packet) && atrust_l3::parse_ipv4_flow(packet).is_ok_and(|flow| flow.dst_addr == vip)
}

fn valid_ipv4(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[0] >> 4 == 4
        && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn packet(size: usize) -> Vec<u8> {
        let mut packet = vec![0; size];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 8, 0, 7]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 77]);
        packet[20..24].copy_from_slice(&[0xc0, 0, 0, 53]);
        packet
    }

    #[test]
    fn packet_boundary_rejects_wrong_sources_fragments_and_mtu_overflow() {
        let vip = Ipv4Addr::new(10, 8, 0, 7);
        let plan = RoutePlan {
            node_group: "g".into(),
            routes: vec!["203.0.113.77/32".parse().unwrap()],
            excluded: vec![],
            domain_resources: 0,
        };
        assert!(valid_outbound(&packet(1400), vip, 1400, &plan));
        assert!(!valid_outbound(&packet(1401), vip, 1400, &plan));
        let mut bad = packet(28);
        bad[12] = 11;
        assert!(!valid_outbound(&bad, vip, 1400, &plan));
        bad = packet(28);
        bad[16] = 202;
        assert!(!valid_outbound(&bad, vip, 1400, &plan));
        bad = packet(28);
        bad[6] = 0x20;
        assert!(!valid_outbound(&bad, vip, 1400, &plan));
        bad = packet(28);
        bad[3] = 27;
        assert!(!valid_outbound(&bad, vip, 1400, &plan));
        bad = packet(28);
        bad[0] = 0x65;
        assert!(!valid_outbound(&bad, vip, 1400, &plan));
    }

    #[test]
    fn inbound_requires_the_current_vip_and_a_complete_packet() {
        let vip = Ipv4Addr::new(10, 8, 0, 7);
        let mut inbound = packet(28);
        assert!(!valid_inbound(&inbound, vip));
        inbound[16..20].copy_from_slice(&vip.octets());
        assert!(valid_inbound(&inbound, vip));
        assert!(!valid_inbound(&inbound[..27], vip));
    }
}

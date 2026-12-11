use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use atrust_client::AtrustClient;
use atrust_l3::{FlowKey, Ipv4Flow, L3Session};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::{NetworkState, RoutePlan};

const OUTBOUND_QUEUE_BUDGET: usize = 1024;
const MAX_ACTIVE_FLOW_WORKERS: usize = 512;
const FLOW_WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct TunOptions {
    /// Fresh, unique name. Existing interfaces must never be reused.
    pub name: String,
    pub mtu: u16,
    pub run_for: Option<Duration>,
}

/// Categorized packet filter and queue drop counters for TUN diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DropStats {
    pub inbound_invalid: u64,
    pub inbound_wrong_dst: u64,
    pub outbound_non_ipv4: u64,
    pub outbound_mtu_exceeded: u64,
    pub outbound_invalid: u64,
    pub outbound_wrong_src: u64,
    pub outbound_unrouted: u64,
    pub outbound_unauthorized: u64,
    pub outbound_queue_full: u64,
}

impl DropStats {
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.inbound_invalid
            + self.inbound_wrong_dst
            + self.outbound_non_ipv4
            + self.outbound_mtu_exceeded
            + self.outbound_invalid
            + self.outbound_wrong_src
            + self.outbound_unrouted
            + self.outbound_unauthorized
            + self.outbound_queue_full
    }
}

impl fmt::Display for DropStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = [
            ("in_invalid", self.inbound_invalid),
            ("in_wrong_dst", self.inbound_wrong_dst),
            ("out_non_ipv4", self.outbound_non_ipv4),
            ("out_mtu", self.outbound_mtu_exceeded),
            ("out_invalid", self.outbound_invalid),
            ("out_wrong_src", self.outbound_wrong_src),
            ("out_unrouted", self.outbound_unrouted),
            ("out_unauthorized", self.outbound_unauthorized),
            ("out_queue_full", self.outbound_queue_full),
        ];
        let mut wrote = false;
        for (name, count) in fields {
            if count > 0 {
                if wrote {
                    f.write_str(", ")?;
                }
                write!(f, "{name}={count}")?;
                wrote = true;
            }
        }
        if !wrote {
            f.write_str("none")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct TunCounters {
    sent: AtomicU64,
    received: AtomicU64,
    failures: AtomicU64,
    inbound_invalid: AtomicU64,
    inbound_wrong_dst: AtomicU64,
    outbound_non_ipv4: AtomicU64,
    outbound_mtu_exceeded: AtomicU64,
    outbound_invalid: AtomicU64,
    outbound_wrong_src: AtomicU64,
    outbound_unrouted: AtomicU64,
    outbound_unauthorized: AtomicU64,
    outbound_queue_full: AtomicU64,
}

impl TunCounters {
    fn record_inbound_drop(&self, reason: InboundReject, packet_len: usize) {
        let count = match reason {
            InboundReject::Invalid => self.inbound_invalid.fetch_add(1, Ordering::Relaxed) + 1,
            InboundReject::WrongDst => self.inbound_wrong_dst.fetch_add(1, Ordering::Relaxed) + 1,
        };
        if count == 1 || count.is_power_of_two() {
            tracing::warn!(
                event = "tun.inbound_dropped",
                reason = reason.as_str(),
                reason_total = count,
                packet_len
            );
        }
    }

    fn record_outbound_drop(&self, reason: OutboundReject, packet_len: usize) {
        let counter = match reason {
            OutboundReject::NonIpv4 => &self.outbound_non_ipv4,
            OutboundReject::MtuExceeded => &self.outbound_mtu_exceeded,
            OutboundReject::Invalid => &self.outbound_invalid,
            OutboundReject::WrongSrc => &self.outbound_wrong_src,
            OutboundReject::Unrouted => &self.outbound_unrouted,
            OutboundReject::Unauthorized => &self.outbound_unauthorized,
            OutboundReject::QueueFull => &self.outbound_queue_full,
        };
        let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if matches!(reason, OutboundReject::NonIpv4) {
            tracing::debug!(
                event = "tun.outbound_non_ipv4",
                reason_total = count,
                packet_len
            );
        } else if count == 1 || count.is_power_of_two() {
            tracing::warn!(
                event = "tun.outbound_dropped",
                reason = reason.as_str(),
                reason_total = count,
                packet_len
            );
        }
    }

    fn record_send_failure(&self, error: &dyn fmt::Display) {
        let count = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if count == 1 || count.is_power_of_two() {
            tracing::warn!(event = "tun.send_failed", failures = count, %error);
        }
    }

    fn drop_stats(&self) -> DropStats {
        DropStats {
            inbound_invalid: self.inbound_invalid.load(Ordering::Relaxed),
            inbound_wrong_dst: self.inbound_wrong_dst.load(Ordering::Relaxed),
            outbound_non_ipv4: self.outbound_non_ipv4.load(Ordering::Relaxed),
            outbound_mtu_exceeded: self.outbound_mtu_exceeded.load(Ordering::Relaxed),
            outbound_invalid: self.outbound_invalid.load(Ordering::Relaxed),
            outbound_wrong_src: self.outbound_wrong_src.load(Ordering::Relaxed),
            outbound_unrouted: self.outbound_unrouted.load(Ordering::Relaxed),
            outbound_unauthorized: self.outbound_unauthorized.load(Ordering::Relaxed),
            outbound_queue_full: self.outbound_queue_full.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InboundReject {
    Invalid,
    WrongDst,
}

impl InboundReject {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "inbound_invalid",
            Self::WrongDst => "inbound_wrong_dst",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutboundReject {
    NonIpv4,
    MtuExceeded,
    Invalid,
    WrongSrc,
    Unrouted,
    Unauthorized,
    QueueFull,
}

impl OutboundReject {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NonIpv4 => "outbound_non_ipv4",
            Self::MtuExceeded => "outbound_mtu_exceeded",
            Self::Invalid => "outbound_invalid",
            Self::WrongSrc => "outbound_wrong_src",
            Self::Unrouted => "outbound_unrouted",
            Self::Unauthorized => "outbound_unauthorized",
            Self::QueueFull => "outbound_queue_full",
        }
    }
}

type QueuedPacket = (Vec<u8>, OwnedSemaphorePermit);

/// Per-flow FIFO outbound scheduler.
///
/// Packets sharing one five-tuple are serialized in arrival order on that
/// flow's dedicated worker, eliminating TCP segment/ACK reordering while still
/// allowing distinct flows to perform L3 flow authorization concurrently.
struct FlowDispatcher<S> {
    sender: Arc<S>,
    counters: Arc<TunCounters>,
    permits: Arc<Semaphore>,
    flows: HashMap<FlowKey, mpsc::UnboundedSender<QueuedPacket>>,
    workers: JoinSet<()>,
    max_flows: usize,
    idle_timeout: Duration,
}

trait PacketSender: Send + Sync + 'static {
    fn send(&self, packet: Vec<u8>) -> impl Future<Output = Result<(), String>> + Send;
}

impl PacketSender for AtrustClient {
    async fn send(&self, packet: Vec<u8>) -> Result<(), String> {
        self.send_ipv4(&packet)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

impl<S: PacketSender> FlowDispatcher<S> {
    fn new(
        sender: Arc<S>,
        counters: Arc<TunCounters>,
        queue_budget: usize,
        max_flows: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            sender,
            counters,
            permits: Arc::new(Semaphore::new(queue_budget.max(1))),
            flows: HashMap::new(),
            workers: JoinSet::new(),
            max_flows: max_flows.max(1),
            idle_timeout,
        }
    }

    fn enqueue(&mut self, flow_key: FlowKey, packet: Vec<u8>) -> Result<(), OutboundReject> {
        while self.workers.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            return Err(OutboundReject::QueueFull);
        };
        let mut item = (packet, permit);
        if let Some(tx) = self.flows.get(&flow_key) {
            match tx.send(item) {
                Ok(()) => return Ok(()),
                Err(closed) => {
                    item = closed.0;
                    self.flows.remove(&flow_key);
                }
            }
        }
        if self.flows.len() >= self.max_flows {
            self.flows.retain(|_, tx| !tx.is_closed());
            if self.flows.len() >= self.max_flows {
                return Err(OutboundReject::QueueFull);
            }
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<QueuedPacket>();
        tx.send(item).expect("fresh flow receiver is open");
        self.flows.insert(flow_key, tx);
        let sender = Arc::clone(&self.sender);
        let counters = Arc::clone(&self.counters);
        let idle_timeout = self.idle_timeout;
        self.workers.spawn(async move {
            loop {
                match tokio::time::timeout(idle_timeout, rx.recv()).await {
                    Ok(Some((packet, _permit))) => match sender.send(packet).await {
                        Ok(()) => {
                            counters.sent.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(error) => counters.record_send_failure(&error),
                    },
                    Ok(None) => break,
                    Err(_) => {
                        // Close first, then drain any packet sent immediately before close().
                        rx.close();
                        while let Some((packet, _permit)) = rx.recv().await {
                            match sender.send(packet).await {
                                Ok(()) => {
                                    counters.sent.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(error) => counters.record_send_failure(&error),
                            }
                        }
                        break;
                    }
                }
            }
        });
        Ok(())
    }

    async fn abort_and_drain(&mut self) {
        self.flows.clear();
        self.workers.abort_all();
        while self.workers.join_next().await.is_some() {}
    }

    #[cfg(test)]
    async fn flush_and_close(mut self) {
        self.flows.clear();
        while self.workers.join_next().await.is_some() {}
    }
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
    #[cfg(target_os = "linux")]
    {
        // Best-effort: suppress kernel IPv6 router-solicitation chatter on this
        // ephemeral IPv4-only split-TUN device without touching global sysctls.
        let _ = std::fs::write(
            format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", options.name),
            b"1\n",
        );
    }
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

    let counters = Arc::new(TunCounters::default());
    let deadline = tokio::time::Instant::now()
        + options
            .run_for
            .unwrap_or(Duration::from_secs(365 * 24 * 3600));
    tokio::pin!(shutdown);

    let outcome = match ready() {
        Err(error) => Err(error),
        Ok(()) => {
            let inbound_device = Arc::clone(&device);
            let inbound_session = Arc::clone(&session);
            let inbound_counters = Arc::clone(&counters);
            let mut inbound_task = tokio::spawn(async move {
                loop {
                    let Some(packet) = inbound_session.recv_packet().await else {
                        return Err::<(), io::Error>(io::Error::other(
                            "L3 session closed; TUN routes withdrawn",
                        ));
                    };
                    match inbound_ipv4(&packet, vip) {
                        Ok(trimmed) => {
                            if inbound_device.send(trimmed).await? != trimmed.len() {
                                return Err(io::Error::other("short TUN write"));
                            }
                            inbound_counters.received.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(reason) => inbound_counters.record_inbound_drop(reason, packet.len()),
                    }
                }
            });

            let outbound_device = Arc::clone(&device);
            let outbound_client = Arc::clone(&client);
            let outbound_counters = Arc::clone(&counters);
            let outbound_plan = plan.clone();
            let mtu = options.mtu;
            let mut outbound_task = tokio::spawn(async move {
                let mut buffer = vec![0u8; 65535];
                let mut dispatcher = FlowDispatcher::new(
                    Arc::clone(&outbound_client),
                    Arc::clone(&outbound_counters),
                    OUTBOUND_QUEUE_BUDGET,
                    MAX_ACTIVE_FLOW_WORKERS,
                    FLOW_WORKER_IDLE_TIMEOUT,
                );
                let result: io::Result<()> = async {
                    loop {
                        let size = outbound_device.recv(&mut buffer).await?;
                        let packet = &buffer[..size];
                        let (trimmed, flow) =
                            match classify_outbound(packet, vip, mtu, &outbound_plan) {
                                Ok(parsed) => parsed,
                                Err(reason) => {
                                    outbound_counters.record_outbound_drop(reason, size);
                                    continue;
                                }
                            };
                        let protocol =
                            atrust_auth::FlowProtocol::from_number(flow.protocol.as_u8())
                                .expect("IPv4 supported protocol");
                        let route = outbound_client
                            .route(&flow.dst_addr.to_string(), flow.dst_port, protocol)
                            .await;
                        if route.is_none_or(|r| r.node_group_id != outbound_plan.node_group) {
                            outbound_counters
                                .record_outbound_drop(OutboundReject::Unauthorized, size);
                            continue;
                        }
                        if let Err(reason) = dispatcher.enqueue(flow.flow_key(), trimmed.to_vec()) {
                            outbound_counters.record_outbound_drop(reason, size);
                        }
                    }
                }
                .await;
                dispatcher.abort_and_drain().await;
                result
            });

            let supervisor = async {
                let mut heartbeat = tokio::time::interval(Duration::from_secs(3));
                let mut check_network = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        biased;
                        result = &mut shutdown => break result,
                        _ = tokio::time::sleep_until(deadline) => break Ok(()),
                        _ = heartbeat.tick() => {
                            lease.heartbeat().await?;
                        }
                        _ = check_network.tick() => {
                            client.check_session().await.map_err(io::Error::other)?;
                            if session.vip() != vip || client.session_epoch() != epoch {
                                break Err(io::Error::other(
                                    "TUN VIP/session changed; routes withdrawn; restart TUN",
                                ));
                            }
                            let current = NetworkState::read(Some(&options.name)).await?;
                            if !baseline.same_routing(&current) {
                                break Err(io::Error::other(
                                    "network routes/interfaces changed; TUN routes withdrawn; rerun preview",
                                ));
                            }
                            let current = client.resources().await;
                            if !crate::same_tun_policy(
                                snapshot.resources(),
                                current.resources(),
                                &plan,
                            ) {
                                break Err(io::Error::other(
                                    "resource policy changed; TUN routes withdrawn; rerun preview",
                                ));
                            }
                        }
                        delivery = events.recv() => match delivery {
                            Some(EventDelivery::Lagged { .. }) | None => {
                                break Err(io::Error::other(
                                    "TUN lifecycle events lost; withdrawing routes",
                                ));
                            }
                            Some(EventDelivery::Event(event)) => match &*event {
                                HermesEvent::L3VipChanged { .. }
                                | HermesEvent::SessionReplaced
                                | HermesEvent::SessionInvalidated { .. } => {
                                    break Err(io::Error::other(
                                        "TUN session/VIP invalidated; routes withdrawn; restart after login",
                                    ));
                                }
                                _ => {}
                            },
                        },
                    }
                }
            };

            let result = tokio::select! {
                result = supervisor => result,
                joined = &mut inbound_task => {
                    joined.map_err(io::Error::other).and_then(|res| res)
                }
                joined = &mut outbound_task => {
                    joined.map_err(io::Error::other).and_then(|res| res)
                }
            };
            inbound_task.abort();
            outbound_task.abort();
            let _ = inbound_task.await;
            let _ = outbound_task.await;
            result
        }
    };

    let cleanup = lease.close().await;
    drop(device);
    let sent = counters.sent.load(Ordering::Relaxed);
    let received = counters.received.load(Ordering::Relaxed);
    let failures = counters.failures.load(Ordering::Relaxed);
    let drop_stats = counters.drop_stats();
    let drops = drop_stats.total();
    tracing::info!(
        event = "tun.stopped",
        sent,
        received,
        drops,
        failures,
        inbound_invalid = drop_stats.inbound_invalid,
        inbound_wrong_dst = drop_stats.inbound_wrong_dst,
        outbound_non_ipv4 = drop_stats.outbound_non_ipv4,
        outbound_mtu_exceeded = drop_stats.outbound_mtu_exceeded,
        outbound_invalid = drop_stats.outbound_invalid,
        outbound_wrong_src = drop_stats.outbound_wrong_src,
        outbound_unrouted = drop_stats.outbound_unrouted,
        outbound_unauthorized = drop_stats.outbound_unauthorized,
        outbound_queue_full = drop_stats.outbound_queue_full,
    );
    eprintln!(
        "TUN stopped: {sent} packets sent, {received} received, {drops} dropped ({drop_stats}), {failures} send failures"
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

fn classify_outbound<'a>(
    packet: &'a [u8],
    vip: Ipv4Addr,
    mtu: u16,
    plan: &RoutePlan,
) -> Result<(&'a [u8], Ipv4Flow), OutboundReject> {
    if packet.is_empty() {
        return Err(OutboundReject::Invalid);
    }
    if packet[0] >> 4 != 4 {
        return Err(OutboundReject::NonIpv4);
    }
    if packet.len() < 20 {
        return Err(OutboundReject::Invalid);
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || total_len != packet.len() {
        return Err(OutboundReject::Invalid);
    }
    if packet.len() > usize::from(mtu) {
        return Err(OutboundReject::MtuExceeded);
    }
    let Ok(flow) = atrust_l3::parse_ipv4_flow(packet) else {
        return Err(OutboundReject::Invalid);
    };
    if flow.src_addr != vip {
        return Err(OutboundReject::WrongSrc);
    }
    if !plan.routes.iter().any(|r| r.contains(&flow.dst_addr)) {
        return Err(OutboundReject::Unrouted);
    }
    Ok((packet, flow))
}

/// Validates an inbound IPv4 packet addressed to `vip` and strips any trailing
/// link-layer padding.
///
/// Unlike outbound authorization, inbound packets arrive over an already
/// authenticated L3 tunnel and are handed to the OS kernel TCP/IP stack, which
/// reassembles IPv4 fragments natively. Fragmented IPv4 packets addressed to
/// `vip` are therefore accepted here.
fn inbound_ipv4(packet: &[u8], vip: Ipv4Addr) -> Result<&[u8], InboundReject> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err(InboundReject::Invalid);
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || total_len > packet.len() {
        return Err(InboundReject::Invalid);
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if dst != vip {
        return Err(InboundReject::WrongDst);
    }
    Ok(&packet[..total_len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
            includes: vec![],
            excluded: vec![],
            domain_resources: 0,
        };
        assert!(classify_outbound(&packet(1400), vip, 1400, &plan).is_ok());
        assert_eq!(
            classify_outbound(&packet(1401), vip, 1400, &plan),
            Err(OutboundReject::MtuExceeded)
        );
        let mut bad = packet(28);
        bad[12] = 11;
        assert_eq!(
            classify_outbound(&bad, vip, 1400, &plan),
            Err(OutboundReject::WrongSrc)
        );
        bad = packet(28);
        bad[16] = 202;
        assert_eq!(
            classify_outbound(&bad, vip, 1400, &plan),
            Err(OutboundReject::Unrouted)
        );
        bad = packet(28);
        bad[6] = 0x20;
        assert_eq!(
            classify_outbound(&bad, vip, 1400, &plan),
            Err(OutboundReject::Invalid)
        );
        bad = packet(28);
        bad[3] = 27;
        assert_eq!(
            classify_outbound(&bad, vip, 1400, &plan),
            Err(OutboundReject::Invalid)
        );
        bad = packet(28);
        bad[0] = 0x65;
        assert_eq!(
            classify_outbound(&bad, vip, 1400, &plan),
            Err(OutboundReject::NonIpv4)
        );
    }

    #[test]
    fn inbound_requires_current_vip_accepts_fragments_and_trims_padding() {
        let vip = Ipv4Addr::new(10, 8, 0, 7);
        let mut inbound = packet(28);
        assert_eq!(inbound_ipv4(&inbound, vip), Err(InboundReject::WrongDst));
        inbound[16..20].copy_from_slice(&vip.octets());
        assert_eq!(inbound_ipv4(&inbound, vip), Ok(inbound.as_slice()));
        assert_eq!(
            inbound_ipv4(&inbound[..27], vip),
            Err(InboundReject::Invalid)
        );

        // Fragmented IPv4 segments from campus routers/gateways must reach the OS defragmenter.
        let mut first_frag = inbound.clone();
        first_frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(inbound_ipv4(&first_frag, vip), Ok(first_frag.as_slice()));
        let mut tail_frag = vec![0u8; 24];
        tail_frag[0] = 0x45;
        tail_frag[2..4].copy_from_slice(&24u16.to_be_bytes());
        tail_frag[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
        tail_frag[9] = 6;
        tail_frag[16..20].copy_from_slice(&vip.octets());
        assert_eq!(inbound_ipv4(&tail_frag, vip), Ok(tail_frag.as_slice()));

        // Minimum 46-byte Ethernet payload carrying a 40-byte TCP ACK is trimmed to IP total_len.
        let mut padded_ack = vec![0u8; 46];
        padded_ack[0] = 0x45;
        padded_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
        padded_ack[9] = 6;
        padded_ack[16..20].copy_from_slice(&vip.octets());
        assert_eq!(inbound_ipv4(&padded_ack, vip).unwrap().len(), 40);
    }

    struct RecordingSender {
        slow_flow: u8,
        delay: Duration,
        delivered: Mutex<Vec<(u8, u8)>>,
    }

    impl PacketSender for RecordingSender {
        async fn send(&self, packet: Vec<u8>) -> Result<(), String> {
            let flow_id = packet[0];
            let seq = packet[1];
            if flow_id == self.slow_flow && seq == 0 {
                tokio::time::sleep(self.delay).await;
            } else {
                tokio::task::yield_now().await;
            }
            self.delivered.lock().unwrap().push((flow_id, seq));
            Ok(())
        }
    }

    #[tokio::test]
    async fn flow_dispatcher_preserves_per_flow_fifo_without_cross_flow_head_of_line_blocking() {
        let sender = Arc::new(RecordingSender {
            slow_flow: 1,
            delay: Duration::from_millis(80),
            delivered: Mutex::new(Vec::new()),
        });
        let counters = Arc::new(TunCounters::default());
        let mut dispatcher = FlowDispatcher::new(
            Arc::clone(&sender),
            Arc::clone(&counters),
            128,
            16,
            Duration::from_millis(25),
        );

        let flow_a = FlowKey::new(4, 6, "10.8.0.7", 40001, "202.117.112.70", 443);
        let flow_b = FlowKey::new(4, 6, "10.8.0.7", 40002, "202.117.112.70", 443);

        for seq in 0..16u8 {
            dispatcher
                .enqueue(flow_a.clone(), vec![1, seq])
                .expect("enqueue flow A");
            dispatcher
                .enqueue(flow_b.clone(), vec![2, seq])
                .expect("enqueue flow B");
        }

        // Flow B must finish well before Flow A's 80ms initial auth delay completes.
        tokio::time::sleep(Duration::from_millis(30)).await;
        {
            let snapshot = sender.delivered.lock().unwrap();
            let b_seqs: Vec<u8> = snapshot
                .iter()
                .filter(|(flow, _)| *flow == 2)
                .map(|(_, seq)| *seq)
                .collect();
            assert_eq!(b_seqs, (0..16u8).collect::<Vec<_>>());
        }

        // Let workers hit idle retirement, then send more packets to verify race-free respawn.
        tokio::time::sleep(Duration::from_millis(90)).await;
        for seq in 16..24u8 {
            dispatcher
                .enqueue(flow_a.clone(), vec![1, seq])
                .expect("enqueue flow A after idle");
        }
        dispatcher.flush_and_close().await;

        let delivered = sender.delivered.lock().unwrap();
        let a_seqs: Vec<u8> = delivered
            .iter()
            .filter(|(flow, _)| *flow == 1)
            .map(|(_, seq)| *seq)
            .collect();
        let b_seqs: Vec<u8> = delivered
            .iter()
            .filter(|(flow, _)| *flow == 2)
            .map(|(_, seq)| *seq)
            .collect();
        assert_eq!(a_seqs, (0..24u8).collect::<Vec<_>>());
        assert_eq!(b_seqs, (0..16u8).collect::<Vec<_>>());
        assert_eq!(counters.sent.load(Ordering::Relaxed), 40);
        assert_eq!(counters.drop_stats().total(), 0);
    }

    #[tokio::test]
    async fn flow_dispatcher_reports_queue_full_when_budget_is_saturated() {
        let sender = Arc::new(RecordingSender {
            slow_flow: 1,
            delay: Duration::from_millis(200),
            delivered: Mutex::new(Vec::new()),
        });
        let counters = Arc::new(TunCounters::default());
        let mut dispatcher =
            FlowDispatcher::new(sender, Arc::clone(&counters), 3, 16, Duration::from_secs(1));
        let flow = FlowKey::new(4, 6, "10.8.0.7", 40001, "202.117.112.70", 443);
        for seq in 0..3u8 {
            assert!(dispatcher.enqueue(flow.clone(), vec![1, seq]).is_ok());
        }
        assert_eq!(
            dispatcher.enqueue(flow, vec![1, 3]),
            Err(OutboundReject::QueueFull)
        );
        dispatcher.abort_and_drain().await;
    }
}

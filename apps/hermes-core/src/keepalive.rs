//! Background 441 IPTUN (L3) keepalive for proxy modes.
//!
//! Server-side `cron_renew_session(7200)` (every 30m) and `cron_renew_vip`
//! (every 15m) only execute while an IPTUN session is open on port 441.
//! Optionally emits a minimal authorized TCP SYN probe every N seconds so
//! `sdp-tunproxy`'s ~1h data-idle timeout is also reset.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use atrust_auth::{ClientResources, ResourceProtocol};
use atrust_client::{AtrustClient, ClientError};
use tokio::sync::watch;

use crate::control;

pub async fn run(
    runtime: Arc<AtrustClient>,
    data_interval_seconds: u64,
    explicit_target: Option<SocketAddrV4>,
    receiver: watch::Receiver<bool>,
) {
    let stop_rx = receiver.clone();
    let stop = control::stopped(receiver);
    tokio::pin!(stop);

    let mut backoff = Duration::from_secs(5);
    let mut src_port: u16 = 49_152;
    let mut probes_sent: u64 = 0;

    loop {
        if *stop_rx.borrow() {
            break;
        }
        let snapshot = runtime.resources().await;
        let Some(node_group_id) = select_node_group(snapshot.resources()) else {
            tracing::warn!(event = "core.l3_keepalive.no_node_group");
            tokio::select! {
                _ = &mut stop => return,
                _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
            }
        };

        let session = tokio::select! {
            _ = &mut stop => return,
            result = runtime.connect_node_group(&node_group_id) => match result {
                Ok(session) => session,
                Err(ClientError::AuthenticationRequired) => {
                    tracing::warn!(
                        event = "core.l3_keepalive.auth_required",
                        "L3 保活检测到会话过期，等待主循环免密续期或关闭"
                    );
                    tokio::select! {
                        _ = &mut stop => return,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        event = "core.l3_keepalive.connect_failed",
                        node_group = %node_group_id,
                        backoff_secs = backoff.as_secs(),
                        %error
                    );
                    tokio::select! {
                        _ = &mut stop => return,
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                            continue;
                        }
                    }
                }
            }
        };

        backoff = Duration::from_secs(5);
        tracing::info!(
            event = "core.l3_keepalive.connected",
            node_group = %node_group_id,
            vip = %session.vip(),
            data_interval_seconds
        );

        let mut data_timer = (data_interval_seconds > 0)
            .then(|| tokio::time::interval(Duration::from_secs(data_interval_seconds)));
        if let Some(timer) = data_timer.as_mut() {
            // Delay the first data probe by one full interval; initial connect is already fresh.
            timer.reset();
        }

        loop {
            tokio::select! {
                biased;
                _ = &mut stop => {
                    runtime.reconnect(&node_group_id).await;
                    return;
                }
                packet = session.recv_packet() => {
                    if packet.is_none() {
                        tracing::info!(
                            event = "core.l3_keepalive.disconnected",
                            node_group = %node_group_id,
                            close_info = ?session.close_info()
                        );
                        break;
                    }
                }
                _ = async {
                    if let Some(timer) = data_timer.as_mut() {
                        timer.tick().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let current = runtime.resources().await;
                    let target = explicit_target.or_else(|| {
                        select_probe_target(current.resources(), &node_group_id)
                    });
                    let Some(target) = target else {
                        tracing::debug!(
                            event = "core.l3_keepalive.no_probe_target",
                            node_group = %node_group_id
                        );
                        continue;
                    };
                    let packet = build_tcp_syn(session.vip(), src_port, *target.ip(), target.port());
                    src_port = if src_port == u16::MAX { 49_152 } else { src_port + 1 };
                    match runtime.send_ipv4(&packet).await {
                        Ok(_) => {
                            probes_sent += 1;
                            tracing::info!(
                                event = "core.l3_keepalive.data_probe_sent",
                                node_group = %node_group_id,
                                target = %target,
                                probes_sent
                            );
                        }
                        Err(ClientError::AuthenticationRequired) => {
                            tracing::warn!(
                                event = "core.l3_keepalive.auth_required",
                                "L3 保活发包时会话过期，等待主循环免密续期后重连"
                            );
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(
                                event = "core.l3_keepalive.data_probe_failed",
                                node_group = %node_group_id,
                                target = %target,
                                %error
                            );
                            if session.is_closed() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = &mut stop => return,
            _ = tokio::time::sleep(backoff) => {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

fn select_node_group(resources: &ClientResources) -> Option<String> {
    if let Some(major) = resources
        .major_node_group_id
        .as_deref()
        .filter(|id| resources.node_groups.iter().any(|g| g.id == *id))
    {
        return Some(major.to_owned());
    }
    resources.node_groups.first().map(|g| g.id.clone())
}

fn select_probe_target(resources: &ClientResources, node_group_id: &str) -> Option<SocketAddrV4> {
    let mut fallback = None;
    for res in &resources.ip_resources {
        if res.node_group_id != node_group_id {
            continue;
        }
        if !matches!(res.protocol, ResourceProtocol::Tcp | ResourceProtocol::All) {
            continue;
        }
        let port = pick_port(res.port_min, res.port_max)?;
        let candidate = SocketAddrV4::new(res.ip_min, port);
        if res.ip_min == res.ip_max && matches!(port, 443 | 80) {
            return Some(candidate);
        }
        if fallback.is_none() {
            fallback = Some(candidate);
        }
    }
    fallback
}

fn pick_port(min: u16, max: u16) -> Option<u16> {
    if min == 0 && max == 0 {
        return Some(443);
    }
    let lo = min.min(max);
    let hi = min.max(max);
    if lo <= 443 && 443 <= hi {
        return Some(443);
    }
    if lo <= 80 && 80 <= hi {
        return Some(80);
    }
    (lo > 0).then_some(lo).or((hi > 0).then_some(hi))
}

/// Builds a minimal 40-byte IPv4 + TCP SYN packet (no payload).
fn build_tcp_syn(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&0x1234_5678_u32.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(5 << 4);
    tcp.push(0x02); // SYN
    tcp.extend_from_slice(&64_240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(&[0, 0]);

    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_sum = ones_complement_sum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());

    let total_len = (20 + tcp.len()) as u16;
    let mut packet = Vec::with_capacity(usize::from(total_len));
    packet.push(0x45);
    packet.push(0);
    packet.extend_from_slice(&total_len.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    packet.push(64);
    packet.push(6); // TCP
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    let ip_sum = ones_complement_sum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    packet.extend_from_slice(&tcp);
    packet
}

fn ones_complement_sum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atrust_auth::{DnsServers, IpResource, NodeGroup};

    #[test]
    fn syn_packet_has_valid_ipv4_and_tcp_headers() {
        let packet = build_tcp_syn(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(10, 1, 2, 3),
            443,
        );
        assert_eq!(packet.len(), 40);
        assert_eq!(packet[0], 0x45);
        assert_eq!(packet[9], 6);
        assert_eq!(ones_complement_sum(&packet[..20]), 0);
        assert_eq!(packet[33], 0x02);
    }

    #[test]
    fn prefers_single_ip_https_or_http_target() {
        let resources = ClientResources {
            ip_resources: vec![
                IpResource {
                    ip_min: Ipv4Addr::new(10, 0, 0, 0),
                    ip_max: Ipv4Addr::new(10, 0, 0, 255),
                    port_min: 1,
                    port_max: 65535,
                    protocol: ResourceProtocol::Tcp,
                    app_id: "a1".into(),
                    node_group_id: "g1".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                },
                IpResource {
                    ip_min: Ipv4Addr::new(10, 1, 2, 3),
                    ip_max: Ipv4Addr::new(10, 1, 2, 3),
                    port_min: 443,
                    port_max: 443,
                    protocol: ResourceProtocol::Tcp,
                    app_id: "a2".into(),
                    node_group_id: "g1".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                },
            ],
            domain_resources: vec![],
            node_groups: vec![NodeGroup {
                id: "g1".into(),
                addresses: vec![],
            }],
            major_node_group_id: Some("g1".into()),
            dns: DnsServers {
                primary: None,
                secondary: None,
            },
        };
        assert_eq!(
            select_probe_target(&resources, "g1"),
            Some(SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 443))
        );
    }
}

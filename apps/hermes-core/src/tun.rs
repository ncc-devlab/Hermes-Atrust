use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use atrust_auth::ClientResources;
use atrust_client::{AtrustClientConfig, L3NodeEndpoint};
use hermes_model::GatewayEndpoint;
use hermes_transport::{UnderlayDialer, UnderlayOptions};
use hermes_tun::{Ipv4Net, NetworkState, RoutePlan};

use crate::{Error, cli::Cli};

pub struct Preparation {
    pub baseline: NetworkState,
    pub resources: ClientResources,
    pub plan: RoutePlan,
    pub exclusions: Vec<Ipv4Net>,
    pub config: AtrustClientConfig,
}

/// Freeze names for every advertised group, including groups used only by
/// explicit proxies. All resolved endpoints are excluded from TUN routes.
#[derive(Debug)]
struct FrozenUnderlay {
    names: HashMap<(String, u16), Vec<SocketAddr>>,
    pinned: hermes_tun::PinnedUnderlay,
}

#[async_trait::async_trait]
impl UnderlayDialer for FrozenUnderlay {
    async fn connect(&self, host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
        if host.parse::<std::net::IpAddr>().is_ok() {
            return self.pinned.connect(host, port).await;
        }
        let addresses = self
            .names
            .get(&(host.to_owned(), port))
            .ok_or_else(|| io::Error::other("node name was not protected before TUN activation"))?;
        let mut error = io::Error::other("node name has no pinned addresses");
        for address in addresses {
            match self
                .pinned
                .connect(&address.ip().to_string(), address.port())
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(cause) => error = cause,
            }
        }
        Err(error)
    }
}

pub async fn prepare(
    cli: &Cli,
    endpoint: &GatewayEndpoint,
    resources: ClientResources,
    gateway_addresses: &[SocketAddr],
    underlay: UnderlayOptions,
    config: AtrustClientConfig,
) -> Result<Preparation, Error> {
    let baseline = NetworkState::read(None).await?;
    let mut groups: Vec<_> = resources
        .ip_resources
        .iter()
        .map(|r| r.node_group_id.clone())
        .collect();
    groups.sort();
    groups.dedup();
    let group = match &cli.node_group {
        Some(group) if groups.contains(group) => group.clone(),
        Some(_) => return Err("--node-group has no IP resources".into()),
        None if groups.len() == 1 => groups[0].clone(),
        _ => return Err(format!("select --node-group from IP resource groups: {groups:?}").into()),
    };
    let mut exclusions = baseline.exclusions();
    exclusions.extend(cli.exclude.iter().copied());
    let mut names = HashMap::new();
    let mut nodes = Vec::new();
    let mut selected = Vec::new();
    for (node_group, node) in resources.all_nodes(endpoint) {
        let addresses = tokio::net::lookup_host((node.host.as_str(), node.port))
            .await?
            .collect::<Vec<_>>();
        if node_group == group {
            selected.extend(addresses.iter().copied());
        }
        nodes.extend(addresses.iter().copied());
        names.insert((node.host.clone(), node.port), addresses);
    }
    for address in gateway_addresses.iter().chain(nodes.iter()) {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            exclusions.push(Ipv4Net::from(ip));
        }
    }
    selected.sort();
    selected.dedup();
    if selected.is_empty() {
        return Err("no usable endpoints for TUN node group".into());
    }
    let plan = hermes_tun::plan_routes(&resources, &group, &cli.include, &exclusions)?;
    let config = config
        .with_underlay(Arc::new(FrozenUnderlay {
            names,
            pinned: hermes_tun::PinnedUnderlay::new(nodes, underlay),
        }))
        .with_node_group_endpoint_override(
            &group,
            Some(
                selected
                    .iter()
                    .map(|a| L3NodeEndpoint::new(a.ip().to_string(), a.port()))
                    .collect(),
            ),
        )
        .with_node_refresh_interval(Duration::ZERO);
    Ok(Preparation {
        baseline,
        resources,
        plan,
        exclusions,
        config,
    })
}

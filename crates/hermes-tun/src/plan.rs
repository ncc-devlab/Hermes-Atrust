use std::io;
use std::net::Ipv4Addr;

use atrust_auth::ClientResources;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

const MAX_ROUTES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutePlan {
    pub node_group: String,
    pub routes: Vec<Ipv4Net>,
    pub excluded: Vec<Ipv4Net>,
    pub domain_resources: usize,
}

/// Union resource intervals, subtract protected networks, then encode exactly
/// as CIDRs. Never widen a resource to save route entries.
pub fn plan_routes(
    resources: &ClientResources,
    group: &str,
    includes: &[Ipv4Net],
    exclusions: &[Ipv4Net],
) -> io::Result<RoutePlan> {
    let mut ranges = Vec::new();
    for resource in &resources.ip_resources {
        if resource.node_group_id != group {
            continue;
        }
        let lo = u32::from(resource.ip_min) as u64;
        let hi = u32::from(resource.ip_max) as u64;
        if hi < lo {
            return Err(io::Error::other("resource has an inverted IP interval"));
        }
        // A resource granting the whole Internet must not turn a split VPN
        // into a default VPN, even after exclusions disguise the /0 as CIDRs.
        if includes.is_empty() && hi - lo + 1 > (1 << 24) {
            return Err(io::Error::other(
                "resource wider than /8; refusing automatic TUN routes",
            ));
        }
        if includes.is_empty() {
            ranges.push((lo, hi));
        } else {
            for include in includes {
                let start = lo.max(u32::from(include.network()) as u64);
                let end = hi.min(u32::from(include.broadcast()) as u64);
                if start <= end {
                    ranges.push((start, end));
                }
            }
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1 + 1
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    if merged.iter().map(|(lo, hi)| hi - lo + 1).sum::<u64>() > (1 << 27) {
        return Err(io::Error::other(
            "combined resources exceed /5 address space; narrow with --include",
        ));
    }
    let mut excluded: Vec<Ipv4Net> = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/3",
    ]
    .iter()
    .map(|v| v.parse().expect("constant prefix"))
    .collect();
    excluded.extend_from_slice(exclusions);
    excluded.sort_unstable();
    excluded.dedup();
    for net in &excluded {
        let (start, end) = (
            u32::from(net.network()) as u64,
            u32::from(net.broadcast()) as u64,
        );
        merged = merged
            .into_iter()
            .flat_map(|(lo, hi)| {
                let mut pieces = Vec::with_capacity(2);
                if end < lo || start > hi {
                    pieces.push((lo, hi));
                } else {
                    if lo < start {
                        pieces.push((lo, start - 1));
                    }
                    if hi > end {
                        pieces.push((end + 1, hi));
                    }
                }
                pieces
            })
            .collect();
    }
    let mut routes = Vec::new();
    for (mut lo, hi) in merged {
        while lo <= hi {
            let bits = lo
                .trailing_zeros()
                .min(63 - (hi - lo + 1).leading_zeros())
                .min(24);
            let prefix = (32 - bits) as u8;
            if prefix < 8 {
                return Err(io::Error::other("refusing a TUN prefix wider than /8"));
            }
            routes.push(Ipv4Net::new(Ipv4Addr::from(lo as u32), prefix).expect("aligned interval"));
            if routes.len() > MAX_ROUTES {
                return Err(io::Error::other("TUN route limit exceeded (4096)"));
            }
            lo += 1u64 << bits;
        }
    }
    Ok(RoutePlan {
        node_group: group.to_owned(),
        routes,
        excluded,
        domain_resources: resources.domain_resources.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use atrust_auth::{DnsServers, IpResource, ResourceProtocol};

    fn resources(lo: &str, hi: &str) -> ClientResources {
        ClientResources {
            ip_resources: vec![IpResource {
                ip_min: lo.parse().unwrap(),
                ip_max: hi.parse().unwrap(),
                port_min: 1,
                port_max: 65535,
                protocol: ResourceProtocol::All,
                app_id: "a".into(),
                node_group_id: "g".into(),
                tcp_prefers_l3: true,
                addr_pretend: false,
            }],
            domain_resources: vec![],
            node_groups: vec![],
            major_node_group_id: None,
            dns: DnsServers {
                primary: None,
                secondary: None,
            },
        }
    }

    #[test]
    fn interval_is_exact_and_protected_hosts_are_holes() {
        let input = resources("10.0.0.3", "10.0.1.253");
        let exclusions = [
            "10.0.0.7/32".parse().unwrap(),
            "10.0.1.0/25".parse().unwrap(),
        ];
        let plan = plan_routes(&input, "g", &[], &exclusions).unwrap();
        for i in 0..1024u32 {
            let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + i);
            assert_eq!(
                plan.routes.iter().any(|r| r.contains(&ip)),
                (3..=509).contains(&i) && !exclusions.iter().any(|r| r.contains(&ip))
            );
        }
    }

    #[test]
    fn split_defaults_fake_ip_and_other_groups_are_never_taken() {
        assert!(plan_routes(&resources("0.0.0.0", "255.255.255.255"), "g", &[], &[]).is_err());
        assert!(
            plan_routes(&resources("198.18.0.0", "198.19.255.255"), "g", &[], &[])
                .unwrap()
                .routes
                .is_empty()
        );
        assert!(
            plan_routes(&resources("10.0.0.0", "10.0.0.255"), "other", &[], &[])
                .unwrap()
                .routes
                .is_empty()
        );
    }

    #[test]
    fn include_only_narrows_and_duplicate_resources_do_not_duplicate_routes() {
        let mut input = resources("10.0.0.0", "10.0.255.255");
        input.ip_resources.push(input.ip_resources[0].clone());
        let include = [
            "10.0.7.0/24".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ];
        assert_eq!(
            plan_routes(&input, "g", &include, &[]).unwrap().routes,
            vec![include[0]]
        );
    }

    #[test]
    fn a_broad_resource_can_only_be_enabled_with_a_narrow_include() {
        let include = "203.0.113.0/24".parse().unwrap();
        assert_eq!(
            plan_routes(
                &resources("0.0.0.0", "255.255.255.255"),
                "g",
                &[include],
                &[]
            )
            .unwrap()
            .routes,
            vec![include]
        );
    }

    #[test]
    fn multiple_authorized_networks_do_not_merge_into_a_broad_route() {
        let mut input = resources("10.0.0.0", "10.255.255.255");
        input
            .ip_resources
            .extend(resources("11.0.0.0", "11.255.255.255").ip_resources);
        assert_eq!(
            plan_routes(&input, "g", &[], &[]).unwrap().routes,
            vec!["10.0.0.0/8".parse().unwrap(), "11.0.0.0/8".parse().unwrap()]
        );
    }
}

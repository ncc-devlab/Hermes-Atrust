//! IPv4 split TUN. Route planning is pure; native changes are leased to a
//! separate watchdog. No default routes, DNS settings or firewall changes.
mod plan;
mod platform;
mod runtime;
mod underlay;

pub use ipnet::Ipv4Net;
pub use plan::{RoutePlan, plan_routes, same_tun_policy};
pub use platform::{NetworkState, RouteLease, watchdog};
pub use runtime::{DropStats, TunOptions, run, run_with_ready};
pub use underlay::PinnedUnderlay;

use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    version,
    subcommand_negates_reqs = true,
    about = "Hermes aTrust proxy core (SOCKS5, HTTP, optional IPv4 TUN)"
)]
pub struct Cli {
    #[arg(long, required = true)]
    pub host: Option<String>,
    #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: u16,
    #[arg(long, required = true)]
    pub session_file: Option<PathBuf>,
    /// Enable native split TUN in addition to the local listeners (requires admin).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, action = clap::ArgAction::Set)]
    pub tun: bool,
    #[arg(long, default_value = "127.0.0.1:21080")]
    pub socks_bind: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:21081")]
    pub http_bind: SocketAddr,
    #[arg(long, conflicts_with = "socks_bind")]
    pub no_socks: bool,
    #[arg(long, conflicts_with = "http_bind")]
    pub no_http: bool,
    /// Optional local loopback HTTP PAC endpoint (/proxy.pac).
    #[arg(long)]
    pub pac_bind: Option<SocketAddr>,
    /// Connect directly to non-Fake-IP TCP targets outside authorized resources.
    #[arg(long)]
    pub unmatched_direct: bool,
    /// Optional local DNS over UDP and TCP (same port).
    #[arg(long)]
    pub dns_bind: Option<SocketAddr>,
    #[arg(long, value_delimiter = ',')]
    pub remote_dns: Vec<SocketAddrV4>,
    /// Read local proxy credentials from HERMES_PROXY_USERNAME/PASSWORD.
    #[arg(long)]
    pub proxy_auth: bool,
    /// Disable gateway TLS certificate verification.
    #[arg(long)]
    pub insecure_tls: bool,
    /// Disable data-node TLS certificate verification independently of gateway TLS.
    #[arg(long)]
    pub insecure_node_tls: bool,
    #[arg(long)]
    pub bind_interface: Option<String>,
    #[arg(long)]
    pub bind_address: Option<IpAddr>,
    /// Session file poll interval; 0 disables polling. TUN changes require restart.
    #[arg(long, default_value_t = 5)]
    pub session_poll_seconds: u64,
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..))]
    pub http_timeout_seconds: u64,
    /// Stop N seconds after readiness, cleaning up listeners and routes.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    pub run_seconds: Option<u32>,
    /// Accept {"command":"shutdown"} on stdin; EOF also requests shutdown.
    #[arg(long)]
    pub stdin_control: bool,
    /// Validate arguments and the local session, without network or listeners.
    #[arg(long, conflicts_with = "dry_run")]
    pub check: bool,
    /// With --tun, output the route plan without creating a device or listeners.
    #[arg(long, requires = "tun")]
    pub dry_run: bool,
    #[arg(long, requires = "tun")]
    pub node_group: Option<String>,
    #[arg(long, requires = "tun", value_delimiter = ',')]
    pub include: Vec<hermes_tun::Ipv4Net>,
    #[arg(long, requires = "tun", value_delimiter = ',')]
    pub exclude: Vec<hermes_tun::Ipv4Net>,
    #[arg(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(576..=1400))]
    pub mtu: u16,
    /// Maintain a background 441 IPTUN (L3) session in proxy mode to trigger
    /// server-side session/VIP renewal.
    #[arg(long)]
    pub l3_keepalive: bool,
    /// Interval in seconds between minimal authorized TCP SYN data probes on the
    /// background L3 keepalive session (0 disables data probes, heartbeat only).
    #[arg(long, default_value_t = 1800)]
    pub keepalive_data_seconds: u64,
    /// Optional explicit authorized IPv4:port target for L3 data keepalive probes.
    #[arg(long)]
    pub keepalive_target: Option<SocketAddrV4>,
    #[arg(long)]
    pub json_logs: bool,
    /// Fallback tracing filter expression when HERMES_LOG is not set (e.g. info, debug).
    #[arg(long)]
    pub log_level: Option<String>,
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<InternalCommand>,
}

#[derive(Debug, Subcommand)]
pub enum InternalCommand {
    #[command(hide = true)]
    TunWatchdog,
}

impl Cli {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.tun
            && (self.dry_run
                || self.node_group.is_some()
                || !self.include.is_empty()
                || !self.exclude.is_empty())
        {
            return Err("--dry-run, --node-group, --include and --exclude require --tun=true");
        }
        if !self.tun && self.no_socks && self.no_http && self.dns_bind.is_none() {
            return Err("enable at least one of SOCKS5, HTTP, DNS or TUN");
        }
        if let Some(pac) = self.pac_bind {
            if !pac.ip().is_loopback() {
                return Err("--pac-bind must use a loopback address");
            }
            if self.no_socks && self.no_http {
                return Err("--pac-bind requires at least one of SOCKS5 or HTTP");
            }
        }
        let addresses: Vec<_> = [
            (!self.no_socks).then_some(self.socks_bind),
            (!self.no_http).then_some(self.http_bind),
            self.pac_bind,
            self.dns_bind,
        ]
        .into_iter()
        .flatten()
        .collect();
        for (i, address) in addresses.iter().enumerate() {
            if address.port() != 0 && addresses[i + 1..].contains(address) {
                return Err("enabled listeners must use different addresses (or port 0)");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Cli {
        Cli::try_parse_from(
            [
                "hermes-core",
                "--host",
                "gateway.test",
                "--session-file",
                "session.json",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
        .unwrap()
    }

    #[test]
    fn default_and_optional_tun_modes() {
        let cli = parse(&[]);
        assert!(!cli.tun);
        assert_eq!(cli.socks_bind.to_string(), "127.0.0.1:21080");
        assert_eq!(cli.http_bind.to_string(), "127.0.0.1:21081");
        assert!(parse(&["--tun"]).tun);
        assert!(!parse(&["--tun=false"]).tun);
        assert!(
            parse(&["--tun", "--no-socks", "--no-http"])
                .validate()
                .is_ok()
        );
        assert!(parse(&["--no-socks", "--no-http"]).validate().is_err());
        assert!(parse(&["--tun=false", "--dry-run"]).validate().is_err());
        assert!(
            parse(&["--pac-bind", "0.0.0.0:21082"]).validate().is_err(),
            "PAC must reject non-loopback binds"
        );
        assert!(
            parse(&[
                "--tun",
                "--no-socks",
                "--no-http",
                "--pac-bind",
                "127.0.0.1:0"
            ])
            .validate()
            .is_err()
        );
    }

    #[test]
    fn listener_conflicts_and_ephemeral_ports() {
        assert!(
            parse(&["--http-bind", "127.0.0.1:21080"])
                .validate()
                .is_err()
        );
        assert!(
            parse(&["--pac-bind", "127.0.0.1:21081"])
                .validate()
                .is_err()
        );
        assert!(
            parse(&[
                "--socks-bind",
                "127.0.0.1:0",
                "--http-bind",
                "127.0.0.1:0",
                "--pac-bind",
                "127.0.0.1:0"
            ])
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn watchdog_argv_matches_route_lease() {
        let cli =
            Cli::try_parse_from(["hermes-core", "--host", "watchdog.invalid", "tun-watchdog"])
                .unwrap();
        assert!(matches!(cli.command, Some(InternalCommand::TunWatchdog)));
        assert!(Cli::try_parse_from(["hermes-core"]).is_err());
    }
}

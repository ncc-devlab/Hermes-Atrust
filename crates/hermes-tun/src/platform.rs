use std::io;
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

use crate::RoutePlan;

#[cfg(target_os = "linux")]
const METRIC: u32 = 42760;
#[cfg(target_os = "linux")]
const PROTOCOL: &str = "186";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExistingRoute {
    pub prefix: Ipv4Net,
    pub interface: String,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkState {
    pub routes: Vec<ExistingRoute>,
    pub interfaces: Vec<String>,
    pub protected: Vec<Ipv4Net>,
    /// Protect already-connected proxy/management peers at preparation time.
    /// New application connections are not a change in the routing snapshot.
    #[serde(default)]
    pub connected_peers: Vec<Ipv4Addr>,
    pub policy_routing: bool,
}

impl NetworkState {
    pub async fn read(ignore_interface: Option<&str>) -> io::Result<Self> {
        read_network(ignore_interface).await
    }

    /// Preserve every existing specific route, including other VPNs' LANs.
    /// /0 and transparent proxies' /1 catch-alls remain installed and continue
    /// handling all destinations outside the authorized Hermes resources.
    pub fn exclusions(&self) -> Vec<Ipv4Net> {
        let mut nets = self.protected.clone();
        nets.extend(self.connected_peers.iter().copied().map(Ipv4Net::from));
        for route in &self.routes {
            if route.prefix.prefix_len() > 1 {
                nets.push(route.prefix);
            }
            if let Some(gateway) = route.gateway {
                nets.push(Ipv4Net::from(gateway));
            }
        }
        if let Ok(connection) = std::env::var("SSH_CONNECTION") {
            for field in connection.split_whitespace().step_by(2) {
                if let Ok(ip) = field.parse::<Ipv4Addr>() {
                    nets.push(Ipv4Net::from(ip));
                }
            }
        }
        nets.sort_unstable();
        nets.dedup();
        nets
    }

    pub fn same_routing(&self, other: &Self) -> bool {
        self.routes == other.routes
            && self.interfaces == other.interfaces
            && self.protected == other.protected
            && self.policy_routing == other.policy_routing
    }
}

#[cfg(target_os = "linux")]
async fn command_output(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    command_with_input(program, args, None).await
}

async fn command_with_input(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let output = tokio::time::timeout(Duration::from_secs(15), async {
        let mut child = Command::new(program)
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(input) = input {
            let mut pipe = child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("command stdin unavailable"))?;
            pipe.write_all(input).await?;
        }
        child.wait_with_output().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{program} timed out")))??;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

#[cfg(any(windows, test))]
fn encoded_powershell(script: &str) -> String {
    use base64::Engine;
    let script = format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); try {{ {script} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
    );
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
async fn powershell(script: &str) -> io::Result<Vec<u8>> {
    // Pass the script over stdin, keeping command-line size constant even at
    // the 4096-route cap (Windows limits CreateProcess arguments to 32 KiB).
    command_with_input(
        "powershell.exe",
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded_powershell("[Console]::InputEncoding=[Text.UTF8Encoding]::new(); & ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"),
        ],
        Some(script.as_bytes()),
    )
    .await
}

#[cfg(target_os = "linux")]
async fn read_network(ignore: Option<&str>) -> io::Result<NetworkState> {
    let (routes, rules, addresses) = tokio::try_join!(
        command_output("ip", &["-j", "-4", "route", "show", "table", "main"]),
        command_output("ip", &["-j", "-4", "rule"]),
        command_output("ip", &["-j", "-4", "addr"]),
    )?;
    let values = |bytes: &[u8]| {
        serde_json::from_slice::<Vec<serde_json::Value>>(bytes).map_err(io::Error::other)
    };
    let mut parsed_routes = Vec::new();
    for route in values(&routes)? {
        let interface = route["dev"].as_str().unwrap_or("");
        if Some(interface) == ignore {
            continue;
        }
        let dst = route["dst"].as_str().unwrap_or("default");
        let prefix = if dst == "default" {
            "0.0.0.0/0".parse()
        } else if !dst.contains('/') {
            format!("{dst}/32").parse()
        } else {
            dst.parse()
        }
        .map_err(io::Error::other)?;
        parsed_routes.push(ExistingRoute {
            prefix,
            interface: interface.to_owned(),
            gateway: route["gateway"].as_str().and_then(|v| v.parse().ok()),
            metric: route["metric"].as_u64().unwrap_or(0) as u32,
        });
    }
    let policy_routing = values(&rules)?.iter().any(|rule| {
        rule["src"].as_str() != Some("all")
            || rule.as_object().is_none_or(|fields| {
                fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "src" | "priority" | "table" | "protocol"))
            })
            || !matches!(
                (rule["priority"].as_u64(), rule["table"].as_str()),
                (Some(0), Some("local"))
                    | (Some(32766), Some("main"))
                    | (Some(32767), Some("default"))
            )
    });
    let mut protected = Vec::new();
    let mut interfaces = Vec::new();
    for address in values(&addresses)? {
        let name = address["ifname"].as_str().unwrap_or("");
        if Some(name) == ignore {
            continue;
        }
        interfaces.push(name.to_owned());
        if let Some(addresses) = address["addr_info"].as_array() {
            for address in addresses {
                if let Some(ip) = address["local"]
                    .as_str()
                    .and_then(|v| v.parse::<Ipv4Addr>().ok())
                {
                    protected.push(Ipv4Net::from(ip));
                }
            }
        }
    }
    // Do not take over the machine's existing resolver, including a proxy's
    // local DNS. DNS integration is deliberately explicit in this version.
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            let mut words = line.split_whitespace();
            if words.next() == Some("nameserver")
                && let Some(ip) = words.next().and_then(|v| v.parse::<Ipv4Addr>().ok())
            {
                protected.push(Ipv4Net::from(ip));
            }
        }
    }
    normalize(&mut parsed_routes, &mut interfaces, &mut protected);
    let peers = command_output("ss", &["-Htn", "state", "established"]).await?;
    let connected_peers = String::from_utf8_lossy(&peers)
        .lines()
        .filter_map(|line| {
            line.split_whitespace()
                .nth(3)?
                .parse::<std::net::SocketAddrV4>()
                .ok()
                .map(|peer| *peer.ip())
        })
        .collect();
    Ok(NetworkState {
        routes: parsed_routes,
        interfaces,
        protected,
        connected_peers,
        policy_routing,
    })
}

#[cfg(windows)]
async fn read_network(ignore: Option<&str>) -> io::Result<NetworkState> {
    let output = powershell(r#"
        $routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | ForEach-Object {
          @{prefix=$_.DestinationPrefix;interface=$_.InterfaceAlias;gateway=$(if($_.NextHop -eq '0.0.0.0'){$null}else{$_.NextHop});metric=[uint32]$_.RouteMetric}
        });
        $interfaces=@(Get-NetIPInterface -AddressFamily IPv4 | Select-Object -ExpandProperty InterfaceAlias -Unique);
        $protected=@(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { $_.IPAddress+'/32' });
        $protected+=@(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | ForEach-Object { $_+'/32' });
        $connected_peers=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {$_.RemoteAddress -match '^\d+\.\d+\.\d+\.\d+$'} | Select-Object -ExpandProperty RemoteAddress -Unique);
        @{routes=$routes;interfaces=$interfaces;protected=$protected;connected_peers=$connected_peers;policy_routing=$false} | ConvertTo-Json -Depth 5 -Compress
    "#).await?;
    let mut state: NetworkState = serde_json::from_slice(&output).map_err(io::Error::other)?;
    if let Some(ignore) = ignore {
        let own_addresses: Vec<_> = state
            .routes
            .iter()
            .filter(|r| r.interface == ignore && r.prefix.prefix_len() == 32)
            .map(|r| r.prefix)
            .collect();
        state.protected.retain(|net| !own_addresses.contains(net));
        state.routes.retain(|r| r.interface != ignore);
        state.interfaces.retain(|name| name != ignore);
        // TUN address isn't used for comparing foreign routing state.
    }
    normalize(
        &mut state.routes,
        &mut state.interfaces,
        &mut state.protected,
    );
    Ok(state)
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn read_network(_: Option<&str>) -> io::Result<NetworkState> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native TUN supports Linux and Windows",
    ))
}

fn normalize(
    routes: &mut [ExistingRoute],
    interfaces: &mut Vec<String>,
    protected: &mut Vec<Ipv4Net>,
) {
    routes.sort_by_key(|r| (r.prefix, r.interface.clone(), r.gateway, r.metric));
    interfaces.sort();
    interfaces.dedup();
    protected.sort_unstable();
    protected.dedup();
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LeaseData {
    name: String,
    index: u32,
    vip: Ipv4Addr,
    routes: Vec<Ipv4Net>,
}

#[cfg(windows)]
pub(crate) async fn prepare_windows_interface(
    name: &str,
    index: u32,
    vip: Ipv4Addr,
) -> io::Result<()> {
    validate_lease(&LeaseData {
        name: name.to_owned(),
        index,
        vip,
        routes: vec![],
    })?;
    // A server-assigned /32 on a point-to-point L3 adapter has no LAN DAD
    // peer. Configure DAD before adding the address, and never advertise a
    // ready TUN while Windows still considers the source tentative.
    powershell(&format!(r#"
        $iface=Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4;
        if($iface.InterfaceAlias -ne '{name}') {{ throw 'TUN interface identity changed' }};
        $iface | Set-NetIPInterface -DadTransmits 0 -PolicyStore ActiveStore;
        New-NetIPAddress -InterfaceIndex {index} -AddressFamily IPv4 -IPAddress '{vip}' -PrefixLength 32 -SkipAsSource:$false -PolicyStore ActiveStore | Out-Null;
        $address=Get-NetIPAddress -InterfaceIndex {index} -AddressFamily IPv4 -IPAddress '{vip}';
        if([int]$address.AddressState -ne 4) {{ throw 'TUN VIP is not usable as a source address' }};
    "#)).await.map(|_|())
}

/// Closing stdin (also on panic/kill) asks an independent process to delete
/// precisely this interface's routes. Windows routes also expire in 60s if
/// both processes are killed. The interface name includes a random nonce.
#[derive(Debug)]
pub struct RouteLease {
    input: Option<ChildStdin>,
    child: Child,
    data: LeaseData,
}

impl RouteLease {
    pub async fn start(
        name: String,
        index: u32,
        vip: Ipv4Addr,
        plan: &RoutePlan,
    ) -> io::Result<Self> {
        let data = LeaseData {
            name,
            index,
            vip,
            routes: plan.routes.clone(),
        };
        validate_lease(&data)?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--host", "watchdog.invalid", "tun-watchdog"])
            .env("HERMES_LOG", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("watchdog stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("watchdog stdout"))?;
        let mut lease = Self {
            input: Some(input),
            child,
            data,
        };
        let mut initial = serde_json::to_vec(&lease.data).map_err(io::Error::other)?;
        initial.push(b'\n');
        lease
            .input
            .as_mut()
            .expect("open pipe")
            .write_all(&initial)
            .await?;
        let mut ready = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            BufReader::new(stdout).read_line(&mut ready),
        )
        .await
        .map_err(|_| io::Error::other("TUN watchdog did not start"))??;
        if ready.trim() != "ready" {
            return Err(io::Error::other("TUN watchdog failed startup"));
        }
        Ok(lease)
    }

    pub async fn install(&mut self) -> io::Result<()> {
        let data = self.data.clone();
        let work = change_routes(&data, RouteAction::Add);
        tokio::pin!(work);
        let mut pulse = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                result = &mut work => return result,
                _ = pulse.tick() => self.heartbeat().await?,
            }
        }
    }

    pub async fn heartbeat(&mut self) -> io::Result<()> {
        if let Some(status) = self.child.try_wait()? {
            return Err(io::Error::other(format!("TUN watchdog exited: {status}")));
        }
        self.input
            .as_mut()
            .ok_or_else(|| io::Error::other("TUN lease closed"))?
            .write_all(b"alive\n")
            .await
    }

    pub async fn close(mut self) -> io::Result<()> {
        self.input.take();
        let status = tokio::time::timeout(Duration::from_secs(25), self.child.wait())
            .await
            .map_err(|_| io::Error::other("route cleanup still running in TUN watchdog"))??;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("TUN watchdog could not clean up routes"))
        }
    }
}

impl Drop for RouteLease {
    fn drop(&mut self) {
        self.input.take();
    }
}

fn validate_lease(data: &LeaseData) -> io::Result<()> {
    if !data.name.starts_with("hermes-")
        || data.name.len() > 15
        || !data
            .name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || data.index == 0
        || data.routes.len() > 4096
        || data.routes.iter().any(|r| r.prefix_len() < 8)
    {
        return Err(io::Error::other("invalid TUN route lease"));
    }
    Ok(())
}

/// Internal CLI entry. It must run before creating any gateway transport.
pub async fn watchdog() -> io::Result<()> {
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let initial = tokio::time::timeout(Duration::from_secs(10), input.next_line())
        .await
        .map_err(|_| io::Error::other("missing TUN watchdog lease"))??
        .ok_or_else(|| io::Error::other("missing TUN watchdog lease"))?;
    let data: LeaseData = serde_json::from_str(&initial).map_err(io::Error::other)?;
    validate_lease(&data)?;
    let mut output = tokio::io::stdout();
    output.write_all(b"ready\n").await?;
    output.flush().await?;
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut renewal = tokio::time::interval(Duration::from_secs(15));
    renewal.tick().await;
    loop {
        tokio::select! {
            line = input.next_line() => match line {
                Ok(Some(line)) if line == "alive" => deadline = tokio::time::Instant::now()+Duration::from_secs(20),
                _ => break,
            },
            _ = tokio::time::sleep_until(deadline) => break,
            _ = renewal.tick() => {
                if change_routes(&data, RouteAction::Renew).await.is_err() { break; }
            }
        }
    }
    change_routes(&data, RouteAction::Delete).await
}

#[derive(Clone, Copy)]
enum RouteAction {
    Add,
    Delete,
    Renew,
}

#[cfg(target_os = "linux")]
async fn change_routes(data: &LeaseData, action: RouteAction) -> io::Result<()> {
    if matches!(action, RouteAction::Renew) {
        return Ok(());
    }
    // Interface index + nonce prevents cleanup of an unrelated reused name.
    // sysfs can belong to the outer namespace. Netlink via ip observes the
    // current network namespace, including isolated TUN hosts.
    let current = command_output("ip", &["-j", "link", "show", "dev", &data.name])
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<serde_json::Value>>(&bytes).ok())
        .and_then(|links| {
            links
                .first()
                .and_then(|link| link["ifindex"].as_u64())
                .map(|i| i as u32)
        });
    if current != Some(data.index) {
        return if matches!(action, RouteAction::Delete) {
            Ok(())
        } else {
            Err(io::Error::other("TUN interface disappeared"))
        };
    }
    let mut failure = None;
    for prefix in &data.routes {
        let prefix = prefix.to_string();
        let metric = METRIC.to_string();
        let vip = data.vip.to_string();
        let mut args = vec![
            "-4",
            "route",
            if matches!(action, RouteAction::Add) {
                "add"
            } else {
                "del"
            },
            &prefix,
            "dev",
            &data.name,
            "proto",
            PROTOCOL,
            "metric",
            &metric,
        ];
        if matches!(action, RouteAction::Add) {
            args.extend(["src", &vip]);
        }
        if let Err(error) = command_output("ip", &args).await {
            if matches!(action, RouteAction::Add) {
                return Err(error);
            }
            // Missing routes are normal after device teardown or a partial add.
            if !error.to_string().contains("No such process")
                && !error.to_string().contains("No such device")
            {
                failure = Some(error);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(any(windows, test))]
fn windows_route_script(data: &LeaseData, action: RouteAction) -> String {
    let prefixes = data
        .routes
        .iter()
        .map(|p| format!("'{p}'"))
        .collect::<Vec<_>>()
        .join(",");
    let action = match action {
        RouteAction::Add => "Add",
        RouteAction::Delete => "Delete",
        RouteAction::Renew => "Renew",
    };
    format!(
        r#"
        $iface=@(Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex {index} -ErrorAction SilentlyContinue | Where-Object {{$_.InterfaceAlias -eq '{name}'}});
        if(!$iface.Count) {{ {missing} }};
        {native_bridge}
        $existing=@{{}};
        if('{action}' -eq 'Add') {{ Get-NetRoute -AddressFamily IPv4 | ForEach-Object {{ $existing[$_.DestinationPrefix]=$true }} }};
        $failure=$null;
        foreach($p in @({prefixes})) {{
          try {{
            if('{action}' -eq 'Add' -and $existing.ContainsKey($p)) {{ throw ('route already exists: '+$p) }};
            [HermesRoute]::Change($p,{index},'{action}');
          }} catch {{ if('{action}' -eq 'Add') {{ throw }}; $failure=$_.Exception.Message }}
        }}
        if($failure) {{ throw $failure }};
    "#,
        index = data.index,
        name = data.name,
        native_bridge = include_str!("windows_routes.ps1"),
        missing = if action == "Delete" {
            "return"
        } else {
            "throw 'TUN interface disappeared'"
        }
    )
}

#[cfg(windows)]
async fn change_routes(data: &LeaseData, action: RouteAction) -> io::Result<()> {
    powershell(&windows_route_script(data, action))
        .await
        .map(|_| ())
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn change_routes(_: &LeaseData, _: RouteAction) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native TUN supports Linux and Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coexistence_preserves_lan_and_specific_vpn_routes_but_keeps_split_defaults() {
        let state = NetworkState {
            routes: vec![
                ExistingRoute {
                    prefix: "0.0.0.0/1".parse().unwrap(),
                    interface: "v2ray".into(),
                    gateway: None,
                    metric: 0,
                },
                ExistingRoute {
                    prefix: "128.0.0.0/1".parse().unwrap(),
                    interface: "v2ray".into(),
                    gateway: None,
                    metric: 0,
                },
                ExistingRoute {
                    prefix: "192.168.122.0/24".parse().unwrap(),
                    interface: "eth0".into(),
                    gateway: None,
                    metric: 0,
                },
                ExistingRoute {
                    prefix: "10.20.0.0/16".parse().unwrap(),
                    interface: "other-vpn".into(),
                    gateway: None,
                    metric: 0,
                },
            ],
            interfaces: vec![],
            protected: vec![],
            connected_peers: vec![],
            policy_routing: false,
        };
        let exclusions = state.exclusions();
        assert!(exclusions.contains(&"192.168.122.0/24".parse().unwrap()));
        assert!(exclusions.contains(&"10.20.0.0/16".parse().unwrap()));
        assert!(!exclusions.contains(&"0.0.0.0/1".parse().unwrap()));
    }

    #[test]
    fn windows_routes_are_temporary_and_cleanup_is_scoped() {
        let data = LeaseData {
            name: "hermes-1234".into(),
            index: 42,
            vip: "10.0.0.1".parse().unwrap(),
            routes: vec!["10.1.0.0/16".parse().unwrap()],
        };
        validate_lease(&data).unwrap();
        let add = windows_route_script(&data, RouteAction::Add);
        assert!(add.contains("CreateIpForwardEntry2"));
        assert!(add.contains("row.ValidLifetime = row.PreferredLifetime = 60"));
        assert!(
            add.contains(
                "row.Loopback = row.AutoconfigureAddress = row.Publish = row.Immortal = 0"
            )
        );
        let remove = windows_route_script(&data, RouteAction::Delete);
        assert!(remove.contains("-InterfaceIndex 42"));
        assert!(remove.contains("$_.InterfaceAlias -eq 'hermes-1234'"));
        assert!(remove.contains("row.Metric != 42760 || row.Protocol != 3"));
        assert!(!remove.contains("Set-DnsClient"));
        assert!(!encoded_powershell(&add).is_empty());
    }
}

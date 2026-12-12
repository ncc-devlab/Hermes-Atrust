//! Dynamic loopback PAC server driven by live `ClientResources`.
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use atrust_auth::{ClientResources, ResourceProtocol};
use atrust_client::AtrustClient;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

const MAX_REQUEST_BYTES: usize = 8192;

#[derive(Clone, Debug)]
pub struct PacTargets {
    pub http: Option<SocketAddr>,
    pub socks5: Option<SocketAddr>,
}

impl PacTargets {
    fn proxy_directive(&self) -> String {
        let mut parts = Vec::new();
        if let Some(http) = self.http {
            parts.push(format!("PROXY {http}"));
        }
        if let Some(socks) = self.socks5 {
            parts.push(format!("SOCKS5 {socks}"));
            parts.push(format!("SOCKS {socks}"));
        }
        parts.push("DIRECT".to_owned());
        parts.join("; ")
    }
}

/// Renders a standard `FindProxyForURL(url, host)` PAC script for `resources`.
///
/// Domain rules are evaluated before `dnsResolve(host)` so internal-only campus
/// hostnames are sent directly to Hermes without leaking or failing on public DNS.
pub fn render_pac(resources: &ClientResources, targets: &PacTargets) -> String {
    let mut exact = BTreeSet::new();
    let mut wildcards = BTreeSet::new();
    let mut match_all = false;

    for domain in &resources.domain_resources {
        if !matches!(
            domain.protocol,
            ResourceProtocol::Tcp | ResourceProtocol::All
        ) {
            continue;
        }
        let host = domain.host.trim().to_ascii_lowercase();
        if host == "*" {
            match_all = true;
            continue;
        }
        if let Some(rest) = host.strip_prefix("*.") {
            let suffix = rest.trim_end_matches('.');
            if !suffix.is_empty() {
                wildcards.insert(suffix.to_owned());
            }
        } else {
            let clean = host.trim_end_matches('.');
            if !clean.is_empty() {
                exact.insert(clean.to_owned());
            }
        }
    }

    let mut raw_ranges: Vec<(u32, u32)> = resources
        .ip_resources
        .iter()
        .filter(|res| matches!(res.protocol, ResourceProtocol::Tcp | ResourceProtocol::All))
        .filter_map(|res| {
            let lo = u32::from(res.ip_min);
            let hi = u32::from(res.ip_max);
            (lo <= hi).then_some((lo, hi))
        })
        .collect();
    raw_ranges.sort_unstable();

    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in raw_ranges {
        if let Some(last) = merged.last_mut()
            && u64::from(lo) <= u64::from(last.1) + 1
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }

    // Never hijack loopback, 0.0.0.0/8, Fake-IP 198.18.0.0/15 or multicast/reserved in PAC.
    let protected = [
        (0x0000_0000u32, 0x00ff_ffffu32),
        (0x7f00_0000u32, 0x7fff_ffffu32),
        (0xc612_0000u32, 0xc613_ffffu32),
        (0xe000_0000u32, 0xffff_ffffu32),
    ];
    for (p_lo, p_hi) in protected {
        merged = merged
            .into_iter()
            .flat_map(|(lo, hi)| {
                let mut out = Vec::with_capacity(2);
                if p_hi < lo || p_lo > hi {
                    out.push((lo, hi));
                } else {
                    if lo < p_lo {
                        out.push((lo, p_lo - 1));
                    }
                    if hi > p_hi {
                        out.push((p_hi + 1, hi));
                    }
                }
                out
            })
            .collect();
    }

    let exact_map: serde_json::Map<String, serde_json::Value> =
        exact.into_iter().map(|k| (k, json!(1))).collect();
    let wildcard_map: serde_json::Map<String, serde_json::Value> =
        wildcards.into_iter().map(|k| (k, json!(1))).collect();
    let ranges_json: Vec<[u32; 2]> = merged.into_iter().map(|(lo, hi)| [lo, hi]).collect();

    let proxy_js = serde_json::to_string(&targets.proxy_directive()).expect("string json");
    let exact_js = serde_json::to_string(&exact_map).expect("map json");
    let wildcard_js = serde_json::to_string(&wildcard_map).expect("map json");
    let ranges_js = serde_json::to_string(&ranges_json).expect("ranges json");

    format!(
        r#"var PROXY = {proxy_js};
var MATCH_ALL = {match_all};
var EXACT = {exact_js};
var WILDCARD = {wildcard_js};
var RANGES = {ranges_js};

function parseIpv4(h) {{
  var parts = h.split(".");
  if (parts.length !== 4) return -1;
  var n = 0;
  for (var i = 0; i < 4; i++) {{
    var s = parts[i];
    if (s.length === 0 || s.length > 3) return -1;
    var v = 0;
    for (var j = 0; j < s.length; j++) {{
      var c = s.charCodeAt(j);
      if (c < 48 || c > 57) return -1;
      v = v * 10 + (c - 48);
    }}
    if (v > 255) return -1;
    n = n * 256 + v;
  }}
  return n;
}}

function inRanges(ip) {{
  if (ip < 0) return false;
  var lo = 0, hi = RANGES.length - 1;
  while (lo <= hi) {{
    var mid = (lo + hi) >> 1;
    var r = RANGES[mid];
    if (ip < r[0]) hi = mid - 1;
    else if (ip > r[1]) lo = mid + 1;
    else return true;
  }}
  return false;
}}

function FindProxyForURL(url, host) {{
  if (!host) return "DIRECT";
  var h = host.toLowerCase();
  if (h.charAt(0) === "[") return "DIRECT";
  var colon = h.indexOf(":");
  if (colon !== -1) h = h.substring(0, colon);
  while (h.length > 0 && h.charAt(h.length - 1) === ".") {{
    h = h.substring(0, h.length - 1);
  }}
  if (!h || h === "localhost" || h.substring(h.length - 6) === ".local") {{
    return "DIRECT";
  }}
  var ip = parseIpv4(h);
  if (ip >= 0) {{
    if (ip >= 2130706432 && ip <= 2147483647) return "DIRECT";
    return inRanges(ip) ? PROXY : "DIRECT";
  }}
  if (MATCH_ALL || EXACT[h] === 1) return PROXY;
  var dot = h.indexOf(".");
  while (dot !== -1) {{
    var suffix = h.substring(dot + 1);
    if (WILDCARD[suffix] === 1) return PROXY;
    dot = h.indexOf(".", dot + 1);
  }}
  if (RANGES.length > 0 && typeof dnsResolve === "function") {{
    var resolved = dnsResolve(h);
    if (resolved) {{
      var rip = parseIpv4(resolved);
      if (rip >= 0 && inRanges(rip)) return PROXY;
    }}
  }}
  return "DIRECT";
}}
"#
    )
}

#[derive(Debug)]
pub struct PacServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

impl PacServer {
    pub async fn bind(
        address: SocketAddr,
        client: Arc<AtrustClient>,
        targets: PacTargets,
    ) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PAC listener must bind to a loopback address",
            ));
        }
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let (stop, mut stopping) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(64));
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stopping.changed() => break,
                    _ = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept() => {
                        let (stream, _) = accepted?;
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else { continue };
                        let client = Arc::clone(&client);
                        let targets = targets.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                serve_one(stream, client, targets),
                            )
                            .await;
                        });
                    }
                }
            }
            clients.shutdown().await;
            Ok(())
        });
        Ok(Self {
            address,
            stop,
            task,
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    #[must_use]
    pub fn pac_url(&self) -> String {
        match self.address.ip() {
            std::net::IpAddr::V4(_) => format!("http://{}/proxy.pac", self.address),
            std::net::IpAddr::V6(v6) => {
                format!("http://[{}]:{}/proxy.pac", v6, self.address.port())
            }
        }
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub async fn shutdown(mut self) -> io::Result<()> {
        self.stop.send_replace(true);
        (&mut self.task).await.map_err(io::Error::other)?
    }
}

impl Drop for PacServer {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        self.task.abort();
    }
}

async fn serve_one(
    mut stream: TcpStream,
    client: Arc<AtrustClient>,
    targets: PacTargets,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_REQUEST_BYTES {
            return write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"",
            )
            .await;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let line_end = buf[..header_end]
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_end);
    let Ok(request_line) = std::str::from_utf8(&buf[..line_end]) else {
        return write_response(&mut stream, "400 Bad Request", "text/plain", b"").await;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    if !matches!(method, "GET" | "HEAD") {
        return write_response(&mut stream, "405 Method Not Allowed", "text/plain", b"").await;
    }
    if !matches!(path, "/proxy.pac" | "/wpad.dat") {
        return write_response(&mut stream, "404 Not Found", "text/plain", b"not found").await;
    }

    let snapshot = client.resources().await;
    let body = render_pac(snapshot.resources(), &targets);
    let payload = if method == "HEAD" {
        &[][..]
    } else {
        body.as_bytes()
    };
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use atrust_auth::{DnsServers, DomainResource, IpResource};
    use std::net::Ipv4Addr;

    #[test]
    fn pac_encodes_domains_wildcards_and_excludes_protected_ip_ranges() {
        let resources = ClientResources {
            ip_resources: vec![
                IpResource {
                    ip_min: Ipv4Addr::new(202, 117, 112, 0),
                    ip_max: Ipv4Addr::new(202, 117, 112, 255),
                    port_min: 1,
                    port_max: 65535,
                    protocol: ResourceProtocol::All,
                    app_id: "ip-1".into(),
                    node_group_id: "g".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                },
                IpResource {
                    ip_min: Ipv4Addr::new(127, 0, 0, 1),
                    ip_max: Ipv4Addr::new(127, 0, 0, 255),
                    port_min: 1,
                    port_max: 65535,
                    protocol: ResourceProtocol::Tcp,
                    app_id: "loopback".into(),
                    node_group_id: "g".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                },
                IpResource {
                    ip_min: Ipv4Addr::new(10, 0, 0, 1),
                    ip_max: Ipv4Addr::new(10, 0, 0, 1),
                    port_min: 53,
                    port_max: 53,
                    protocol: ResourceProtocol::Udp,
                    app_id: "udp-only".into(),
                    node_group_id: "g".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                },
            ],
            domain_resources: vec![
                DomainResource {
                    host: "ehall.xidian.edu.cn.".into(),
                    port_min: 443,
                    port_max: 443,
                    protocol: ResourceProtocol::Tcp,
                    app_id: "d1".into(),
                    node_group_id: "g".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                    resolved_ips: vec![],
                },
                DomainResource {
                    host: "*.internal.xidian.edu.cn".into(),
                    port_min: 80,
                    port_max: 443,
                    protocol: ResourceProtocol::All,
                    app_id: "d2".into(),
                    node_group_id: "g".into(),
                    tcp_prefers_l3: false,
                    addr_pretend: false,
                    resolved_ips: vec![],
                },
            ],
            node_groups: vec![],
            major_node_group_id: None,
            dns: DnsServers {
                primary: None,
                secondary: None,
            },
        };
        let pac = render_pac(
            &resources,
            &PacTargets {
                http: Some("127.0.0.1:21081".parse().unwrap()),
                socks5: Some("127.0.0.1:21080".parse().unwrap()),
            },
        );
        assert!(pac.contains(
            "PROXY 127.0.0.1:21081; SOCKS5 127.0.0.1:21080; SOCKS 127.0.0.1:21080; DIRECT"
        ));
        assert!(pac.contains(r#""ehall.xidian.edu.cn":1"#));
        assert!(pac.contains(r#""internal.xidian.edu.cn":1"#));
        // 202.117.112.0..255 is present; 127.0.0.1..255 and UDP-only 10.0.0.1 are excluded.
        let lo = u32::from(Ipv4Addr::new(202, 117, 112, 0));
        let hi = u32::from(Ipv4Addr::new(202, 117, 112, 255));
        assert!(pac.contains(&format!("[{lo},{hi}]")));
        assert!(!pac.contains(&u32::from(Ipv4Addr::new(127, 0, 0, 1)).to_string()));
        assert!(!pac.contains(&u32::from(Ipv4Addr::new(10, 0, 0, 1)).to_string()));
    }
}

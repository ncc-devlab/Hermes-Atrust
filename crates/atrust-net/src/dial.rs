use async_trait::async_trait;
use atrust_auth::FlowProtocol;
use atrust_client::AtrustClient;
use hermes_transport::UnderlayDialer;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use crate::{
    Datagram, Destination, FakeIpPool, NetworkStack, Resolver, ResolverConfig, TcpStream, dns_wire,
};

/// Address-oriented contract shared by SOCKS, HTTP and port-forwarding services.
#[async_trait]
pub trait ProxyConnector: std::fmt::Debug + Send + Sync {
    async fn dial_tcp(&self, host: &str, port: u16) -> io::Result<TcpStream>;
    async fn dial_udp(&self, host: &str, port: u16) -> io::Result<Arc<dyn Datagram>>;
}

#[derive(Debug)]
pub struct ProxyDialer {
    client: Arc<AtrustClient>,
    stack: Arc<dyn NetworkStack>,
    resolver: Arc<Resolver>,
    pool: Mutex<FakeIpPool>,
    direct_underlay: Option<Arc<dyn UnderlayDialer>>,
}
impl ProxyDialer {
    /// IPv4 DNS service, including policy-aware Fake IP. Other query types
    /// return NODATA. Malformed queries never cause an upstream request.
    pub async fn answer_dns(&self, request: &[u8], max_ttl: Duration) -> io::Result<Vec<u8>> {
        let (host, kind, end) = dns_wire::question(request)?;
        if kind != 1 {
            return Ok(dns_wire::reply(request, end, None, Duration::ZERO, 0));
        }
        match self.dns_record(&host, max_ttl).await {
            Ok((ip, ttl)) => Ok(dns_wire::reply(request, end, Some(ip), ttl, 0)),
            Err(_) => Ok(dns_wire::reply(request, end, None, Duration::ZERO, 2)),
        }
    }
    pub fn new(
        client: Arc<AtrustClient>,
        stack: Arc<dyn NetworkStack>,
        config: ResolverConfig,
    ) -> Self {
        let resolver = Arc::new(Resolver::new(client.clone(), stack.clone(), config));
        Self::with_resolver(client, stack, resolver)
    }
    pub fn with_resolver(
        client: Arc<AtrustClient>,
        stack: Arc<dyn NetworkStack>,
        resolver: Arc<Resolver>,
    ) -> Self {
        Self {
            client,
            stack,
            resolver,
            pool: Mutex::new(FakeIpPool::new(8192)),
            direct_underlay: None,
        }
    }

    /// Enables direct physical-network fallback for TCP targets outside the
    /// authorized aTrust resource table (used in system-proxy mode).
    #[must_use]
    pub fn with_direct_underlay(mut self, underlay: Arc<dyn UnderlayDialer>) -> Self {
        self.direct_underlay = Some(underlay);
        self
    }

    async fn original_host(
        &self,
        host: &str,
        port: u16,
        protocol: FlowProtocol,
    ) -> io::Result<String> {
        self.client.check_session().await.map_err(crate::io_error)?;
        let Ok(ip) = host.parse::<Ipv4Addr>() else {
            return dns_wire::normalize(host);
        };
        let epoch = self.client.session_epoch();
        let snapshot = self.client.resources().await;
        let mut pool = self.pool.lock().await;
        if FakeIpPool::is_fake(ip) {
            return pool
                .lookup(ip, epoch, snapshot.generation())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "unknown or stale Fake IP")
                });
        }
        let names = pool.real_hosts(ip, epoch, snapshot.generation());
        drop(pool);
        let mut covered = Vec::new();
        for name in names {
            if self.client.route(&name, port, protocol).await.is_some() {
                covered.push(name);
            }
        }
        if covered.len() == 1 {
            return Ok(covered.remove(0));
        }
        if covered.len() > 1 && self.client.route(host, port, protocol).await.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shared address has ambiguous domain policy; use a hostname or Fake IP",
            ));
        }
        Ok(host.to_owned())
    }

    /// DNS adapter entry point. AddrPretend=false returns a real IP and retains
    /// its hostname association; permitted fake addresses avoid shared-IP loss.
    pub async fn dns_ipv4(&self, host: &str, ttl: Duration) -> io::Result<Ipv4Addr> {
        Ok(self.dns_record(host, ttl).await?.0)
    }

    pub async fn dns_record(
        &self,
        host: &str,
        max_ttl: Duration,
    ) -> io::Result<(Ipv4Addr, Duration)> {
        self.client.check_session().await.map_err(crate::io_error)?;
        let host = dns_wire::normalize(host)?;
        let epoch = self.client.session_epoch();
        let snapshot = self.client.resources().await;
        let policies = snapshot.routing().domain_resources_for_host(&host);
        if policies
            .first()
            .is_some_and(|resource| resource.addr_pretend)
        {
            let ip = self
                .pool
                .lock()
                .await
                .assign(&host, epoch, snapshot.generation(), max_ttl)?;
            return Ok((ip, max_ttl));
        }
        let (ips, ttl) = self.resolver.lookup_with_ttl(&host).await?;
        let ttl = ttl.min(max_ttl);
        let ip = *ips.first().ok_or(io::ErrorKind::AddrNotAvailable)?;
        if !policies.is_empty() {
            if self.client.session_epoch() != epoch
                || self.client.resources().await.generation() != snapshot.generation()
            {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.pool
                .lock()
                .await
                .remember_real(ip, &host, epoch, snapshot.generation(), ttl)?;
        }
        Ok((ip, ttl))
    }
}

#[async_trait]
impl ProxyConnector for ProxyDialer {
    async fn dial_tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let raw_is_ipv6 = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
        let host = if raw_is_ipv6 {
            self.client.check_session().await.map_err(crate::io_error)?;
            host.to_owned()
        } else {
            self.original_host(host, port, FlowProtocol::Tcp).await?
        };
        // The aTrust native TCP handshake carries the hostname directly; it
        // needs no preliminary DNS lookup, which might itself require L3.
        if !raw_is_ipv6 && host.parse::<Ipv4Addr>().is_err() {
            if let Some(resource) = self.client.route(&host, port, FlowProtocol::Tcp).await {
                if !resource.tcp_prefers_l3 {
                    return self
                        .stack
                        .dial_tcp(Destination {
                            host,
                            address: Ipv4Addr::UNSPECIFIED,
                            port,
                            domain_resource: true,
                            resource,
                        })
                        .await;
                }
                return self
                    .stack
                    .dial_tcp(
                        self.resolver
                            .resolve(&host, port, FlowProtocol::Tcp)
                            .await?,
                    )
                    .await;
            }
        }
        let Some(underlay) = &self.direct_underlay else {
            if raw_is_ipv6 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "IPv6 destination is outside authorized resources",
                ));
            }
            return self
                .stack
                .dial_tcp(
                    self.resolver
                        .resolve(&host, port, FlowProtocol::Tcp)
                        .await?,
                )
                .await;
        };

        if raw_is_ipv6 {
            return Ok(Box::new(underlay.connect(&host, port).await?));
        }
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if let Some(resource) = self.client.route(&host, port, FlowProtocol::Tcp).await {
                return self
                    .stack
                    .dial_tcp(Destination {
                        host,
                        address: ip,
                        port,
                        domain_resource: false,
                        resource,
                    })
                    .await;
            }
            return Ok(Box::new(underlay.connect(&host, port).await?));
        }
        if let Ok(destination) = self.resolver.resolve(&host, port, FlowProtocol::Tcp).await {
            return self.stack.dial_tcp(destination).await;
        }
        let resolved = tokio::net::lookup_host((host.as_str(), port))
            .await
            .ok()
            .map(Iterator::collect::<Vec<_>>);
        if let Some(addresses) = resolved {
            for addr in addresses {
                if let IpAddr::V4(ip) = addr.ip()
                    && let Some(resource) = self
                        .client
                        .route(&ip.to_string(), port, FlowProtocol::Tcp)
                        .await
                {
                    return self
                        .stack
                        .dial_tcp(Destination {
                            host,
                            address: ip,
                            port,
                            domain_resource: false,
                            resource,
                        })
                        .await;
                }
            }
        }
        Ok(Box::new(underlay.connect(&host, port).await?))
    }
    async fn dial_udp(&self, host: &str, port: u16) -> io::Result<Arc<dyn Datagram>> {
        let host = self.original_host(host, port, FlowProtocol::Udp).await?;
        self.stack
            .dial_udp(
                self.resolver
                    .resolve(&host, port, FlowProtocol::Udp)
                    .await?,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug, Default)]
    struct Stack(std::sync::Mutex<Vec<String>>);
    #[async_trait]
    impl NetworkStack for Stack {
        async fn dial_tcp(&self, target: Destination) -> io::Result<TcpStream> {
            self.0.lock().unwrap().push(target.host);
            Ok(Box::new(tokio::io::duplex(64).0))
        }
        async fn dial_udp(&self, _target: Destination) -> io::Result<Arc<dyn Datagram>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
    #[tokio::test]
    async fn fake_ip_restores_domain_without_dns_and_expires_with_policy() {
        let client = crate::test_support::client(false).await;
        let stack = Arc::new(Stack::default());
        let dialer = ProxyDialer::new(client.clone(), stack.clone(), ResolverConfig::default());
        let fake = dialer
            .dns_ipv4("portal.test", Duration::from_secs(60))
            .await
            .unwrap();
        assert!(FakeIpPool::is_fake(fake));
        dialer.dial_tcp(&fake.to_string(), 443).await.unwrap();
        assert_eq!(*stack.0.lock().unwrap(), ["portal.test"]);
        client.refresh_resources().await.unwrap();
        assert_eq!(
            dialer
                .dial_tcp(&fake.to_string(), 443)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_ne!(
            dialer
                .dns_ipv4("portal.test", Duration::from_secs(60))
                .await
                .unwrap(),
            fake
        );
        client.shutdown().await;
    }

    #[tokio::test]
    async fn direct_fallback_dials_unmatched_hosts_but_keeps_authorized_and_fake_ip_rules() {
        let client = crate::test_support::client(false).await;
        let stack = Arc::new(Stack::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let strict = ProxyDialer::new(client.clone(), stack.clone(), ResolverConfig::default());
        assert_eq!(
            strict.dial_tcp("127.0.0.1", port).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let fallback = ProxyDialer::new(client.clone(), stack.clone(), ResolverConfig::default())
            .with_direct_underlay(Arc::new(hermes_transport::SystemUnderlay::default()));
        fallback.dial_tcp("portal.test", 443).await.unwrap();
        assert_eq!(*stack.0.lock().unwrap(), ["portal.test"]);

        let _direct = fallback.dial_tcp("127.0.0.1", port).await.unwrap();
        let (_accepted, _) = listener.accept().await.unwrap();

        assert_eq!(
            fallback
                .dial_tcp("198.18.9.9", 443)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        client.shutdown().await;
    }
}

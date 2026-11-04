use std::io;
use std::sync::Arc;
use std::time::Duration;

use atrust_client::AtrustClient;
use hermes_proxy::{Credentials, DnsServer, Protocol, ProxyConfig, ProxyServer};
use serde_json::{Value, json};

use crate::cli::Cli;

pub fn credentials(enabled: bool) -> Result<Option<Credentials>, &'static str> {
    if !enabled {
        return Ok(None);
    }
    let username = std::env::var("HERMES_PROXY_USERNAME")
        .map_err(|_| "HERMES_PROXY_USERNAME is required with --proxy-auth")?;
    let password = std::env::var("HERMES_PROXY_PASSWORD")
        .map_err(|_| "HERMES_PROXY_PASSWORD is required with --proxy-auth")?;
    if username.is_empty() || username.len() > 255 || password.is_empty() || password.len() > 255 {
        return Err("proxy username/password must each contain 1..255 UTF-8 bytes");
    }
    Ok(Some(Credentials { username, password }))
}

pub struct Listeners {
    socks: Option<ProxyServer>,
    http: Option<ProxyServer>,
    dns: Option<DnsServer>,
}

impl Listeners {
    pub async fn bind(
        client: Arc<AtrustClient>,
        cli: &Cli,
        credentials: Option<Credentials>,
    ) -> io::Result<Self> {
        let dialer = Arc::new(atrust_net::ProxyDialer::new(
            client.clone(),
            Arc::new(atrust_net::AtrustStack::new(client)),
            atrust_net::ResolverConfig {
                servers: cli.remote_dns.clone(),
                ..Default::default()
            },
        ));
        let config = ProxyConfig {
            credentials,
            ..Default::default()
        };
        let mut listeners = Self {
            socks: None,
            http: None,
            dns: None,
        };
        let result = async {
            if !cli.no_socks {
                listeners.socks = Some(
                    ProxyServer::bind(
                        cli.socks_bind,
                        Protocol::Socks5,
                        dialer.clone(),
                        config.clone(),
                    )
                    .await?,
                );
            }
            if !cli.no_http {
                listeners.http = Some(
                    ProxyServer::bind(cli.http_bind, Protocol::Http, dialer.clone(), config)
                        .await?,
                );
            }
            if let Some(address) = cli.dns_bind {
                listeners.dns = Some(
                    DnsServer::bind(
                        address,
                        Arc::new(hermes_proxy::PolicyDns {
                            dialer,
                            max_ttl: Duration::from_secs(60),
                        }),
                    )
                    .await?,
                );
            }
            Ok::<_, io::Error>(())
        }
        .await;
        if let Err(error) = result {
            let _ = listeners.shutdown().await;
            return Err(error);
        }
        Ok(listeners)
    }

    pub fn addresses(&self) -> Value {
        json!({
            "socks5": self.socks.as_ref().map(|s| s.local_addr().to_string()),
            "http": self.http.as_ref().map(|s| s.local_addr().to_string()),
            "dns": self.dns.as_ref().map(|s| s.local_addr().to_string()),
        })
    }

    pub fn is_finished(&self) -> bool {
        self.socks.as_ref().is_some_and(ProxyServer::is_finished)
            || self.http.as_ref().is_some_and(ProxyServer::is_finished)
            || self.dns.as_ref().is_some_and(DnsServer::is_finished)
    }

    pub async fn shutdown(self) -> io::Result<()> {
        let mut result = Ok(());
        if let Some(server) = self.socks {
            result = result.and(server.shutdown().await);
        }
        if let Some(server) = self.http {
            result = result.and(server.shutdown().await);
        }
        if let Some(server) = self.dns {
            result = result.and(server.shutdown().await);
        }
        result
    }
}

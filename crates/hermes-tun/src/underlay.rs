use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use hermes_transport::{SystemUnderlay, UnderlayDialer, UnderlayOptions};
use tokio::net::TcpStream;

/// The TUN runtime may dial only the literal endpoints excluded from its plan.
/// DNS changes or a new resource generation cannot create a tunnel loop.
#[derive(Debug)]
pub struct PinnedUnderlay {
    allowed: HashSet<SocketAddr>,
    system: SystemUnderlay,
}

impl PinnedUnderlay {
    pub fn new(endpoints: impl IntoIterator<Item = SocketAddr>, options: UnderlayOptions) -> Self {
        Self {
            allowed: endpoints.into_iter().collect(),
            system: SystemUnderlay::new(options),
        }
    }
}

#[async_trait]
impl UnderlayDialer for PinnedUnderlay {
    async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let ip = host
            .parse()
            .map_err(|_| io::Error::other("TUN underlay requires a pinned literal IP"))?;
        if !self.allowed.contains(&SocketAddr::new(ip, port)) {
            return Err(io::Error::other(
                "endpoint is outside the protected TUN underlay",
            ));
        }
        self.system.connect(host, port).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_preprotected_literal_endpoints_can_dial() {
        let pinned = PinnedUnderlay::new(
            ["192.0.2.1:441".parse().unwrap()],
            UnderlayOptions::default(),
        );
        assert!(
            pinned
                .connect("192.0.2.1", 442)
                .await
                .unwrap_err()
                .to_string()
                .contains("outside")
        );
        assert!(
            pinned
                .connect("192.0.2.2", 441)
                .await
                .unwrap_err()
                .to_string()
                .contains("outside")
        );
        assert!(
            pinned
                .connect("node.test", 441)
                .await
                .unwrap_err()
                .to_string()
                .contains("literal")
        );
    }
}

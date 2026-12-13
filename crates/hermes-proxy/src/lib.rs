//! Bounded local proxy listeners sharing one address-oriented dialer.
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use atrust_net::ProxyConnector;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

mod dns;
mod http;
mod pac;
mod socks;
pub use dns::{DnsResponder, DnsServer, PolicyDns};
pub use pac::{PacServer, PacTargets, render_pac};

#[derive(Default, Debug)]
pub struct TrafficCounter {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

impl TrafficCounter {
    pub fn record_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
        )
    }
}

pub(crate) struct CountingStream<S> {
    inner: S,
    traffic: Option<Arc<TrafficCounter>>,
}

impl<S> CountingStream<S> {
    pub(crate) fn new(inner: S, traffic: Option<Arc<TrafficCounter>>) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0
                && let Some(traffic) = &self.traffic
            {
                traffic.record_rx(delta as u64);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
            && let Some(traffic) = &self.traffic
        {
            traffic.record_tx(*n as u64);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials([REDACTED])")
    }
}

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub credentials: Option<Credentials>,
    pub traffic: Option<Arc<TrafficCounter>>,
}
impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_connections: 256,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(45),
            credentials: None,
            traffic: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Protocol {
    Socks5,
    Http,
}

#[derive(Debug)]
pub struct ProxyServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
}

impl ProxyServer {
    pub async fn bind(
        address: SocketAddr,
        protocol: Protocol,
        connector: Arc<dyn ProxyConnector>,
        config: ProxyConfig,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let (stop, mut stopping) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let task = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stopping.changed() => break,
                    _ = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept() => {
                        let (stream, peer) = accepted?;
                        let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                        let connector = connector.clone(); let config = config.clone();
                        clients.spawn(async move {
                            let _permit = permit;
                            let _ = match protocol {
                                Protocol::Http => http::serve(stream,connector,config).await,
                                Protocol::Socks5 => socks::serve(stream,peer,connector,config).await,
                            };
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
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    /// Lets a process supervisor detect unexpected listener termination.
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
    pub async fn shutdown(mut self) -> io::Result<()> {
        self.stop.send_replace(true);
        (&mut self.task).await.map_err(io::Error::other)?
    }
}
impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        self.task.abort();
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
async fn connect(
    connector: &dyn ProxyConnector,
    host: &str,
    port: u16,
    budget: Duration,
) -> io::Result<atrust_net::TcpStream> {
    tokio::time::timeout(budget, connector.dial_tcp(host, port))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy connection deadline exceeded",
            )
        })?
}

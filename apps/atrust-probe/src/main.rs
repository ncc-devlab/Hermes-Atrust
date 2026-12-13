use std::env;
use std::fs::OpenOptions;
use std::io::{BufWriter, Write as _};
#[cfg(all(unix, test))]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use atrust_auth::{
    AuthClient, AuthConfigOptions, AuthConfiguration, AuthError, FlowProtocol, LoginMethod,
    PasswordCredentials, SessionMaterial, SessionProgress, StoredSession, UnadvertisedNode,
    extract_sid_from_cookies, generate_provisional_sign_key, select_node, select_node_with,
};
use atrust_browser::{BrowserKind, BrowserLoginResult, WebDriverBrowser, append_trace_event};
use clap::{Parser, Subcommand, ValueEnum};
use hermes_logging::{LogFormat, LoggerConfig};
use hermes_model::{ConnectionId, DeviceId, GatewayEndpoint, SecretString, SessionId, SignKey};
use hermes_transport::{
    HttpTransport, NodeTlsProbeOutcome, ReqwestTransport, ReqwestTransportConfig, TargetTlsProfile,
    TlsPolicy, connect_tls_over_with_profile, probe_node_tls,
};
use rand::Rng as _;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tracing::{error, info, warn};
use url::Url;

#[derive(Debug, Parser)]
#[command(
    about = "aTrust protocol probe for auth discovery and controlled interactive login",
    version
)]
struct Cli {
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 443)]
    port: u16,
    /// Disable peer certificate verification for incompatible private gateways.
    #[arg(long)]
    insecure_tls: bool,
    #[arg(long)]
    json_logs: bool,
    /// Append probe logs to this file (also still printed to stderr).
    #[arg(long)]
    log_file: Option<PathBuf>,
    /// Append a full-fidelity browser/control-plane trace as JSONL.
    ///
    /// The trace is deliberately NOT redacted: cookies, SID, SignKey, request
    /// bodies (including the CAS credential POST) and full URLs are written
    /// verbatim so a line can be diffed against a packet capture. The file is
    /// created 0600 — treat it as credential material and never attach it to a
    /// report. Diagnostic logs stay separate and default to `warn`.
    #[arg(long)]
    browser_trace_file: Option<PathBuf>,
    /// Whole-request HTTP timeout in seconds for gateway API calls.
    #[arg(long, default_value_t = 120)]
    http_timeout_seconds: u64,
    /// Maximum response body size for gateway API calls (bytes).
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    max_response_body: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum TargetTlsProfileArg {
    #[default]
    Default,
    NoResumption,
    Tls12Only,
    Tls12OnlyNoResumption,
    Tls13Only,
}

impl From<TargetTlsProfileArg> for TargetTlsProfile {
    fn from(value: TargetTlsProfileArg) -> Self {
        match value {
            TargetTlsProfileArg::Default => Self::Default,
            TargetTlsProfileArg::NoResumption => Self::NoResumption,
            TargetTlsProfileArg::Tls12Only => Self::Tls12Only,
            TargetTlsProfileArg::Tls12OnlyNoResumption => Self::Tls12OnlyNoResumption,
            TargetTlsProfileArg::Tls13Only => Self::Tls13Only,
        }
    }
}

#[derive(Debug, clap::Args)]
struct TunArgs {
    #[arg(
        long,
        required_unless_present = "resource_file",
        conflicts_with = "resource_file"
    )]
    session_file: Option<PathBuf>,
    /// Preview a saved clientResource without logging in or connecting a node.
    #[arg(long, conflicts_with = "apply")]
    resource_file: Option<PathBuf>,
    /// Install the previewed split routes and run the TUN (requires admin).
    #[arg(long)]
    apply: bool,
    /// Required when IP resources span multiple node groups.
    #[arg(long)]
    node_group: Option<String>,
    /// Narrow the server's IP resources to these CIDRs; never adds permission.
    #[arg(long, value_delimiter = ',')]
    include: Vec<hermes_tun::Ipv4Net>,
    /// Preserve additional proxy endpoints or networks on their current path.
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<hermes_tun::Ipv4Net>,
    #[arg(long)]
    insecure_node_tls: bool,
    #[arg(long)]
    bind_interface: Option<String>,
    #[arg(long)]
    bind_address: Option<std::net::IpAddr>,
    #[arg(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(576..=1400))]
    mtu: u16,
    /// Automatically stop and release routes after a bounded trial.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    run_seconds: Option<u64>,
}

#[derive(Debug, clap::Args)]
struct ServeArgs {
    #[arg(long)]
    session_file: PathBuf,
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks_bind: std::net::SocketAddr,
    #[arg(long, default_value = "127.0.0.1:1081")]
    http_bind: std::net::SocketAddr,
    #[arg(long)]
    no_http: bool,
    /// Optional local UDP/TCP DNS listener with domain-aware Fake IP.
    #[arg(long)]
    dns_bind: Option<std::net::SocketAddr>,
    /// Override advertised DNS servers, as comma-separated IPv4:port values.
    #[arg(long, value_delimiter = ',')]
    remote_dns: Vec<std::net::SocketAddrV4>,
    /// Relax TLS verification for data nodes independently of gateway TLS.
    #[arg(long)]
    insecure_node_tls: bool,
    #[arg(long)]
    bind_interface: Option<String>,
    #[arg(long)]
    bind_address: Option<std::net::IpAddr>,
    /// Require HERMES_PROXY_USERNAME and HERMES_PROXY_PASSWORD for both proxies.
    #[arg(long)]
    proxy_auth: bool,
    /// Watch for a newly authenticated session file; this does not renew SID TTL.
    #[arg(long, default_value_t = 5)]
    session_poll_seconds: u64,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Preview or activate an IPv4 split TUN; preserves default route and DNS.
    Tun(TunArgs),
    #[command(hide = true)]
    TunWatchdog,
    /// Serve local proxies from an authenticated session; reload changed credentials.
    Serve(ServeArgs),
    /// Fetch authentication methods without logging in.
    AuthConfig {
        /// Emit only public authentication method metadata as JSON on stdout.
        #[arg(long)]
        output_json: bool,
        #[arg(long)]
        modified: bool,
        #[arg(long)]
        need_ticket: bool,
    },
    /// Perform one local password authentication attempt using environment credentials.
    Password {
        #[arg(long, default_value = "local")]
        login_domain: String,
        /// Persist the resulting session so later subcommands can reuse it.
        /// The file holds live cookies, the SID, and the SignKey; it is forced to 0600.
        #[arg(long)]
        session_file: Option<PathBuf>,
    },
    /// Show the server-provided CAS entry point without opening a browser.
    CasStart {
        #[arg(long)]
        login_domain: String,
    },
    /// Complete interactive CAS login in a WebDriver browser session.
    CasLogin {
        #[arg(long)]
        login_domain: String,
        #[arg(long, default_value = "http://127.0.0.1:9515")]
        webdriver_url: String,
        /// Browser engine used for interactive login: chrome or firefox.
        #[arg(long, default_value = "chrome")]
        browser: String,
        /// Maximum wait while observing the browser. Harvest starts only after you close it.
        #[arg(long, default_value_t = 1800)]
        timeout_seconds: u64,
        /// Harvest automatically when the gateway completion page has issued a SID.
        /// The browser is never clicked or filled; an MFA page therefore times out.
        #[arg(long)]
        automatic_completion: bool,
        #[arg(long)]
        keep_browser_open: bool,
        /// Phase B: after harvest + clientResource, TLS-smoke every advertised data-plane
        /// endpoint in this same process (no init frame, no tunnel). Off by default.
        #[arg(long)]
        probe_nodes: bool,
        /// Per-node TLS connect timeout (seconds) used by `--probe-nodes`.
        #[arg(long, default_value_t = 5)]
        node_connect_timeout_seconds: u64,
        /// Export a one-shot interoperability session JSON after onlineInfo succeeds.
        /// The file contains live gateway cookies and is forced to mode 0600.
        #[arg(long)]
        compat_client_data_file: Option<PathBuf>,
        /// Persist the harvested session so `tcp-dial`, `node-probe`, and
        /// `client-resource` can reuse this CAS login in a later process instead
        /// of repeating IDS + slider + SMS. Forced to 0600; holds live cookies,
        /// the SID, the DeviceID/ConnectionID pair, and the SignKey.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Perform one SID-only Get-IP exchange against this explicit `host:port` node.
        /// No L3 packet forwarding, TUN, DNS, routes, or retries are started.
        #[arg(long)]
        get_ip_node: Option<String>,
        #[arg(long, default_value_t = 8)]
        get_ip_timeout_seconds: u64,
    },
    /// Fetch clientResource for an existing session.
    ///
    /// Uses `--session-file` when given, otherwise the cookie jar of the current
    /// probe process (i.e. chained after `cas-login` in the same invocation).
    ClientResource {
        /// Session saved earlier by `cas-login --session-file` or `password --session-file`.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Save the raw response body so resource matching can be replayed offline
        /// with `resource-match --resource-file`. Server policy, not credentials.
        #[arg(long)]
        save_body: Option<PathBuf>,
    },
    /// Validate a stored session with authConfig and onlineInfo only.
    SessionCheck {
        #[arg(long)]
        session_file: PathBuf,
    },
    /// Test the smallest cookie subset that restores control-plane and Get-IP access.
    ///
    /// Each arm uses a fresh empty cookie jar. Credential values are never printed
    /// or written; this command does not modify the source session file.
    SidCoverage {
        /// Fresh session captured by `cas-login`; used read-only as the credential source.
        #[arg(long)]
        session_file: PathBuf,
        /// Optional advertised data node `host:port`. Without it, probe and select
        /// the fastest endpoint from that arm's clientResource response.
        #[arg(long)]
        node: Option<String>,
        /// Disable certificate verification for the data node only. Gateway TLS
        /// remains controlled by the top-level policy and should stay strict.
        #[arg(long)]
        insecure_node_tls: bool,
        #[arg(long, default_value_t = 20)]
        get_ip_timeout_seconds: u64,
    },
    /// Run the interleaved minimal-material experiment in one process.
    ///
    /// The fixed order is B0, K1, B0-check, C1, B0-check, D1, B0-check,
    /// F1, B0-final. Every arm starts from an empty cookie jar containing only
    /// the stored SID and its matching signature, and owns at most one L3 session.
    MinimalMaterialCoverage {
        /// Fresh session captured by `cas-login`; used read-only.
        #[arg(long)]
        session_file: PathBuf,
        /// Authorized IPv4 destination for the packet round trip.
        #[arg(long)]
        l3_target: String,
        /// Packet used for every arm. Use UDP only with an echo target.
        #[arg(long, value_enum, default_value_t = L3Probe::IcmpEcho)]
        l3_probe: L3Probe,
        /// UDP application payload bytes, valid only with `--l3-probe udp`.
        #[arg(long, value_parser = clap::value_parser!(u16).range(0..=65507))]
        payload_bytes: Option<u16>,
        /// Source port for synthetic TCP/UDP packets.
        #[arg(long, default_value_t = 40000)]
        src_port: u16,
        /// Authorized HTTPS destination reached through the TCP tunnel.
        #[arg(long)]
        https_target: String,
        /// Pin an advertised data node. Without this, each arm probes advertised nodes.
        #[arg(long)]
        node: Option<String>,
        /// Disable certificate verification for the data node only.
        #[arg(long)]
        insecure_node_tls: bool,
        /// Disable certificate verification for target TLS inside the tunnel only.
        #[arg(long)]
        insecure_target_tls: bool,
        #[arg(long, value_enum, default_value_t)]
        target_tls_profile: TargetTlsProfileArg,
        #[arg(long, default_value_t = 20)]
        connect_timeout_seconds: u64,
        #[arg(long, default_value_t = 20)]
        handshake_timeout_seconds: u64,
        #[arg(long, default_value_t = 10)]
        reply_timeout_seconds: u64,
        #[arg(long, default_value_t = 30)]
        application_timeout_seconds: u64,
    },
    /// Compare two stored sessions without exposing credential values.
    SessionCompare {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
    },
    /// E11 headless candidate: gateway ticketExchange followed by sessionIdExchange.
    E11HeadlessTicketExchange {
        /// Fresh externally established session. Read-only.
        #[arg(long)]
        session_file: PathBuf,
        /// Isolated candidate output; the caller validates it before committing.
        #[arg(long)]
        s1_temp_file: PathBuf,
        /// Run the exchange when S0 reaches this age.
        #[arg(long, default_value_t = 300)]
        exchange_at_session_age_seconds: u64,
        #[arg(long, default_value_t = 900)]
        max_initial_session_age_seconds: u64,
    },
    /// E11 R2-B1: keep one browser alive and request a fresh CAS challenge after T0.
    #[command(name = "e11-r2-short-window")]
    E11R2ShortWindow {
        #[arg(long)]
        login_domain: String,
        #[arg(long, default_value = "http://127.0.0.1:9518")]
        webdriver_url: String,
        #[arg(long, default_value = "chrome")]
        browser: String,
        /// Maximum time allowed for the operator to finish the T0 CAS/MFA flow.
        #[arg(long, default_value_t = 1800)]
        interaction_timeout_seconds: u64,
        /// Delay from validated S0 creation to the unattended second challenge.
        #[arg(long, default_value_t = 300)]
        renewal_after_seconds: u64,
        /// Maximum wait for the second challenge; no interaction is permitted.
        #[arg(long, default_value_t = 300)]
        unattended_timeout_seconds: u64,
        #[arg(long)]
        s0_file: PathBuf,
        /// Candidate output. The caller must validate data-plane access before renaming it.
        #[arg(long)]
        s1_temp_file: PathBuf,
    },
    /// E11 R1: test whether authConfig repeatedly extends an existing SID.
    ///
    /// Keeps one cookie jar alive across the hold, then proves control-plane and
    /// Get-IP validity. It never opens a browser or writes session credentials.
    SessionRenewal {
        /// Existing externally refreshed session. Read-only.
        #[arg(long)]
        session_file: PathBuf,
        /// Run the first attributable authConfig candidate at this elapsed time.
        #[arg(long, default_value_t = 7200)]
        first_renewal_after_seconds: u64,
        /// Validate the first candidate at this elapsed time, before calling again.
        #[arg(long, default_value_t = 14400)]
        first_validation_after_seconds: u64,
        /// Delay between later validation-and-renewal checkpoints.
        #[arg(long, default_value_t = 11700)]
        renewal_interval_seconds: u64,
        /// Additional renewal intervals after the first decisive validation.
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(0..=4))]
        repeat_renewals: u8,
        /// Data-plane node used for the final SID-only Get-IP proof.
        #[arg(long)]
        node: String,
        #[arg(long, default_value_t = 20)]
        get_ip_timeout_seconds: u64,
    },
    /// Ask the resource matcher which app / node group carries a destination.
    ///
    /// Pure lookup against `clientResource`: no dial, no init frame, no tunnel.
    /// An unmatched destination is exactly what the data plane must refuse to
    /// send, so `matched=false` is a valid, expected result.
    ///
    /// With `--resource-file` this runs fully offline against a saved body.
    ResourceMatch {
        /// Destination as `host:port`; an IPv4 literal uses the IP table, a name
        /// uses the domain table (names are not resolved locally first).
        #[arg(long)]
        target: String,
        /// Flow protocol: tcp, udp, or icmp. ICMP ignores the port.
        #[arg(long, default_value = "tcp")]
        protocol: String,
        /// Match against a `clientResource` body saved by `client-resource --save-body`,
        /// with no session and no network. Takes precedence over `--session-file`.
        #[arg(long)]
        resource_file: Option<PathBuf>,
        /// Session saved earlier by `cas-login --session-file` or `password --session-file`.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Also list every lower-ranked candidate, to inspect an ambiguous table.
        #[arg(long)]
        show_all: bool,
    },
    /// TLS-only smoke probe of data-plane nodes (no init frame / tunnel).
    ///
    /// Without `--address`, loads `clientResource` from `--session-file` when given,
    /// otherwise from the current process cookie jar.
    NodeProbe {
        /// Probe only the first endpoint of each group. By default every endpoint is probed.
        /// Ignored with `--address` or `--group`.
        #[arg(long)]
        primary: bool,
        /// Restrict to a single node group id when set.
        #[arg(long)]
        group: Option<String>,
        /// Direct `host:port` TLS probe without loading resources (Phase B smoke).
        #[arg(long)]
        address: Option<String>,
        /// Session saved earlier by `cas-login --session-file` or `password --session-file`.
        #[arg(long)]
        session_file: Option<PathBuf>,
        #[arg(long, default_value_t = 5)]
        timeout_seconds: u64,
    },
    /// Phase C: establish a session, then dial one TCP tunnel and complete the aTrust handshake.
    ///
    /// The login method matches the authentication stage: pass `--session-file` to reuse a
    /// session already established by `cas-login` (the only workable path on a gateway that
    /// requires CAS + MFA), or omit it to run one local password login from
    /// `HERMES_ATRUST_USERNAME` / `HERMES_ATRUST_PASSWORD`.
    /// This is a live data-plane action. It automatically matches the target to
    /// one appId/node group and may retry one transient establishment failure.
    /// Credentials and application data are never replayed.
    TcpDial {
        /// Login domain for the password path. Ignored with `--session-file`.
        #[arg(long, default_value = "local")]
        login_domain: String,
        /// Reuse a session saved by `cas-login --session-file` instead of logging in.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Data-plane node `host:port`. Must be one of the endpoints advertised in
        /// clientResource unless `--allow-unadvertised-node` is set. Without it,
        /// every advertised endpoint is probed and the lowest-latency one wins.
        #[arg(long)]
        node: Option<String>,
        /// Permit a `--node` that the gateway never advertised.
        ///
        /// Selection is fail-closed by default: an address the server did not
        /// offer is either a stale note or a misdirection. Use this only while
        /// the advertised list is itself under investigation.
        #[arg(long)]
        allow_unadvertised_node: bool,
        /// Dial `--node` directly, without the latency probe that precedes it.
        ///
        /// The probe completes a full TLS handshake to the node and drops it
        /// having sent nothing. This makes the dial the process's only
        /// connection to the node, providing a controlled single-dial baseline.
        /// This lets the probe be ruled in or out as an influence on the dial.
        #[arg(long, requires = "node")]
        skip_node_probe: bool,
        /// Server-side destination the tunnel connects to, as `host:port`.
        #[arg(long)]
        target: String,
        /// Optional assertion for the automatically matched appId. A mismatch is
        /// rejected; this never overrides server policy.
        #[arg(long)]
        app_id: Option<String>,
        /// After the handshake, send a plaintext GET and accumulate the response.
        #[arg(long, conflicts_with = "send_https")]
        send_http: bool,
        /// Establish TLS to the target inside the aTrust tunnel, then GET `/`.
        #[arg(long, conflicts_with = "send_http")]
        send_https: bool,
        /// Send one captured ClientHello and report only the TLS record header response.
        #[arg(long, conflicts_with_all = ["send_http", "send_https"])]
        raw_client_hello_file: Option<PathBuf>,
        /// Disable certificate verification only for target TLS inside the tunnel.
        #[arg(long, requires = "send_https")]
        insecure_target_tls: bool,
        /// Target-side TLS compatibility profile; never affects node TLS.
        #[arg(long, value_enum, default_value_t)]
        target_tls_profile: TargetTlsProfileArg,
        /// Whole application probe budget, including target TLS and response reads.
        #[arg(long, default_value_t = 30)]
        application_timeout_seconds: u64,
        #[arg(long, default_value_t = atrust_tcp::TCP_DIAL_TIMEOUT.as_secs())]
        connect_timeout_seconds: u64,
        #[arg(long, default_value_t = atrust_tcp::TCP_DIAL_TIMEOUT.as_secs())]
        handshake_timeout_seconds: u64,
    },
    /// Phase D: one SID-only Get-IP exchange against a node, then disconnect.
    ///
    /// Unlike `cas-login --get-ip-node`, this reuses a stored session, so a
    /// Get-IP rerun costs one TLS connection instead of a full IDS + slider +
    /// SMS login. Starts no L3 session, TUN, DNS, or routes.
    GetIp {
        /// Login domain for the password path. Ignored with `--session-file`.
        #[arg(long, default_value = "local")]
        login_domain: String,
        /// Reuse a session saved by `cas-login --session-file`.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Data-plane node `host:port`. Without it, every advertised endpoint is
        /// probed and the lowest-latency one wins.
        #[arg(long)]
        node: Option<String>,
        /// Permit a `--node` that the gateway never advertised.
        ///
        /// Selection is fail-closed by default: an address the server did not
        /// offer is either a stale note or a misdirection. Use this only while
        /// the advertised list is itself under investigation.
        #[arg(long)]
        allow_unadvertised_node: bool,
        #[arg(long, default_value_t = 15)]
        timeout_seconds: u64,
    },
    /// Phase D milestone: one L3 session — Get-IP, one flow authorization, and
    /// one hand-built IP packet round trip.
    ///
    /// Deliberately stops there: no TUN, no DNS, no route changes. The packet is
    /// constructed in-process so a failure stays inside the protocol rather than
    /// spreading into the kernel routing table.
    L3Session {
        /// Login domain for the password path. Ignored with `--session-file`.
        #[arg(long, default_value = "local")]
        login_domain: String,
        /// Reuse a session saved by `cas-login --session-file`.
        #[arg(long)]
        session_file: Option<PathBuf>,
        /// Data-plane node `host:port`. Without it, every advertised endpoint is
        /// probed and the lowest-latency one wins.
        #[arg(long)]
        node: Option<String>,
        /// Permit a `--node` that the gateway never advertised.
        ///
        /// Selection is fail-closed by default: an address the server did not
        /// offer is either a stale note or a misdirection. Use this only while
        /// the advertised list is itself under investigation.
        #[arg(long)]
        allow_unadvertised_node: bool,
        /// Destination `host:port` for the authorized flow. Must be an IPv4
        /// literal: L3 carries packets, and resolving a name here would invent a
        /// destination the resource table never authorized.
        #[arg(long)]
        target: String,
        /// Optional assertion for the automatically matched appId. A mismatch is
        /// rejected; this never overrides the matched node group.
        #[arg(long)]
        app_id: Option<String>,
        /// Source port for the synthetic flow.
        #[arg(long, default_value_t = 40000)]
        src_port: u16,
        /// Packet to send after authorization.
        #[arg(long, value_enum, default_value_t = L3Probe::IcmpEcho)]
        probe: L3Probe,
        /// UDP application payload bytes, excluding the IPv4 and UDP headers.
        /// Valid only with `--probe udp`.
        #[arg(long, value_parser = clap::value_parser!(u16).range(0..=65507))]
        payload_bytes: Option<u16>,
        /// Send a DNS A query instead of the deterministic UDP echo payload.
        /// Mutually exclusive with `--payload-bytes`; valid only with `--probe udp`.
        #[arg(long, conflicts_with = "payload_bytes")]
        dns_name: Option<String>,
        /// Use DNS QTYPE ANY with `--dns-name` instead of QTYPE A.
        #[arg(long, requires = "dns_name")]
        dns_any: bool,
        /// Skip the packet round trip and stop after authorization.
        #[arg(long)]
        auth_only: bool,
        /// Budget for TCP + TLS + Get-IP. Live Xidian TLS connect alone has been
        /// measured at ~6.3s, so keep this well above the 8s auth timeout.
        #[arg(long, default_value_t = 20)]
        connect_timeout_seconds: u64,
        /// How long to wait for one inbound packet after sending.
        #[arg(long, default_value_t = 10)]
        reply_timeout_seconds: u64,
        /// Refresh clientResource in the background while this L3 owner is alive.
        #[arg(long, default_value_t = 60)]
        resource_refresh_seconds: u64,
        /// E7: keep the established session alive, then authorize a fresh flow.
        #[arg(long, default_value_t = 0)]
        hold_seconds: u64,
        /// Heartbeat cadence while the session is alive.
        #[arg(long, default_value_t = 25)]
        heartbeat_seconds: u64,
        /// E7 status sampling cadence during the hold.
        #[arg(long, default_value_t = 60)]
        status_interval_seconds: u64,
        /// E7: send one data packet on the authorized flow this often during the
        /// hold. Zero (default) keeps the session data-idle.
        ///
        /// This is the discriminator between an idle timeout and an absolute
        /// connection lifetime: every long run so far was `--auth-only`, so no
        /// `0x14` ever went out and the two explanations are indistinguishable.
        #[arg(long, default_value_t = 0)]
        data_keepalive_seconds: u64,
        /// E7: after observing closure, require the manager to establish a new
        /// session and authorize a fresh flow on it.
        #[arg(long)]
        reconnect_after_close: bool,
        /// E7: deliberately close the original L3 connection after this many
        /// seconds, then exercise `--reconnect-after-close` while the SID is fresh.
        #[arg(long)]
        force_reconnect_after_seconds: Option<u64>,
        /// E8: number of distinct source-port flows authorized together.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=64))]
        concurrent_flows: u16,
        /// E8: racing callers sharing each distinct flow.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=64))]
        callers_per_flow: u16,
        /// Overall deadline for an E8 concurrency batch.
        #[arg(long, default_value_t = 15)]
        experiment_timeout_seconds: u64,
    },
}

/// Which hand-built packet `l3-session` sends.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum L3Probe {
    /// ICMP echo request. Round trips against any peer that answers ping, and
    /// needs no listening service at the destination.
    IcmpEcho,
    /// TCP SYN. Proves the five-tuple path but needs a listener to answer.
    TcpSyn,
    /// UDP datagram with a deterministic payload. E6 requires an authorized
    /// echo service so the returned bytes can be checked exactly.
    Udp,
}

fn dns_query_payload(
    name: &str,
    id: u16,
    query_type: u16,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return Err("DNS name must be a non-empty absolute name without a trailing dot".into());
    }
    let mut payload = Vec::with_capacity(name.len() + 18);
    payload.extend_from_slice(&id.to_be_bytes());
    payload.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    payload.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    payload.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("DNS name contains an invalid label".into());
        }
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&query_type.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(payload)
}

fn validate_dns_response(
    packet: &[u8],
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    vip: std::net::Ipv4Addr,
    src_port: u16,
    query: &[u8],
) -> Result<DnsResponseMetadata, Box<dyn std::error::Error>> {
    let flow = atrust_client::parse_ipv4_flow(packet)?;
    if flow.src_addr != target_ip || flow.dst_addr != vip {
        return Err("DNS reply addresses do not reverse the submitted flow".into());
    }
    if flow.src_port != target_port || flow.dst_port != src_port {
        return Err("DNS reply ports do not reverse the submitted flow".into());
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let udp = packet.get(ihl..).ok_or("DNS reply is missing UDP data")?;
    if udp.len() < 8 || usize::from(u16::from_be_bytes([udp[4], udp[5]])) != udp.len() {
        return Err("DNS reply has an invalid UDP length".into());
    }
    let body = &udp[8..];
    if body.len() < 12 || body[0..2] != query[0..2] {
        return Err("DNS reply has a missing or mismatched transaction ID".into());
    }
    let flags = u16::from_be_bytes([body[2], body[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS reply does not have the response bit set".into());
    }
    if u16::from_be_bytes([body[4], body[5]]) != 1 {
        return Err("DNS reply does not contain exactly one question".into());
    }
    if body[12..].is_empty() {
        return Err("DNS reply has no question section".into());
    }
    Ok(DnsResponseMetadata {
        dns_bytes: body.len(),
        truncated: flags & 0x0200 != 0,
        authoritative: flags & 0x0400 != 0,
        recursion_available: flags & 0x0080 != 0,
        rcode: (flags & 0x000f) as u8,
        answers: u16::from_be_bytes([body[6], body[7]]),
        authorities: u16::from_be_bytes([body[8], body[9]]),
        additionals: u16::from_be_bytes([body[10], body[11]]),
    })
}

#[derive(Debug)]
struct DnsResponseMetadata {
    dns_bytes: usize,
    truncated: bool,
    authoritative: bool,
    recursion_available: bool,
    rcode: u8,
    answers: u16,
    authorities: u16,
    additionals: u16,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let logger = LoggerConfig {
        format: if cli.json_logs {
            LogFormat::Json
        } else {
            LogFormat::Compact
        },
        // Distribution builds default to warning-only; HERMES_LOG opts into diagnostics.
        default_filter: "warn".to_owned(),
        log_file: cli.log_file.clone(),
        ..LoggerConfig::default()
    };
    if let Err(error) = hermes_logging::init(&logger) {
        eprintln!("failed to initialize logger: {error}");
        return ExitCode::FAILURE;
    }
    // Warn level so this is visible under the distribution default filter: the
    // trace records live credentials verbatim and the operator must know.
    if let Some(path) = cli.browser_trace_file.as_deref() {
        warn!(
            event = "probe.trace_contains_credentials",
            path = %path.display(),
            note = "trace records cookies, SID, SignKey, and credential request bodies verbatim (file mode 0600)"
        );
    }
    info!(
        event = "probe.logger_ready",
        log_file = cli
            .log_file
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        http_timeout_seconds = cli.http_timeout_seconds,
        max_response_body = cli.max_response_body
    );

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!(
                event = "probe.failed",
                error = %error,
                error_debug = ?error
            );
            let mut source = error.source();
            let mut depth = 0u32;
            while let Some(cause) = source {
                error!(
                    event = "probe.failed_cause",
                    depth,
                    cause = %cause,
                    cause_debug = ?cause
                );
                source = cause.source();
                depth += 1;
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    if matches!(cli.command, Command::TunWatchdog) {
        hermes_tun::watchdog().await?;
        return Ok(());
    }
    let endpoint = GatewayEndpoint::new(cli.host, cli.port)?;
    let tls_policy = if cli.insecure_tls {
        TlsPolicy::DangerousAcceptInvalidCertificates
    } else {
        TlsPolicy::Verify
    };
    let http_timeout = Duration::from_secs(cli.http_timeout_seconds.max(1));
    let max_response_body = cli.max_response_body.max(1);
    let underlay_options = match &cli.command {
        Command::Serve(args) => hermes_transport::UnderlayOptions {
            local_address: args.bind_address,
            interface: args.bind_interface.clone(),
        },
        Command::Tun(args) => hermes_transport::UnderlayOptions {
            local_address: args.bind_address,
            interface: args.bind_interface.clone(),
        },
        _ => hermes_transport::UnderlayOptions::default(),
    };
    let transport_config = ReqwestTransportConfig {
        tls_policy,
        timeout: http_timeout,
        max_response_body,
    };
    let gateway_pins = if matches!(
        cli.command,
        Command::Tun(TunArgs {
            resource_file: None,
            ..
        })
    ) {
        vec![(
            endpoint.host().to_owned(),
            tokio::net::lookup_host((endpoint.host(), endpoint.port()))
                .await?
                .collect(),
        )]
    } else {
        vec![]
    };
    let transport = Arc::new(ReqwestTransport::new_with_pinned_underlay(
        &transport_config,
        &underlay_options,
        &gateway_pins,
    )?);
    info!(
        event = "probe.transport_ready",
        timeout_ms = http_timeout.as_millis(),
        max_response_body
    );
    let client = Arc::new(AuthClient::new(endpoint.clone(), transport.clone()));

    match cli.command {
        Command::Tun(args) => {
            run_tun(
                client,
                transport,
                &endpoint,
                args,
                underlay_options,
                &gateway_pins,
            )
            .await?
        }
        Command::TunWatchdog => unreachable!("watchdog handled before transport setup"),
        Command::Serve(args) => {
            let initial_session_file = session_fingerprint(&args.session_file).ok();
            let session =
                restore_session(&client, transport.as_ref(), &endpoint, &args.session_file).await?;
            let node_tls = if args.insecure_node_tls {
                TlsPolicy::DangerousAcceptInvalidCertificates
            } else {
                TlsPolicy::Verify
            };
            let runtime = atrust_client::AtrustClient::start(
                client.clone(),
                session.configuration,
                session.material,
                atrust_client::AtrustClientConfig::new(endpoint.clone(), node_tls).with_underlay(
                    Arc::new(hermes_transport::SystemUnderlay::new(
                        underlay_options.clone(),
                    )),
                ),
            )
            .await?;
            let result = serve_proxies(
                runtime.clone(),
                &endpoint,
                &args,
                &transport_config,
                &underlay_options,
                initial_session_file,
            )
            .await;
            runtime.shutdown().await;
            result?;
        }

        Command::AuthConfig {
            output_json,
            modified,
            need_ticket,
        } => {
            let configuration = client
                .auth_config(AuthConfigOptions {
                    modified,
                    need_ticket,
                })
                .await?;
            if output_json {
                let methods: Vec<_> = configuration
                    .methods
                    .iter()
                    .map(|method| {
                        json!({
                            "login_domain": method.login_domain,
                            "auth_type": method.auth_type,
                            "auth_name": method.auth_name,
                        })
                    })
                    .collect();
                println!("{}", json!({"version": 1, "methods": methods}));
            }
            info!(
                event = "probe.auth_config",
                login_state = ?configuration.login_state,
                auth_method_count = configuration.methods.len()
            );
            for method in configuration.methods {
                info!(
                    event = "probe.auth_method",
                    login_domain = method.login_domain,
                    auth_type = method.auth_type,
                    auth_name = method.auth_name
                );
            }
        }
        Command::Password {
            login_domain,
            session_file,
        } => {
            let session =
                password_session(&client, transport.as_ref(), &endpoint, login_domain.clone())
                    .await?;
            log_session_material(&session.material);
            append_probe_trace(
                cli.browser_trace_file.as_deref(),
                "session_material_assembled",
                session_material_trace(&session.material),
            )?;
            if let Some(path) = session_file.as_deref() {
                save_session_file(
                    path,
                    &endpoint,
                    LoginMethod::Password,
                    Some(login_domain),
                    &session.cookies,
                    &session.material,
                )?;
            }
        }
        Command::CasStart { login_domain } => {
            let configuration = client
                .auth_config(AuthConfigOptions {
                    modified: false,
                    need_ticket: true,
                })
                .await?;
            let challenge = client.prepare_cas(&configuration, &login_domain)?;
            info!(
                event = "probe.cas_challenge",
                login_domain = challenge.login_domain(),
                login_url = %challenge.login_url
            );
        }
        Command::CasLogin {
            login_domain,
            webdriver_url,
            browser,
            timeout_seconds,
            automatic_completion,
            keep_browser_open,
            probe_nodes,
            node_connect_timeout_seconds,
            compat_client_data_file,
            session_file,
            get_ip_node,
            get_ip_timeout_seconds,
        } => {
            let configuration = client
                .auth_config(AuthConfigOptions {
                    modified: false,
                    need_ticket: true,
                })
                .await?;
            // configuration is only used to discover the CAS entry; intermediate aTrust
            // multi-step pages must finish in the browser before any credential harvest.
            let challenge = client.prepare_cas(&configuration, &login_domain)?;
            let kind = match browser.as_str() {
                "chrome" => BrowserKind::Chrome,
                "firefox" => BrowserKind::Firefox,
                other => {
                    return Err(
                        format!("unsupported browser `{other}`; use chrome or firefox").into(),
                    );
                }
            };
            let browser = WebDriverBrowser::connect(&webdriver_url, kind).await?;
            info!(
                event = "probe.cas_browser_waiting",
                note = "finish IDS + aTrust MFA fully, then manually close the probe browser to harvest"
            );
            let login_result = if automatic_completion {
                browser
                    .complete_cas_automatically(
                        challenge,
                        std::time::Duration::from_secs(timeout_seconds),
                        cli.browser_trace_file.as_deref(),
                    )
                    .await
            } else {
                browser
                    .complete_cas(
                        challenge,
                        std::time::Duration::from_secs(timeout_seconds),
                        cli.browser_trace_file.as_deref(),
                    )
                    .await
            };
            let login = match login_result {
                Ok(login) => login,
                Err(error) => {
                    // Browser may already be closed by the user; ignore close failures.
                    let _ = browser.close().await;
                    return Err(Box::new(error));
                }
            };
            info!(
                event = "probe.cas_completion_harvested",
                portal_ticket_received = login.exchange.is_some(),
                portal_hits = login.portal_hits,
                final_path = login.final_path.as_deref().unwrap_or(""),
                gateway_cookie_count = login.gateway_cookies.len(),
                gateway_cookie_names = ?login
                    .gateway_cookies
                    .iter()
                    .map(|cookie| cookie.name.as_str())
                    .collect::<Vec<_>>()
            );
            let origin = Url::parse(&format!("https://{}/", gateway_authority(&endpoint)))?;
            let sid_present = login
                .gateway_cookies
                .iter()
                .any(|cookie| cookie.name.eq_ignore_ascii_case("sid"));
            if login.gateway_cookies.is_empty() {
                warn!(event = "probe.gateway_cookies_missing");
            } else {
                transport.import_gateway_cookies(&origin, &login.gateway_cookies)?;
            }
            // Refresh authConfig after browser login so csrf/login state match the session.
            let configuration = client
                .auth_config(AuthConfigOptions {
                    modified: true,
                    need_ticket: false,
                })
                .await?;
            info!(
                event = "probe.post_login_auth_config",
                login_state = ?configuration.login_state,
                csrf_present = !configuration.csrf_token.is_empty()
            );
            append_probe_trace(
                cli.browser_trace_file.as_deref(),
                "auth_config_checked",
                json!({
                    "login_state": format!("{:?}", configuration.login_state),
                    "csrf_present": !configuration.csrf_token.is_empty(),
                }),
            )?;
            // Portal ticket is single-use and was already opened by the browser via continueRequest.
            // Prefer cookie-backed control-plane checks; only fall back to reportEnv if needed.
            let progress = match client.online_info(&configuration).await {
                Ok(username) => SessionProgress::Established {
                    username: Some(username),
                    sid_present,
                },
                Err(online_error) => {
                    warn!(event = "probe.online_info_failed", error = %online_error);
                    let step = match client.auth_check(&configuration).await {
                        Ok(step) => {
                            info!(
                                event = "probe.auth_check",
                                service = %step.service,
                                complete = step.is_complete()
                            );
                            Some(step)
                        }
                        Err(error) => {
                            warn!(event = "probe.auth_check_failed", error = %error);
                            None
                        }
                    };
                    if let Some(step) = step.filter(|step| !step.is_complete()) {
                        SessionProgress::InteractionRequired {
                            service: step.service,
                            auth_id: step.auth_id,
                        }
                    } else if let Some(exchange) = login.exchange.as_ref() {
                        let device_id = DeviceId::new(random_hex(32))?;
                        match client
                            .establish_session_from_portal(&configuration, exchange, &device_id)
                            .await
                        {
                            Ok(progress) => progress,
                            Err(error) => {
                                if !keep_browser_open
                                    && let Err(close_error) = browser.close().await
                                {
                                    warn!(
                                        event = "probe.cas_browser_close_failed",
                                        error = %close_error
                                    );
                                }
                                return Err(format!(
                                    "cookie session failed ({online_error}); portal reportEnv failed ({error})"
                                )
                                .into());
                            }
                        }
                    } else {
                        if !keep_browser_open && let Err(close_error) = browser.close().await {
                            warn!(event = "probe.cas_browser_close_failed", error = %close_error);
                        }
                        return Err(format!(
                            "cookie session failed ({online_error}); no post-MFA portal ticket available"
                        )
                        .into());
                    }
                }
            };
            match progress {
                SessionProgress::Established {
                    username,
                    sid_present,
                } => {
                    info!(
                        event = "probe.session_established",
                        username_present = username.is_some(),
                        sid_present
                    );
                    append_probe_trace(
                        cli.browser_trace_file.as_deref(),
                        "online_info_succeeded",
                        json!({
                            "username_present": username.is_some(),
                            "sid_present": sid_present,
                        }),
                    )?;
                    if let Some(path) = compat_client_data_file.as_deref() {
                        write_compat_client_data(path, &endpoint, &login.gateway_cookies)?;
                        info!(
                            event = "probe.compat_client_data_exported",
                            cookie_count = login.gateway_cookies.len()
                        );
                    }
                    match build_session_material(&login.gateway_cookies, username.as_deref()) {
                        Ok(material) => {
                            log_session_material(&material);
                            append_probe_trace(
                                cli.browser_trace_file.as_deref(),
                                "session_material_assembled",
                                session_material_trace(&material),
                            )?;
                            if let Some(path) = session_file.as_deref() {
                                // Persist the live jar, not just the harvested cookie list:
                                // the gateway may have set further cookies during onlineInfo
                                // and clientResource after the browser import.
                                save_session_file(
                                    path,
                                    &endpoint,
                                    LoginMethod::Cas,
                                    Some(login_domain.clone()),
                                    &transport.session_cookies(&origin),
                                    &material,
                                )?;
                            }
                            if let Some(node) = get_ip_node.as_deref() {
                                let (node_host, node_port) = parse_host_port(node)?;
                                match atrust_l3::get_ipv4(atrust_l3::GetIpv4Request {
                                    node_host: &node_host,
                                    node_port,
                                    tls_policy,
                                    sid: &material.sid,
                                    timeout: Duration::from_secs(get_ip_timeout_seconds.max(1)),
                                })
                                .await
                                {
                                    Ok(response) => {
                                        report_get_ip(
                                            &response,
                                            node_port,
                                            cli.browser_trace_file.as_deref(),
                                        )?;
                                    }
                                    Err(error) => {
                                        append_probe_trace(
                                            cli.browser_trace_file.as_deref(),
                                            "get_ip_failed",
                                            json!({
                                                "node_port": node_port,
                                                "error": error.to_string(),
                                            }),
                                        )?;
                                        return Err(error.into());
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            warn!(event = "probe.session_material_failed", error = %error)
                        }
                    }
                    match client.client_resource(&configuration).await {
                        Ok(resources) => {
                            append_probe_trace(
                                cli.browser_trace_file.as_deref(),
                                "client_resource_succeeded",
                                json!({
                                    "ip_resource_count": resources.ip_resources.len(),
                                    "domain_resource_count": resources.domain_resources.len(),
                                    "node_group_count": resources.node_groups.len(),
                                }),
                            )?;
                            log_client_resources(&endpoint, &resources);
                            // Phase B: TLS-only reachability smoke of every resolved endpoint,
                            // in-process where the harvested cookie jar exists. No init frame.
                            if probe_nodes {
                                let candidates = resources.all_nodes(&endpoint);
                                let connect_timeout =
                                    Duration::from_secs(node_connect_timeout_seconds.max(1));
                                probe_nodes_tls(
                                    &candidates,
                                    tls_policy,
                                    connect_timeout,
                                    cli.browser_trace_file.as_deref(),
                                )
                                .await?;
                            }
                        }
                        Err(error) => {
                            warn!(
                                event = "probe.client_resource_failed",
                                error = %error,
                                error_debug = ?error
                            );
                            let mut source = std::error::Error::source(&error);
                            let mut depth = 0u32;
                            while let Some(cause) = source {
                                warn!(
                                    event = "probe.client_resource_failed_cause",
                                    depth,
                                    cause = %cause,
                                    cause_debug = ?cause
                                );
                                source = cause.source();
                                depth += 1;
                            }
                        }
                    }
                }
                SessionProgress::InteractionRequired { service, auth_id } => info!(
                    event = "probe.session_interaction_required",
                    service,
                    auth_id_present = auth_id.is_some()
                ),
            }
            // Session is usually already gone after the user closed the window.
            let _ = browser.close().await;
            let _ = keep_browser_open;
        }
        Command::E11R2ShortWindow {
            login_domain,
            webdriver_url,
            browser,
            interaction_timeout_seconds,
            renewal_after_seconds,
            unattended_timeout_seconds,
            s0_file,
            s1_temp_file,
        } => {
            if s0_file.exists() || s1_temp_file.exists() {
                return Err("E11 R2 output already exists; refusing to overwrite it".into());
            }
            let kind = match browser.as_str() {
                "chrome" => BrowserKind::Chrome,
                "firefox" => BrowserKind::Firefox,
                other => {
                    return Err(
                        format!("unsupported browser `{other}`; use chrome or firefox").into(),
                    );
                }
            };
            let initial_configuration = client
                .auth_config(AuthConfigOptions {
                    modified: false,
                    need_ticket: true,
                })
                .await?;
            let initial_challenge = client.prepare_cas(&initial_configuration, &login_domain)?;
            let browser = WebDriverBrowser::connect(&webdriver_url, kind).await?;
            info!(
                event = "probe.e11.r2_short_window.started",
                renewal_after_seconds,
                note = "complete T0 CAS/MFA in this browser; do not close it"
            );

            let experiment = async {
                let initial_login = browser
                    .complete_cas_after_interaction(
                        initial_challenge,
                        Duration::from_secs(interaction_timeout_seconds.max(1)),
                        cli.browser_trace_file.as_deref(),
                    )
                    .await?;
                establish_e11_browser_session(
                    &client,
                    transport.as_ref(),
                    &endpoint,
                    &login_domain,
                    &initial_login,
                    &s0_file,
                    "S0",
                )
                .await?;
                info!(
                    event = "probe.e11.r2_short_window.s0_ready",
                    renewal_after_seconds,
                    note = "keeping the same browser and WebDriver session alive"
                );

                tokio::time::sleep(Duration::from_secs(renewal_after_seconds)).await;

                // A new empty HTTP jar makes the second CAS challenge independent
                // from S0. Browser-side IDS and gateway state remain in the same
                // live Chrome process and are the only reusable authentication state.
                let renewal_transport = Arc::new(ReqwestTransport::new(&ReqwestTransportConfig {
                    tls_policy,
                    timeout: http_timeout,
                    max_response_body,
                })?);
                let renewal_client =
                    Arc::new(AuthClient::new(endpoint.clone(), renewal_transport.clone()));
                let renewal_configuration = renewal_client
                    .auth_config(AuthConfigOptions {
                        modified: false,
                        need_ticket: true,
                    })
                    .await?;
                let renewal_challenge =
                    renewal_client.prepare_cas(&renewal_configuration, &login_domain)?;
                info!(
                    event = "probe.e11.r2_short_window.candidate_started",
                    renewal_after_seconds,
                    note = "no browser interaction is permitted from this point"
                );
                let renewal_login = browser
                    .complete_cas_automatically(
                        renewal_challenge,
                        Duration::from_secs(unattended_timeout_seconds.max(1)),
                        cli.browser_trace_file.as_deref(),
                    )
                    .await?;
                establish_e11_browser_session(
                    &renewal_client,
                    renewal_transport.as_ref(),
                    &endpoint,
                    &login_domain,
                    &renewal_login,
                    &s1_temp_file,
                    "S1",
                )
                .await?;
                info!(
                    event = "probe.e11.r2_short_window.result",
                    passed = true,
                    renewal_after_seconds,
                    note = "S1 control plane passed; data-plane and old-expiry checks remain"
                );
                Ok::<(), Box<dyn std::error::Error>>(())
            }
            .await;

            let _ = browser.close().await;
            experiment?;
        }
        Command::ClientResource {
            session_file,
            save_body,
        } => {
            if let Some(path) = session_file.as_deref() {
                import_session_file(transport.as_ref(), &endpoint, path)?;
            }
            let configuration = client
                .auth_config(AuthConfigOptions {
                    modified: true,
                    need_ticket: false,
                })
                .await?;
            info!(
                event = "probe.pre_resource_auth_config",
                login_state = ?configuration.login_state,
                csrf_present = !configuration.csrf_token.is_empty(),
                http_timeout_seconds = cli.http_timeout_seconds,
                max_response_body = cli.max_response_body
            );
            let body = client.client_resource_body(&configuration).await?;
            let resources = atrust_auth::ClientResources::from_json_bytes(&body)?;
            log_client_resources(&endpoint, &resources);
            if let Some(path) = save_body.as_deref() {
                std::fs::write(path, &body)?;
                info!(
                    event = "probe.client_resource_body_saved",
                    bytes = body.len(),
                    path = %path.display()
                );
            }
        }
        Command::SessionCheck { session_file } => {
            let _ = restore_session(&client, transport.as_ref(), &endpoint, &session_file).await?;
            info!(event = "probe.session_check.result", passed = true);
        }
        Command::SidCoverage {
            session_file,
            node,
            insecure_node_tls,
            get_ip_timeout_seconds,
        } => {
            run_sid_coverage(
                &endpoint,
                &session_file,
                SidCoverageConfig {
                    node: node.as_deref(),
                    gateway_tls_policy: tls_policy,
                    node_tls_policy: if insecure_node_tls {
                        TlsPolicy::DangerousAcceptInvalidCertificates
                    } else {
                        TlsPolicy::Verify
                    },
                    http_timeout,
                    max_response_body,
                    get_ip_timeout: Duration::from_secs(get_ip_timeout_seconds.max(1)),
                },
            )
            .await?;
        }
        Command::MinimalMaterialCoverage {
            session_file,
            l3_target,
            l3_probe,
            payload_bytes,
            src_port,
            https_target,
            node,
            insecure_node_tls,
            insecure_target_tls,
            target_tls_profile,
            connect_timeout_seconds,
            handshake_timeout_seconds,
            reply_timeout_seconds,
            application_timeout_seconds,
        } => {
            let payload_bytes = match (l3_probe, payload_bytes) {
                (L3Probe::Udp, Some(bytes)) => usize::from(bytes),
                (L3Probe::Udp, None) => 32,
                (_, Some(_)) => {
                    return Err("--payload-bytes is valid only with --l3-probe udp".into());
                }
                (_, None) => 0,
            };
            run_minimal_material_coverage(
                &endpoint,
                &session_file,
                MinimalMaterialCoverageConfig {
                    l3_target: &l3_target,
                    l3_probe,
                    payload_bytes,
                    src_port,
                    https_target: &https_target,
                    node: node.as_deref(),
                    gateway_tls_policy: tls_policy,
                    node_tls_policy: if insecure_node_tls {
                        TlsPolicy::DangerousAcceptInvalidCertificates
                    } else {
                        TlsPolicy::Verify
                    },
                    target_tls_policy: if insecure_target_tls {
                        TlsPolicy::DangerousAcceptInvalidCertificates
                    } else {
                        TlsPolicy::Verify
                    },
                    target_tls_profile: target_tls_profile.into(),
                    verify_target_hostname: !insecure_target_tls,
                    http_timeout,
                    max_response_body,
                    connect_timeout: Duration::from_secs(connect_timeout_seconds.max(1)),
                    handshake_timeout: Duration::from_secs(handshake_timeout_seconds.max(1)),
                    reply_timeout: Duration::from_secs(reply_timeout_seconds.max(1)),
                    application_timeout: Duration::from_secs(application_timeout_seconds.max(1)),
                },
            )
            .await?;
        }
        Command::SessionCompare {
            baseline,
            candidate,
        } => {
            let baseline = StoredSession::load(&baseline)?;
            let candidate = StoredSession::load(&candidate)?;
            let mut baseline_cookies = baseline
                .cookies
                .iter()
                .map(|cookie| {
                    (
                        &cookie.name,
                        &cookie.value,
                        &cookie.domain,
                        &cookie.path,
                        cookie.secure,
                        cookie.http_only,
                    )
                })
                .collect::<Vec<_>>();
            let mut candidate_cookies = candidate
                .cookies
                .iter()
                .map(|cookie| {
                    (
                        &cookie.name,
                        &cookie.value,
                        &cookie.domain,
                        &cookie.path,
                        cookie.secure,
                        cookie.http_only,
                    )
                })
                .collect::<Vec<_>>();
            baseline_cookies.sort_unstable();
            candidate_cookies.sort_unstable();
            info!(
                event = "probe.session_compare.result",
                sid_rotated = baseline.sid != candidate.sid,
                cookies_changed = baseline_cookies != candidate_cookies,
                device_id_changed = baseline.device_id != candidate.device_id,
                connection_id_changed = baseline.connection_id != candidate.connection_id,
                cookie_count_before = baseline.cookies.len(),
                cookie_count_after = candidate.cookies.len()
            );
        }
        Command::E11HeadlessTicketExchange {
            session_file,
            s1_temp_file,
            exchange_at_session_age_seconds,
            max_initial_session_age_seconds,
        } => {
            if s1_temp_file.exists() {
                return Err("E11 headless candidate output already exists".into());
            }
            let session_mtime = std::fs::metadata(&session_file)?.modified()?;
            let initial_age = SystemTime::now()
                .duration_since(session_mtime)
                .map_err(|_| "S0 modification time is in the future")?
                .as_secs();
            if initial_age > max_initial_session_age_seconds {
                return Err(format!(
                    "S0 is not fresh: age {initial_age}s exceeds {max_initial_session_age_seconds}s"
                )
                .into());
            }

            let stored = import_session_file(transport.as_ref(), &endpoint, &session_file)?;
            let baseline_material = stored.to_material()?;
            let baseline_configuration = client
                .auth_config(AuthConfigOptions {
                    modified: true,
                    need_ticket: false,
                })
                .await?;
            client.online_info(&baseline_configuration).await?;
            client.client_resource(&baseline_configuration).await?;
            info!(
                event = "probe.e11.headless_ticket.started",
                initial_session_age_seconds = initial_age,
                exchange_at_session_age_seconds,
                note = "no browser, WebDriver, or local official client is used"
            );

            let current_age = SystemTime::now()
                .duration_since(session_mtime)
                .map_err(|_| "S0 modification time is in the future")?
                .as_secs();
            tokio::time::sleep(Duration::from_secs(
                exchange_at_session_age_seconds.saturating_sub(current_age),
            ))
            .await;

            let sid_ticket = client.ticket_exchange(&baseline_configuration).await?;
            info!(
                event = "probe.e11.headless_ticket.captured",
                sid_ticket_present = true,
                sid_ticket_len = sid_ticket.expose().len(),
                note = "ticket remains in memory and is never logged or written"
            );

            let candidate_transport = Arc::new(ReqwestTransport::new(&ReqwestTransportConfig {
                tls_policy,
                timeout: http_timeout,
                max_response_body,
            })?);
            let candidate_client = Arc::new(AuthClient::new(
                endpoint.clone(),
                candidate_transport.clone(),
            ));
            let exchange_configuration = candidate_client
                .auth_config(AuthConfigOptions {
                    modified: false,
                    need_ticket: false,
                })
                .await?;
            candidate_client
                .session_id_exchange(&exchange_configuration, &sid_ticket)
                .await?;
            let candidate_configuration = candidate_client
                .auth_config(AuthConfigOptions {
                    modified: true,
                    need_ticket: false,
                })
                .await?;
            let username = candidate_client
                .online_info(&candidate_configuration)
                .await?;
            let resources = candidate_client
                .client_resource(&candidate_configuration)
                .await?;
            let origin = gateway_origin(&endpoint)?;
            let candidate_cookies = candidate_transport.session_cookies(&origin);
            let candidate_material = build_session_material(&candidate_cookies, Some(&username))?;
            save_session_file(
                &s1_temp_file,
                &endpoint,
                stored.login_method,
                stored.login_domain,
                &candidate_cookies,
                &candidate_material,
            )?;
            info!(
                event = "probe.e11.headless_ticket.result",
                passed = true,
                sid_rotated = candidate_material.sid != baseline_material.sid,
                cookie_count = candidate_cookies.len(),
                ip_resource_count = resources.ip_resources.len(),
                domain_resource_count = resources.domain_resources.len(),
                node_group_count = resources.node_groups.len(),
                note = "candidate control plane passed; data-plane and old-expiry checks remain"
            );
        }
        Command::SessionRenewal {
            session_file,
            first_renewal_after_seconds,
            first_validation_after_seconds,
            renewal_interval_seconds,
            repeat_renewals,
            node,
            get_ip_timeout_seconds,
        } => {
            let total_seconds = e11_total_seconds(
                first_renewal_after_seconds,
                first_validation_after_seconds,
                renewal_interval_seconds,
                repeat_renewals,
            )?;

            // Startup requires authConfig to obtain a usable CSRF value. Candidate
            // zero is only a precondition check; candidate one is the first call
            // used for attribution.
            let stored = import_session_file(transport.as_ref(), &endpoint, &session_file)?;
            let material = stored.to_material()?;
            let startup_configuration = run_e11_auth_config_candidate(&client, 0, 0).await?;
            e11_client_resource_with_retry(&client, &startup_configuration, 0, 0).await?;
            let origin = gateway_origin(&endpoint)?;
            let initial_sid = transport
                .session_cookie_value(&origin, &material.sid_cookie_name)
                .ok_or("SID cookie missing at E11 start")?;
            info!(
                event = "probe.e11.started",
                model = "R1-authConfig",
                first_renewal_after_seconds,
                first_validation_after_seconds,
                renewal_interval_seconds,
                repeat_renewals,
                total_seconds,
                note = "using an existing session in one cookie jar; no credential file will be written"
            );

            let started = tokio::time::Instant::now();
            tokio::time::sleep_until(started + Duration::from_secs(first_renewal_after_seconds))
                .await;
            let mut configuration =
                run_e11_auth_config_candidate(&client, 1, first_renewal_after_seconds).await?;
            report_e11_cookie_result(
                transport.as_ref(),
                &origin,
                &material.sid_cookie_name,
                &initial_sid,
                1,
            );

            tokio::time::sleep_until(started + Duration::from_secs(first_validation_after_seconds))
                .await;
            validate_e11_control_plane(&client, &configuration, 1, first_validation_after_seconds)
                .await?;

            for cycle in 1..=u64::from(repeat_renewals) {
                let candidate = cycle + 1;
                let candidate_elapsed = first_validation_after_seconds
                    + renewal_interval_seconds.saturating_mul(cycle - 1);
                configuration =
                    run_e11_auth_config_candidate(&client, candidate, candidate_elapsed).await?;
                report_e11_cookie_result(
                    transport.as_ref(),
                    &origin,
                    &material.sid_cookie_name,
                    &initial_sid,
                    candidate,
                );
                let checkpoint_elapsed =
                    first_validation_after_seconds + renewal_interval_seconds.saturating_mul(cycle);
                tokio::time::sleep_until(started + Duration::from_secs(checkpoint_elapsed)).await;
                validate_e11_control_plane(&client, &configuration, candidate, checkpoint_elapsed)
                    .await?;
            }

            let sid_value = transport
                .session_cookie_value(&origin, &material.sid_cookie_name)
                .ok_or("SID cookie disappeared during E11 hold")?;
            let sid_rotated = sid_value != material.sid.as_str();
            let current_sid = SessionId::new(sid_value)?;
            let (node_host, node_port) = parse_host_port(&node)?;
            let response = 'attempts: loop {
                for attempt in 1..=3_u8 {
                    match atrust_l3::get_ipv4(atrust_l3::GetIpv4Request {
                        node_host: &node_host,
                        node_port,
                        tls_policy,
                        sid: &current_sid,
                        timeout: Duration::from_secs(get_ip_timeout_seconds.max(1)),
                    })
                    .await
                    {
                        Ok(response) => break 'attempts response,
                        Err(error) if attempt == 3 => {
                            error!(
                                event = "probe.e11.failed",
                                stage = "final_get_ip",
                                attempt,
                                elapsed_seconds = total_seconds,
                                error = %error
                            );
                            return Err(error.into());
                        }
                        Err(error) => {
                            warn!(
                                event = "probe.e11.transient_retry",
                                stage = "final_get_ip",
                                attempt,
                                elapsed_seconds = total_seconds,
                                error = %error
                            );
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                    }
                }
            };
            report_get_ip(&response, node_port, cli.browser_trace_file.as_deref())?;
            info!(
                event = "probe.e11.result",
                passed = true,
                model = "R1-authConfig",
                elapsed_seconds = total_seconds,
                successful_candidates = u64::from(repeat_renewals) + 1,
                sid_rotated
            );
        }
        Command::ResourceMatch {
            target,
            protocol,
            resource_file,
            session_file,
            show_all,
        } => {
            let protocol = FlowProtocol::parse(&protocol)
                .ok_or("unsupported --protocol; use tcp, udp, or icmp")?;
            let (host, port) = parse_host_port(&target)?;
            let resources = if let Some(path) = resource_file.as_deref() {
                // Fully offline: no session, no gateway request.
                let body = std::fs::read(path)?;
                info!(
                    event = "probe.resource_file_loaded",
                    bytes = body.len(),
                    path = %path.display()
                );
                atrust_auth::ClientResources::from_json_bytes(&body)?
            } else {
                if let Some(path) = session_file.as_deref() {
                    import_session_file(transport.as_ref(), &endpoint, path)?;
                }
                let configuration = client
                    .auth_config(AuthConfigOptions {
                        modified: true,
                        need_ticket: false,
                    })
                    .await?;
                client.client_resource(&configuration).await?
            };
            log_client_resources(&endpoint, &resources);
            report_resource_match(
                &resources,
                &endpoint,
                &host,
                port,
                protocol,
                show_all,
                cli.browser_trace_file.as_deref(),
            )?;
        }
        Command::NodeProbe {
            primary,
            group,
            address,
            session_file,
            timeout_seconds,
        } => {
            let connect_timeout = Duration::from_secs(timeout_seconds.max(1));
            let candidates: Vec<(String, atrust_auth::ResolvedNodeEndpoint)> =
                if let Some(address) = address {
                    let (host, port) = parse_host_port(&address)?;
                    vec![(
                        String::new(),
                        atrust_auth::ResolvedNodeEndpoint {
                            host,
                            port,
                            address_type: "manual".to_owned(),
                            from_sdpc_placeholder: false,
                        },
                    )]
                } else {
                    if let Some(path) = session_file.as_deref() {
                        import_session_file(transport.as_ref(), &endpoint, path)?;
                    }
                    let configuration = client
                        .auth_config(AuthConfigOptions {
                            modified: true,
                            need_ticket: false,
                        })
                        .await?;
                    info!(
                        event = "probe.pre_node_probe_auth_config",
                        login_state = ?configuration.login_state,
                        csrf_present = !configuration.csrf_token.is_empty()
                    );
                    let resources = client.client_resource(&configuration).await?;
                    log_client_resources(&endpoint, &resources);
                    let resolved = resources.resolve_node_groups(&endpoint);
                    if let Some(group_id) = group.as_deref() {
                        resolved
                            .into_iter()
                            .filter(|item| item.id == group_id)
                            .flat_map(|item| {
                                let id = item.id.clone();
                                item.endpoints
                                    .into_iter()
                                    .map(move |endpoint| (id.clone(), endpoint))
                            })
                            .collect()
                    } else if primary {
                        resources.primary_nodes(&endpoint)
                    } else {
                        resources.all_nodes(&endpoint)
                    }
                };
            probe_nodes_tls(
                &candidates,
                tls_policy,
                connect_timeout,
                cli.browser_trace_file.as_deref(),
            )
            .await?;
            // Then rank them the way the data-plane commands will. Reported even
            // when nothing is reachable, because "which endpoint would have been
            // chosen, and what did the others cost" is the question E1 asks.
            match select_node(
                &candidates,
                None,
                UnadvertisedNode::Reject,
                tls_policy,
                connect_timeout,
            )
            .await
            {
                Ok(selection) => {
                    report_node_selection(&selection, cli.browser_trace_file.as_deref())?;
                }
                Err(error) => {
                    warn!(event = "probe.node_select.failed", error = %error);
                }
            }
        }
        Command::TcpDial {
            login_domain,
            session_file,
            node,
            allow_unadvertised_node,
            skip_node_probe,
            target,
            app_id,
            send_http,
            send_https,
            raw_client_hello_file,
            insecure_target_tls,
            target_tls_profile,
            application_timeout_seconds,
            connect_timeout_seconds,
            handshake_timeout_seconds,
        } => {
            // 1. Establish the session the same way the authentication stage did.
            // A gateway behind CAS + MFA cannot be entered by password login at all,
            // so the stored-session path is the only usable one there.
            let session = match session_file.as_deref() {
                Some(path) => restore_session(&client, transport.as_ref(), &endpoint, path).await?,
                None => {
                    password_session(&client, transport.as_ref(), &endpoint, login_domain).await?
                }
            };
            info!(
                event = "probe.tcp_dial.session_ready",
                login_method = session.login_method.as_str()
            );
            let EstablishedSession {
                configuration,
                material,
                ..
            } = session;
            log_session_material(&material);
            append_probe_trace(
                cli.browser_trace_file.as_deref(),
                "session_material_assembled",
                session_material_trace(&material),
            )?;

            // Resource match, node selection and the dial itself now belong to
            // the runtime. This arm keeps only the diagnostic parts: reporting
            // which resource authorized the target, measuring endpoint latency,
            // and the optional application round trip.
            let resources = client.client_resource(&configuration).await?;
            log_client_resources(&endpoint, &resources);
            let (target_host, target_port) = parse_host_port(&target)?;
            report_resource_match(
                &resources,
                &endpoint,
                &target_host,
                target_port,
                FlowProtocol::Tcp,
                false,
                cli.browser_trace_file.as_deref(),
            )?;
            let node_group_id = resources
                .routing_index()
                .match_destination(&target_host, target_port, FlowProtocol::Tcp)
                .map(|destination| destination.node_group_id().to_owned())
                .ok_or_else(|| {
                    format!(
                        "resource table does not authorize TCP target {target_host}:{target_port}"
                    )
                })?;

            let nodes = select_data_nodes(
                &resources,
                &endpoint,
                Some(&node_group_id),
                NodeChoice {
                    node: node.as_deref(),
                    allow_unadvertised: allow_unadvertised_node,
                    skip_probe: skip_node_probe,
                    tls_policy,
                    connect_timeout: Duration::from_secs(connect_timeout_seconds.max(1)),
                    trace_file: cli.browser_trace_file.as_deref(),
                },
            )
            .await?;
            let endpoint_override = nodes
                .into_iter()
                .map(|node| atrust_client::L3NodeEndpoint::new(node.host, node.port))
                .collect::<Vec<_>>();

            let runtime = atrust_client::AtrustClient::start(
                Arc::clone(&client),
                configuration,
                material,
                atrust_client::AtrustClientConfig::new(endpoint.clone(), tls_policy)
                    .with_connect_timeout(Duration::from_secs(connect_timeout_seconds.max(1)))
                    .with_tcp_handshake_timeout(Duration::from_secs(
                        handshake_timeout_seconds.max(1),
                    ))
                    .with_node_group_endpoint_override(
                        node_group_id.clone(),
                        Some(endpoint_override),
                    ),
            )
            .await?;
            let events = report_events(runtime.events());

            if let Some(asserted) = app_id.as_deref() {
                let matched = runtime
                    .route(&target_host, target_port, FlowProtocol::Tcp)
                    .await
                    .ok_or_else(|| {
                        format!(
                            "resource table does not authorize TCP target {target_host}:{target_port}"
                        )
                    })?;
                if asserted != matched.app_id {
                    runtime.shutdown().await;
                    events.stop().await;
                    return Err(format!(
                        "--app-id {asserted} does not match resource appId {}",
                        matched.app_id
                    )
                    .into());
                }
            }

            info!(
                event = "probe.tcp_dial.begin",
                target_port,
                send_http,
                send_https,
                send_raw_client_hello = raw_client_hello_file.is_some()
            );
            let dialed = match runtime.dial_tcp(&target_host, target_port).await {
                Ok(dialed) => dialed,
                Err(error) => {
                    runtime.shutdown().await;
                    events.stop().await;
                    return Err(error.into());
                }
            };
            let mut tunnel = dialed.tunnel;
            info!(
                event = "probe.tcp_dial.handshake_ok",
                node_port = dialed.node_port,
                target_port
            );

            // Optional application-layer round trip through the established tunnel.
            let application_result: Result<(), Box<dyn std::error::Error>> = async {
                if let Some(path) = raw_client_hello_file.as_deref() {
                    let client_hello = std::fs::read(path)?;
                    tunnel.write_app(&client_hello).await?;
                    let response = tunnel.read_app().await?.ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "tunnel closed before raw ClientHello response",
                        )
                    })?;
                    let header: [u8; 5] = response
                        .get(..5)
                        .ok_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "short TLS response to raw ClientHello",
                            )
                        })?
                        .try_into()
                        .expect("five-byte slice");
                    info!(
                        event = "probe.tcp_dial.raw_client_hello_response",
                        content_type = header[0],
                        record_version = u16::from_be_bytes([header[1], header[2]]),
                        record_bytes = u16::from_be_bytes([header[3], header[4]])
                    );
                    tunnel.close().await?;
                } else if send_http {
                    let stats = tokio::time::timeout(
                        Duration::from_secs(application_timeout_seconds.max(1)),
                        probe_http_stream(
                            &mut tunnel,
                            &target_host,
                            target_port,
                            false,
                            max_response_body,
                        ),
                    )
                    .await
                    .map_err(|_| application_timeout_error())??;
                    log_http_probe("http", &stats);
                    tunnel.close().await?;
                } else if send_https {
                    let target_tls_policy = if insecure_target_tls {
                        warn!(event = "probe.target_tls_insecure_enabled");
                        TlsPolicy::DangerousAcceptInvalidCertificates
                    } else {
                        TlsPolicy::Verify
                    };
                    let stats = tokio::time::timeout(
                        Duration::from_secs(application_timeout_seconds.max(1)),
                        probe_https_stream(
                            tunnel,
                            &target_host,
                            target_port,
                            target_tls_policy,
                            target_tls_profile.into(),
                            !insecure_target_tls,
                            max_response_body,
                        ),
                    )
                    .await
                    .map_err(|_| application_timeout_error())??;
                    log_http_probe("https", &stats);
                } else {
                    tunnel.close().await?;
                }
                Ok(())
            }
            .await;

            runtime.shutdown().await;
            events.stop().await;
            info!(event = "probe.tcp_dial.closed");
            application_result?;
        }

        Command::GetIp {
            login_domain,
            session_file,
            node,
            allow_unadvertised_node,
            timeout_seconds,
        } => {
            let session = match session_file.as_deref() {
                Some(path) => restore_session(&client, transport.as_ref(), &endpoint, path).await?,
                None => {
                    password_session(&client, transport.as_ref(), &endpoint, login_domain).await?
                }
            };
            let (node_host, node_port) = resolve_data_node(
                &client,
                &session.configuration,
                &endpoint,
                None,
                NodeChoice {
                    node: node.as_deref(),
                    allow_unadvertised: allow_unadvertised_node,
                    skip_probe: false,
                    tls_policy,
                    connect_timeout: Duration::from_secs(timeout_seconds.max(1)),
                    trace_file: cli.browser_trace_file.as_deref(),
                },
            )
            .await?;
            info!(
                event = "probe.get_ip.begin",
                node_port,
                login_method = session.login_method.as_str()
            );
            match atrust_l3::get_ipv4(atrust_l3::GetIpv4Request {
                node_host: &node_host,
                node_port,
                tls_policy,
                sid: &session.material.sid,
                timeout: Duration::from_secs(timeout_seconds.max(1)),
            })
            .await
            {
                Ok(response) => {
                    report_get_ip(&response, node_port, cli.browser_trace_file.as_deref())?;
                }
                Err(error) => {
                    append_probe_trace(
                        cli.browser_trace_file.as_deref(),
                        "get_ip_failed",
                        json!({ "node_port": node_port, "error": error.to_string() }),
                    )?;
                    return Err(error.into());
                }
            }
        }

        Command::L3Session {
            login_domain,
            session_file,
            node,
            allow_unadvertised_node,
            target,
            app_id,
            src_port,
            probe,
            payload_bytes,
            dns_name,
            dns_any,
            auth_only,
            connect_timeout_seconds,
            reply_timeout_seconds,
            resource_refresh_seconds,
            hold_seconds,
            heartbeat_seconds,
            status_interval_seconds,
            data_keepalive_seconds,
            reconnect_after_close,
            force_reconnect_after_seconds,
            concurrent_flows,
            callers_per_flow,
            experiment_timeout_seconds,
        } => {
            // Everything below is assembly the runtime owns: this arm only
            // supplies diagnostics-specific choices (which node, which probe
            // packet) and reports what came back.
            let payload_bytes = match (probe, payload_bytes) {
                (L3Probe::Udp, Some(bytes)) => usize::from(bytes),
                (L3Probe::Udp, None) => 32,
                (_, Some(_)) => {
                    return Err("--payload-bytes is valid only with --probe udp".into());
                }
                (_, None) => 0,
            };
            if dns_name.is_some() && !matches!(probe, L3Probe::Udp) {
                return Err("--dns-name is valid only with --probe udp".into());
            }
            let e8 = concurrent_flows > 1 || callers_per_flow > 1;
            if (hold_seconds > 0 || e8) && !auth_only {
                return Err("E7/E8 modes require --auth-only".into());
            }
            if (hold_seconds > 0 || e8) && matches!(probe, L3Probe::IcmpEcho) {
                return Err(
                    "E7/E8 require --probe tcp-syn or --probe udp for distinct flows".into(),
                );
            }
            if hold_seconds > 0 && e8 {
                return Err("run E7 hold and E8 concurrency as separate experiments".into());
            }
            if reconnect_after_close && hold_seconds == 0 {
                return Err("--reconnect-after-close requires --hold-seconds".into());
            }
            if let Some(seconds) = force_reconnect_after_seconds
                && (!reconnect_after_close || seconds == 0 || seconds >= hold_seconds)
            {
                return Err(
                    "--force-reconnect-after-seconds requires --reconnect-after-close and a value between 1 and hold-seconds - 1"
                        .into(),
                );
            }
            let last_port_offset = concurrent_flows.saturating_sub(1);
            if src_port.checked_add(last_port_offset).is_none()
                || (hold_seconds > 0 && src_port.checked_add(1).is_none())
            {
                return Err("source-port range exceeds 65535".into());
            }
            let session = match session_file.as_deref() {
                Some(path) => restore_session(&client, transport.as_ref(), &endpoint, path).await?,
                None => {
                    password_session(&client, transport.as_ref(), &endpoint, login_domain).await?
                }
            };
            let EstablishedSession {
                configuration,
                material,
                ..
            } = session;
            log_session_material(&material);

            // L3 carries IP packets, so the destination must already be an
            // address. Resolving a name here would authorize a five-tuple the
            // server's domain resource never covered.
            let (target_host, target_port) = parse_host_port(&target)?;
            let target_ip: std::net::Ipv4Addr = target_host.parse().map_err(|_| {
                format!("--target must be an IPv4 literal for L3, got {target_host}")
            })?;
            let flow_protocol = match probe {
                L3Probe::IcmpEcho => FlowProtocol::Icmp,
                L3Probe::TcpSyn => FlowProtocol::Tcp,
                L3Probe::Udp => FlowProtocol::Udp,
            };
            // Node choice stays here: the probe measures reachability and
            // reports it, then hands the runtime an ordered candidate list.
            // The advertised order is not preference order (Xidian lists the
            // unreachable internal address first), so this ordering matters.
            let resources = client.client_resource(&configuration).await?;
            log_client_resources(&endpoint, &resources);
            report_resource_match(
                &resources,
                &endpoint,
                &target_host,
                target_port,
                flow_protocol,
                false,
                cli.browser_trace_file.as_deref(),
            )?;
            let node_group_id = resources
                .routing_index()
                .match_destination(&target_host, target_port, flow_protocol)
                .map(|destination| destination.node_group_id().to_owned())
                .ok_or_else(|| {
                    format!(
                        "resource table does not authorize {} target {target_host}:{target_port}",
                        flow_protocol.as_str()
                    )
                })?;
            let nodes = select_data_nodes(
                &resources,
                &endpoint,
                Some(&node_group_id),
                NodeChoice {
                    node: node.as_deref(),
                    allow_unadvertised: allow_unadvertised_node,
                    skip_probe: false,
                    tls_policy,
                    connect_timeout: Duration::from_secs(connect_timeout_seconds.max(1)),
                    trace_file: cli.browser_trace_file.as_deref(),
                },
            )
            .await?;
            let node_port = nodes.first().expect("selection always returns a node").port;
            let endpoint_override = nodes
                .into_iter()
                .map(|node| atrust_client::L3NodeEndpoint::new(node.host, node.port))
                .collect::<Vec<_>>();

            let runtime = atrust_client::AtrustClient::start(
                Arc::clone(&client),
                configuration,
                material,
                atrust_client::AtrustClientConfig::new(endpoint.clone(), tls_policy)
                    .with_connect_timeout(Duration::from_secs(connect_timeout_seconds.max(1)))
                    .with_heartbeat_interval(Duration::from_secs(heartbeat_seconds.max(1)))
                    .with_resource_refresh_interval(Duration::from_secs(
                        resource_refresh_seconds.max(1),
                    ))
                    .with_node_group_endpoint_override(
                        node_group_id.clone(),
                        Some(endpoint_override),
                    ),
            )
            .await?;
            // Subscribed before the first packet, so the establish and any VIP
            // change are on the stream rather than only in the log.
            let events = report_events(runtime.events());

            let route = runtime
                .route(&target_host, target_port, flow_protocol)
                .await
                .ok_or_else(|| {
                    format!(
                        "resource table does not authorize {} target {target_host}:{target_port}",
                        flow_protocol.as_str()
                    )
                })?;
            if let Some(asserted) = app_id.as_deref()
                && asserted != route.app_id
            {
                runtime.shutdown().await;
                return Err(format!(
                    "--app-id {asserted} does not match resource appId {}",
                    route.app_id
                )
                .into());
            }

            info!(
                event = "probe.l3_session.begin",
                node_port,
                target_port,
                protocol = flow_protocol.as_str(),
                app_id_present = !route.app_id.is_empty(),
                node_group_id = %route.node_group_id
            );

            // Ctrl-C must reach `shutdown`, not abort the process: an aborted
            // run leaves the node connection open and the gateway holding a
            // session it can only time out on its own.
            let outcome = tokio::select! {
                result = async {
                    if hold_seconds > 0 {
                        run_l3_longevity(
                            &runtime, probe, target_ip, target_port, src_port, payload_bytes,
                            hold_seconds, status_interval_seconds, data_keepalive_seconds,
                            node_port, reconnect_after_close, force_reconnect_after_seconds,
                            cli.browser_trace_file.as_deref(),
                        ).await
                    } else if e8 {
                        run_l3_concurrency(
                            Arc::clone(&runtime), probe, target_ip, target_port, src_port,
                            payload_bytes, concurrent_flows, callers_per_flow,
                            experiment_timeout_seconds, node_port,
                            cli.browser_trace_file.as_deref(),
                        ).await
                    } else {
                        run_l3_probe(
                            &runtime, probe, target_ip, target_port, src_port, payload_bytes,
                            dns_name.as_deref(), dns_any, auth_only, reply_timeout_seconds, false, node_port,
                            cli.browser_trace_file.as_deref(),
                        ).await
                    }
                } => result,
                signal = tokio::signal::ctrl_c() => {
                    warn!(event = "probe.l3_session.interrupted");
                    signal.map_err(Into::into)
                }
            };

            runtime.shutdown().await;
            events.stop().await;
            info!(event = "probe.l3_session.closed");
            outcome?;
        }
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct HttpProbeStats {
    response_bytes: usize,
    read_chunks: usize,
    looks_like_http: bool,
    status_code: Option<u16>,
    clean_eof: bool,
}

fn session_fingerprint(path: &Path) -> std::io::Result<(SystemTime, u64)> {
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.modified()?, metadata.len()))
}

async fn run_tun(
    auth: Arc<AuthClient>,
    transport: Arc<ReqwestTransport>,
    endpoint: &GatewayEndpoint,
    args: TunArgs,
    underlay: hermes_transport::UnderlayOptions,
    gateway_pins: &[(String, Vec<std::net::SocketAddr>)],
) -> Result<(), Box<dyn std::error::Error>> {
    let baseline = hermes_tun::NetworkState::read(None).await?;
    let session = if let Some(path) = args.session_file.as_deref() {
        Some(restore_session(&auth, &transport, endpoint, path).await?)
    } else {
        None
    };
    let resources = if let Some(path) = args.resource_file {
        atrust_auth::ClientResources::from_json_bytes(&std::fs::read(path)?)?
    } else {
        auth.client_resource(
            &session
                .as_ref()
                .ok_or("--session-file is required")?
                .configuration,
        )
        .await?
    };
    let mut groups: Vec<_> = resources
        .ip_resources
        .iter()
        .map(|r| r.node_group_id.clone())
        .collect();
    groups.sort();
    groups.dedup();
    let group = match args.node_group {
        Some(group) if groups.contains(&group) => group,
        Some(_) => return Err("--node-group has no IP resources".into()),
        None if groups.len() == 1 => groups[0].clone(),
        _ => {
            return Err(format!(
                "select --node-group from the advertised IP resource groups: {groups:?}"
            )
            .into());
        }
    };
    let mut exclusions = baseline.exclusions();
    exclusions.extend(args.exclude);
    for (_, addresses) in gateway_pins {
        exclusions.extend(addresses.iter().filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(ip) => Some(hermes_tun::Ipv4Net::from(ip)),
            _ => None,
        }));
    }
    let mut nodes = Vec::new();
    for (node_group, node) in resources.all_nodes(endpoint) {
        if node_group != group {
            continue;
        }
        // Offline previews protect literal endpoints. Live mode freezes all
        // DNS results before activation and gives the runtime only these IPs.
        let addresses = if session.is_some() {
            tokio::net::lookup_host((node.host.as_str(), node.port))
                .await?
                .collect::<Vec<_>>()
        } else {
            node.as_socket_addr().into_iter().collect()
        };
        for address in addresses {
            if let std::net::IpAddr::V4(ip) = address.ip() {
                exclusions.push(hermes_tun::Ipv4Net::from(ip));
            }
            nodes.push(address);
        }
    }
    nodes.sort();
    nodes.dedup();
    let plan = hermes_tun::plan_routes(&resources, &group, &args.include, &exclusions)?;
    println!("{}", serde_json::to_string_pretty(&plan)?);
    eprintln!(
        "IPv4 IP resources only. Domain-only resources need explicit proxy/DNS integration; system DNS and Fake IP pools are preserved."
    );
    if baseline.policy_routing {
        eprintln!(
            "Nonstandard Linux policy routing detected: automatic activation is disabled to protect existing VPN/transparent proxy rules."
        );
    }
    if !args.apply {
        eprintln!("Preview only. No TUN, node session or routes created. Use --apply to activate.");
        return Ok(());
    }
    if baseline.policy_routing {
        return Err(
            "automatic TUN activation refused because Linux policy routing is nonstandard".into(),
        );
    }
    if nodes.is_empty() || plan.routes.is_empty() {
        return Err("no usable node endpoints or routes remain after exclusions".into());
    }
    let session = session.ok_or("--apply requires --session-file")?;
    let node_tls = if args.insecure_node_tls {
        TlsPolicy::DangerousAcceptInvalidCertificates
    } else {
        TlsPolicy::Verify
    };
    let config = atrust_client::AtrustClientConfig::new(endpoint.clone(), node_tls)
        .with_underlay(Arc::new(hermes_tun::PinnedUnderlay::new(
            nodes.clone(),
            underlay,
        )))
        .with_node_group_endpoint_override(
            &group,
            Some(
                nodes
                    .iter()
                    .map(|a| atrust_l3::L3NodeEndpoint::new(a.ip().to_string(), a.port()))
                    .collect(),
            ),
        )
        .with_node_refresh_interval(Duration::ZERO);
    let runtime =
        atrust_client::AtrustClient::start(auth, session.configuration, session.material, config)
            .await?;
    let result = async {
        if !hermes_tun::same_tun_policy(&resources, runtime.resources().await.resources(), &plan) {
            return Err("resources changed during preparation; rerun preview".into());
        }
        let l3 = runtime.connect_node_group(&group).await?;
        exclusions.push(hermes_tun::Ipv4Net::from(l3.vip()));
        let plan = hermes_tun::plan_routes(&resources, &group, &args.include, &exclusions)?;
        hermes_tun::run(
            runtime.clone(),
            l3,
            plan,
            baseline,
            hermes_tun::TunOptions {
                name: format!("hermes-{}", random_hex(8)),
                mtu: args.mtu,
                run_for: args.run_seconds.map(Duration::from_secs),
            },
            proxy_shutdown_signal(),
        )
        .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    runtime.shutdown().await;
    result
}

async fn proxy_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

async fn serve_proxies(
    runtime: Arc<atrust_client::AtrustClient>,
    endpoint: &GatewayEndpoint,
    args: &ServeArgs,
    transport_config: &ReqwestTransportConfig,
    underlay: &hermes_transport::UnderlayOptions,
    mut seen: Option<(SystemTime, u64)>,
) -> Result<(), Box<dyn std::error::Error>> {
    let stack = Arc::new(atrust_net::AtrustStack::new(runtime.clone()));
    let dialer = Arc::new(atrust_net::ProxyDialer::new(
        runtime.clone(),
        stack,
        atrust_net::ResolverConfig {
            servers: args.remote_dns.clone(),
            ..atrust_net::ResolverConfig::default()
        },
    ));
    let credentials = if args.proxy_auth {
        Some(hermes_proxy::Credentials {
            username: env::var("HERMES_PROXY_USERNAME")
                .map_err(|_| "HERMES_PROXY_USERNAME is required with --proxy-auth")?,
            password: env::var("HERMES_PROXY_PASSWORD")
                .map_err(|_| "HERMES_PROXY_PASSWORD is required with --proxy-auth")?,
        })
    } else {
        None
    };
    let proxy_config = hermes_proxy::ProxyConfig {
        credentials,
        ..hermes_proxy::ProxyConfig::default()
    };
    let socks = hermes_proxy::ProxyServer::bind(
        args.socks_bind,
        hermes_proxy::Protocol::Socks5,
        dialer.clone(),
        proxy_config.clone(),
    )
    .await?;
    eprintln!("SOCKS5 listening on {}", socks.local_addr());
    let http = if args.no_http {
        None
    } else {
        let server = hermes_proxy::ProxyServer::bind(
            args.http_bind,
            hermes_proxy::Protocol::Http,
            dialer.clone(),
            proxy_config,
        )
        .await?;
        eprintln!("HTTP proxy listening on {}", server.local_addr());
        Some(server)
    };
    let dns = if let Some(address) = args.dns_bind {
        let server = hermes_proxy::DnsServer::bind(
            address,
            Arc::new(hermes_proxy::PolicyDns {
                dialer,
                max_ttl: Duration::from_secs(60),
            }),
        )
        .await?;
        eprintln!("DNS listening on {} (UDP/TCP)", server.local_addr());
        Some(server)
    } else {
        None
    };
    let mut poll = tokio::time::interval(Duration::from_secs(args.session_poll_seconds.max(1)));
    poll.tick().await;
    let mut events = runtime.events();
    let stop = proxy_shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            result = &mut stop => { result?; break; },
            event = events.recv() => {
                if let Some(atrust_client::EventDelivery::Event(event)) = event
                    && matches!(*event,atrust_client::HermesEvent::SessionInvalidated { .. }) {
                    warn!(event = "proxy.authentication_required", note = "complete login and replace the session file to resume");
                }
            }
            _ = poll.tick() => {
                let current = session_fingerprint(&args.session_file).ok();
                if current == seen || current.is_none() { continue; }
                seen = current;
                // Each attempt gets an independent cookie jar. Rejected input
                // cannot mutate the active control-plane session.
                let replacement = tokio::select! {
                    result = &mut stop => { result?; break; },
                    result = async {
                    let transport = Arc::new(ReqwestTransport::new_with_underlay(transport_config,underlay)?);
                    let auth = Arc::new(AuthClient::new(endpoint.clone(),transport.clone()));
                    let session = restore_session(&auth,&transport,endpoint,&args.session_file).await?;
                    runtime.replace_session(auth,session.configuration,session.material).await?;
                    Ok::<(),Box<dyn std::error::Error>>(())
                    } => result,
                };
                match replacement {
                    Ok(()) => info!(event = "proxy.session_reloaded"),
                    Err(error) => warn!(event = "proxy.session_reload_rejected", %error),
                }
            }
        }
    }
    socks.shutdown().await?;
    if let Some(http) = http {
        http.shutdown().await?;
    }
    if let Some(dns) = dns {
        dns.shutdown().await?;
    }
    Ok(())
}

async fn probe_https_stream<S>(
    stream: S,
    host: &str,
    port: u16,
    tls_policy: TlsPolicy,
    tls_profile: TargetTlsProfile,
    certificate_verified: bool,
    max_response_body: usize,
) -> Result<HttpProbeStats, Box<dyn std::error::Error>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut target_tls =
        connect_tls_over_with_profile(stream, host, tls_policy, tls_profile).await?;
    info!(
        event = "probe.tcp_dial.target_tls_handshake_ok",
        target_port = port,
        certificate_verified
    );
    let stats = probe_http_stream(&mut target_tls, host, port, true, max_response_body).await?;
    let _ = target_tls.shutdown().await;
    Ok(stats)
}

async fn probe_http_stream<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    secure: bool,
    max_response_body: usize,
) -> Result<HttpProbeStats, std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if host.is_empty() || host.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target host contains invalid HTTP header bytes",
        ));
    }
    let default_port = if secure { 443 } else { 80 };
    let authority = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: hermes-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut response_bytes = 0usize;
    let mut read_chunks = 0usize;
    let mut prefix = Vec::with_capacity(16);
    let mut clean_eof = true;
    let mut buffer = [0_u8; 8192];
    loop {
        let read = match stream.read(&mut buffer).await {
            Ok(read) => read,
            Err(error)
                if error.kind() == std::io::ErrorKind::UnexpectedEof && response_bytes > 0 =>
            {
                clean_eof = false;
                break;
            }
            Err(error) => return Err(error),
        };
        if read == 0 {
            break;
        }
        response_bytes = response_bytes.checked_add(read).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP response size overflow",
            )
        })?;
        if response_bytes > max_response_body {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("HTTP response exceeds {max_response_body} bytes"),
            ));
        }
        read_chunks += 1;
        let prefix_remaining = 16usize.saturating_sub(prefix.len());
        prefix.extend_from_slice(&buffer[..read.min(prefix_remaining)]);
    }

    let looks_like_http = prefix.starts_with(b"HTTP/");
    let status_code = std::str::from_utf8(&prefix)
        .ok()
        .and_then(|value| value.split_ascii_whitespace().nth(1))
        .and_then(|value| value.parse().ok());
    Ok(HttpProbeStats {
        response_bytes,
        read_chunks,
        looks_like_http,
        status_code,
        clean_eof,
    })
}

fn log_http_probe(scheme: &'static str, stats: &HttpProbeStats) {
    info!(
        event = "probe.tcp_dial.app_response",
        scheme,
        bytes = stats.response_bytes,
        read_chunks = stats.read_chunks,
        looks_like_http = stats.looks_like_http,
        status_code_present = stats.status_code.is_some(),
        status_code = stats.status_code.unwrap_or_default(),
        clean_eof = stats.clean_eof
    );
}

fn application_timeout_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "tunneled application probe timed out",
    )
}

/// Mirrors the runtime event stream into the log for a diagnostic run.
///
/// The runtime publishes state changes whether or not anyone listens; this
/// turns them into log lines so a probe run records the VIP change, reconnect
/// or protocol finding that a bare error return would have hidden.
struct EventReporter {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl EventReporter {
    async fn stop(mut self) {
        let _ = self.stop.send(true);
        let _ = (&mut self.task).await;
    }
}

fn report_events(mut stream: atrust_client::EventStream) -> EventReporter {
    let (stop, mut stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                delivery = stream.recv() => {
                    let Some(delivery) = delivery else { break };
                    match delivery {
                        atrust_client::EventDelivery::Event(event) => info!(
                            event = "probe.runtime_event",
                            kind = event.kind(),
                            severity = ?event.severity(),
                            detail = ?event
                        ),
                        // Losing an event is itself worth a line: a skipped VIP
                        // change would leave any consumer out of sync.
                        atrust_client::EventDelivery::Lagged { skipped } => warn!(
                            event = "probe.runtime_event_lagged",
                            skipped
                        ),
                    }
                }
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    EventReporter { stop, task }
}

fn l3_probe_protocol(probe: L3Probe) -> FlowProtocol {
    match probe {
        L3Probe::IcmpEcho => FlowProtocol::Icmp,
        L3Probe::TcpSyn => FlowProtocol::Tcp,
        L3Probe::Udp => FlowProtocol::Udp,
    }
}

fn build_l3_probe_packet(
    probe: L3Probe,
    vip: std::net::Ipv4Addr,
    src_port: u16,
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    payload_bytes: usize,
) -> Vec<u8> {
    match probe {
        L3Probe::IcmpEcho => build_icmp_echo(vip, target_ip),
        L3Probe::TcpSyn => build_tcp_syn(vip, src_port, target_ip, target_port),
        L3Probe::Udp => build_udp_probe(vip, src_port, target_ip, target_port, payload_bytes),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_l3_longevity(
    runtime: &atrust_client::AtrustClient,
    probe: L3Probe,
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    src_port: u16,
    payload_bytes: usize,
    hold_seconds: u64,
    status_interval_seconds: u64,
    data_keepalive_seconds: u64,
    node_port: u16,
    reconnect_after_close: bool,
    force_reconnect_after_seconds: Option<u64>,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let route = runtime
        .route(
            &target_ip.to_string(),
            target_port,
            l3_probe_protocol(probe),
        )
        .await
        .ok_or("resource table does not authorize the E7 target")?;
    let session = runtime.connect_node_group(&route.node_group_id).await?;
    report_get_ip(session.get_ip(), node_port, trace_file)?;
    let vip = session.vip();
    let baseline = session.flow_auth_stats();
    let first_packet =
        build_l3_probe_packet(probe, vip, src_port, target_ip, target_port, payload_bytes);
    let first = runtime.authorize_ipv4(&first_packet).await?;
    if !Arc::ptr_eq(&session, &first.session) {
        return Err("E7 initial authorization moved to another L3 session".into());
    }

    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_secs(hold_seconds);
    let sample_every = Duration::from_secs(status_interval_seconds.max(1));
    // Wake often enough to serve whichever cadence is shorter, so enabling the
    // keepalive does not silently coarsen the status sampling or vice versa.
    let tick_every = match data_keepalive_seconds {
        0 => sample_every,
        seconds => sample_every.min(Duration::from_secs(seconds.max(1))),
    };
    let mut next_keepalive = (data_keepalive_seconds > 0)
        .then(|| started + Duration::from_secs(data_keepalive_seconds.max(1)));
    let mut keepalives_sent = 0_u64;
    let mut keepalive_failures = 0_u64;
    let mut force_reconnect_after_seconds = force_reconnect_after_seconds;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep((deadline - now).min(tick_every)).await;

        // Sent on the flow authorized above, so this exercises the data path
        // without adding `0x13` traffic that would confound the lifetime result.
        if let Some(due) = next_keepalive
            && tokio::time::Instant::now() >= due
            && !session.is_closed()
        {
            next_keepalive = Some(
                tokio::time::Instant::now() + Duration::from_secs(data_keepalive_seconds.max(1)),
            );
            let packet =
                build_l3_probe_packet(probe, vip, src_port, target_ip, target_port, payload_bytes);
            match runtime.send_ipv4(&packet).await {
                Ok(sent) => {
                    keepalives_sent += 1;
                    let same_session = Arc::ptr_eq(&session, &sent.session);
                    info!(
                        event = "probe.e7.data_keepalive",
                        elapsed_seconds = started.elapsed().as_secs(),
                        keepalives_sent,
                        bytes = packet.len(),
                        same_session
                    );
                }
                Err(error) => {
                    keepalive_failures += 1;
                    // Not fatal on its own: the point of the run is to observe
                    // when and how the session ends, and the sample loop below
                    // records that with the full close reason.
                    warn!(
                        event = "probe.e7.data_keepalive_failed",
                        elapsed_seconds = started.elapsed().as_secs(),
                        keepalive_failures,
                        error = %error
                    );
                }
            }
        }
        if force_reconnect_after_seconds
            .is_some_and(|seconds| started.elapsed() >= Duration::from_secs(seconds))
        {
            force_reconnect_after_seconds = None;
            info!(
                event = "probe.e7.force_reconnect",
                elapsed_seconds = started.elapsed().as_secs(),
                old_vip = %vip,
                heartbeat_requests_sent = session.heartbeat_stats().requests_sent,
                heartbeat_acks_received = session.heartbeat_stats().acknowledgements_received
            );
            runtime.reconnect(&route.node_group_id).await;
        }
        let stats = session.flow_auth_stats();
        let heartbeat = session.heartbeat_stats();
        let last_ack_unix_ms = heartbeat.last_ack_at.and_then(|timestamp| {
            timestamp
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|elapsed| elapsed.as_millis())
        });
        let close = session.close_info();
        let (protocol_messages_seen, _) = session.protocol_messages();
        info!(
            event = "probe.e7.sample",
            elapsed_seconds = started.elapsed().as_secs(),
            session_closed = session.is_closed(),
            keepalives_sent,
            keepalive_failures,
            protocol_messages_seen,
            close_reason = close.as_ref().map(|info| info.reason.as_str()),
            close_detail = close.as_ref().map(|info| info.detail.as_str()),
            tracked_flows = session.conntrack_len(),
            auth_requests_sent = stats.requests_sent,
            auth_in_flight = stats.in_flight,
            heartbeat_requests_sent = heartbeat.requests_sent,
            heartbeat_acks_received = heartbeat.acknowledgements_received,
            last_heartbeat_ack_unix_ms = ?last_ack_unix_ms,
            last_heartbeat_ack_age_ms = ?heartbeat.last_ack_age.map(|age| age.as_millis()),
            dropped_packets = session.dropped_packets()
        );
        if session.is_closed() {
            append_probe_trace(
                trace_file,
                "e7_session_closed",
                json!({
                    "elapsed_seconds": started.elapsed().as_secs(),
                    "close_reason": close.as_ref().map(|info| info.reason.as_str()),
                    "close_detail": close.as_ref().map(|info| info.detail.as_str()),
                    "heartbeat_requests_sent": heartbeat.requests_sent,
                    "heartbeat_acks_received": heartbeat.acknowledgements_received,
                    "last_heartbeat_ack_unix_ms": last_ack_unix_ms,
                    "last_heartbeat_ack_age_ms": heartbeat.last_ack_age.map(|age| age.as_millis()),
                }),
            )?;
            if !reconnect_after_close {
                return Err("E7 session closed during the hold".into());
            }

            let reconnect_started = tokio::time::Instant::now();
            let replacement = match runtime.connect_node_group(&route.node_group_id).await {
                Ok(replacement) => replacement,
                Err(error) => {
                    let reconnect_elapsed_ms = reconnect_started.elapsed().as_millis();
                    warn!(
                        event = "probe.e7.reconnect_result",
                        passed = false,
                        reconnect_elapsed_ms,
                        old_vip = %vip,
                        error = %error
                    );
                    append_probe_trace(
                        trace_file,
                        "e7_reconnect_result",
                        json!({
                            "passed": false,
                            "reconnect_elapsed_ms": reconnect_elapsed_ms,
                            "old_vip": vip.to_string(),
                            "error": error.to_string(),
                        }),
                    )?;
                    return Err(error.into());
                }
            };
            let reconnect_elapsed_ms = reconnect_started.elapsed().as_millis();
            report_get_ip(replacement.get_ip(), node_port, trace_file)?;
            let replacement_packet = build_l3_probe_packet(
                probe,
                replacement.vip(),
                src_port.checked_add(1).expect("validated E7 port range"),
                target_ip,
                target_port,
                payload_bytes,
            );
            let authorized = runtime.authorize_ipv4(&replacement_packet).await?;
            let replacement_stats = replacement.flow_auth_stats();
            let replaced = !Arc::ptr_eq(&session, &replacement);
            let authorization_used_replacement = Arc::ptr_eq(&replacement, &authorized.session);
            let passed = replaced
                && !replacement.is_closed()
                && authorization_used_replacement
                && replacement_stats.requests_sent == 1
                && replacement_stats.outcomes_received == 1
                && replacement_stats.timeouts == 0;
            info!(
                event = "probe.e7.reconnect_result",
                passed,
                replaced,
                authorization_used_replacement,
                reconnect_elapsed_ms,
                old_vip = %vip,
                new_vip = %replacement.vip(),
                vip_changed = replacement.vip() != vip,
                new_get_ip_status = replacement.get_ip().status_text(),
                wire_auth_requests = replacement_stats.requests_sent,
                auth_outcomes = replacement_stats.outcomes_received,
                auth_timeouts = replacement_stats.timeouts
            );
            append_probe_trace(
                trace_file,
                "e7_reconnect_result",
                json!({
                    "passed": passed,
                    "replaced": replaced,
                    "authorization_used_replacement": authorization_used_replacement,
                    "reconnect_elapsed_ms": reconnect_elapsed_ms,
                    "old_vip": vip.to_string(),
                    "new_vip": replacement.vip().to_string(),
                    "vip_changed": replacement.vip() != vip,
                    "new_get_ip_status": replacement.get_ip().status_text(),
                    "wire_auth_requests": replacement_stats.requests_sent,
                    "auth_outcomes": replacement_stats.outcomes_received,
                    "auth_timeouts": replacement_stats.timeouts,
                }),
            )?;
            if !passed {
                return Err("E7 automatic reconnect criteria were not met".into());
            }
            return Ok(());
        }
    }

    if reconnect_after_close {
        return Err("E7 session did not close before the reconnect deadline".into());
    }

    let final_port = src_port.checked_add(1).expect("validated E7 port range");
    let final_packet = build_l3_probe_packet(
        probe,
        vip,
        final_port,
        target_ip,
        target_port,
        payload_bytes,
    );
    let final_flow = runtime.authorize_ipv4(&final_packet).await?;
    let final_stats = session.flow_auth_stats();
    let heartbeat = session.heartbeat_stats();
    let same_session = Arc::ptr_eq(&session, &final_flow.session);
    let requests = final_stats.requests_sent - baseline.requests_sent;
    let outcomes = final_stats.outcomes_received - baseline.outcomes_received;
    let passed = same_session
        && !session.is_closed()
        && session.vip() == vip
        && requests == 2
        && outcomes == 2
        && final_stats.timeouts == baseline.timeouts;
    info!(
        event = "probe.e7.result",
        passed,
        hold_seconds,
        same_session,
        vip = %vip,
        wire_auth_requests = requests,
        auth_outcomes = outcomes,
        auth_timeouts = final_stats.timeouts - baseline.timeouts,
        heartbeat_requests_sent = heartbeat.requests_sent,
        heartbeat_acks_received = heartbeat.acknowledgements_received,
        last_heartbeat_ack_age_ms = ?heartbeat.last_ack_age.map(|age| age.as_millis()),
        tracked_flows = session.conntrack_len()
    );
    append_probe_trace(
        trace_file,
        "e7_result",
        json!({
            "passed": passed,
            "hold_seconds": hold_seconds,
            "same_session": same_session,
            "vip": vip.to_string(),
            "wire_auth_requests": requests,
            "auth_outcomes": outcomes,
            "auth_timeouts": final_stats.timeouts - baseline.timeouts,
            "heartbeat_requests_sent": heartbeat.requests_sent,
            "heartbeat_acks_received": heartbeat.acknowledgements_received,
            "last_heartbeat_ack_age_ms": heartbeat.last_ack_age.map(|age| age.as_millis()),
        }),
    )?;
    if !passed {
        return Err("E7 longevity criteria were not met".into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_l3_concurrency(
    runtime: Arc<atrust_client::AtrustClient>,
    probe: L3Probe,
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    src_port: u16,
    payload_bytes: usize,
    concurrent_flows: u16,
    callers_per_flow: u16,
    timeout_seconds: u64,
    node_port: u16,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let route = runtime
        .route(
            &target_ip.to_string(),
            target_port,
            l3_probe_protocol(probe),
        )
        .await
        .ok_or("resource table does not authorize the E8 target")?;
    let session = runtime.connect_node_group(&route.node_group_id).await?;
    report_get_ip(session.get_ip(), node_port, trace_file)?;
    let baseline = session.flow_auth_stats();
    let baseline_flows = session.conntrack_len();
    let total_callers = usize::from(concurrent_flows) * usize::from(callers_per_flow);
    let barrier = Arc::new(tokio::sync::Barrier::new(total_callers + 1));
    let mut tasks = tokio::task::JoinSet::new();

    for flow_index in 0..concurrent_flows {
        let flow_port = src_port
            .checked_add(flow_index)
            .expect("validated E8 port range");
        let packet = build_l3_probe_packet(
            probe,
            session.vip(),
            flow_port,
            target_ip,
            target_port,
            payload_bytes,
        );
        for caller_index in 0..callers_per_flow {
            let runtime = Arc::clone(&runtime);
            let barrier = Arc::clone(&barrier);
            let packet = packet.clone();
            tasks.spawn(async move {
                barrier.wait().await;
                (
                    flow_index,
                    caller_index,
                    runtime.authorize_ipv4(&packet).await,
                )
            });
        }
    }
    barrier.wait().await;

    let results = tokio::time::timeout(Duration::from_secs(timeout_seconds.max(1)), async {
        let mut results = Vec::with_capacity(total_callers);
        while let Some(result) = tasks.join_next().await {
            results.push(result?);
        }
        Ok::<_, tokio::task::JoinError>(results)
    })
    .await
    .map_err(|_| format!("E8 batch timed out after {timeout_seconds}s"))??;

    let mut successful = 0usize;
    let mut same_session = true;
    let mut token_lengths = std::collections::HashMap::<u16, usize>::new();
    for (flow_index, _caller_index, result) in results {
        let sent = result?;
        successful += 1;
        same_session &= Arc::ptr_eq(&session, &sent.session);
        match token_lengths.entry(flow_index) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(sent.connect_token_len);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                if *entry.get() != sent.connect_token_len {
                    return Err("E8 callers for one flow observed different token lengths".into());
                }
            }
        }
    }

    let final_stats = session.flow_auth_stats();
    let requests = final_stats.requests_sent - baseline.requests_sent;
    let outcomes = final_stats.outcomes_received - baseline.outcomes_received;
    let timeouts = final_stats.timeouts - baseline.timeouts;
    let expected_requests = u64::from(concurrent_flows);
    let expected_peak = u64::from(concurrent_flows.min(2));
    let tracked_flows = session.conntrack_len() - baseline_flows;
    let passed = successful == total_callers
        && same_session
        && requests == expected_requests
        && outcomes == expected_requests
        && timeouts == 0
        && baseline.peak_in_flight == 0
        && final_stats.peak_in_flight >= expected_peak
        && tracked_flows == usize::from(concurrent_flows)
        && token_lengths.values().all(|length| *length > 0);
    info!(
        event = "probe.e8.result",
        passed,
        concurrent_flows,
        callers_per_flow,
        submitted_callers = total_callers,
        successful_callers = successful,
        wire_auth_requests = requests,
        auth_outcomes = outcomes,
        auth_timeouts = timeouts,
        peak_auth_in_flight = final_stats.peak_in_flight,
        tracked_flows,
        same_session
    );
    append_probe_trace(
        trace_file,
        "e8_result",
        json!({
            "passed": passed,
            "concurrent_flows": concurrent_flows,
            "callers_per_flow": callers_per_flow,
            "submitted_callers": total_callers,
            "successful_callers": successful,
            "wire_auth_requests": requests,
            "auth_outcomes": outcomes,
            "auth_timeouts": timeouts,
            "peak_auth_in_flight": final_stats.peak_in_flight,
            "tracked_flows": tracked_flows,
            "same_session": same_session,
        }),
    )?;
    if !passed {
        return Err("E8 concurrency criteria were not met".into());
    }
    Ok(())
}

/// Brings the node group up, sends one hand-built packet, and reports the reply.
///
/// The VIP has to be known before the packet is built: it is the source address
/// the gateway authorized, and a packet carrying anything else is rejected by
/// the runtime rather than sent.
#[allow(clippy::too_many_arguments)]
async fn run_l3_probe(
    runtime: &atrust_client::AtrustClient,
    probe: L3Probe,
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    src_port: u16,
    payload_bytes: usize,
    dns_name: Option<&str>,
    dns_any: bool,
    auth_only: bool,
    reply_timeout_seconds: u64,
    require_reply: bool,
    node_port: u16,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let route = runtime
        .route(
            &target_ip.to_string(),
            target_port,
            match probe {
                L3Probe::IcmpEcho => FlowProtocol::Icmp,
                L3Probe::TcpSyn => FlowProtocol::Tcp,
                L3Probe::Udp => FlowProtocol::Udp,
            },
        )
        .await
        .ok_or("resource table does not authorize the target")?;

    let session = runtime.connect_node_group(&route.node_group_id).await?;
    report_get_ip(session.get_ip(), node_port, trace_file)?;
    let vip = session.vip();

    let packet = match probe {
        L3Probe::IcmpEcho => build_icmp_echo(vip, target_ip),
        L3Probe::TcpSyn => build_tcp_syn(vip, src_port, target_ip, target_port),
        L3Probe::Udp => {
            let payload = match dns_name {
                Some(name) => dns_query_payload(name, src_port, if dns_any { 255 } else { 1 })?,
                None => udp_probe_payload(payload_bytes),
            };
            build_udp_packet(vip, src_port, target_ip, target_port, &payload)
        }
    };

    let sent = if auth_only {
        runtime.authorize_ipv4(&packet).await
    } else {
        runtime.send_ipv4(&packet).await
    };
    let sent = match sent {
        Ok(sent) => sent,
        Err(error) => {
            append_probe_trace(
                trace_file,
                "l3_flow_auth_failed",
                json!({
                    "target": format!("{target_ip}:{target_port}"),
                    "app_id": route.app_id.as_str(),
                    "error": error.to_string(),
                }),
            )?;
            return Err(error.into());
        }
    };

    info!(
        event = "probe.l3_session.flow_authorized",
        flow = %sent.flow.flow_key(),
        connect_token_present = sent.connect_token_len > 0,
        connect_token_len = sent.connect_token_len
    );
    append_probe_trace(
        trace_file,
        "l3_flow_authorized",
        json!({
            "flow": sent.flow.flow_key().as_str(),
            "app_id": sent.app_id.as_str(),
            "node_group_id": sent.node_group_id.as_str(),
            "connect_token_len": sent.connect_token_len,
        }),
    )?;

    if auth_only {
        return Ok(());
    }

    info!(
        event = "probe.l3_session.packet_sent",
        bytes = packet.len(),
        probe = ?probe
    );
    match tokio::time::timeout(
        Duration::from_secs(reply_timeout_seconds.max(1)),
        sent.session.recv_packet(),
    )
    .await
    {
        Ok(Some(reply)) => {
            if matches!(probe, L3Probe::Udp) {
                if let Some(name) = dns_name {
                    let query = dns_query_payload(name, src_port, if dns_any { 255 } else { 1 })?;
                    let metadata = validate_dns_response(
                        &reply,
                        target_ip,
                        target_port,
                        vip,
                        src_port,
                        &query,
                    )
                    .map_err(|error| format!("DNS response validation failed: {error}"))?;
                    info!(
                        event = "probe.l3_session.dns_response",
                        dns_name = name,
                        dns_bytes = metadata.dns_bytes,
                        rcode = metadata.rcode,
                        truncated = metadata.truncated,
                        authoritative = metadata.authoritative,
                        recursion_available = metadata.recursion_available,
                        answers = metadata.answers,
                        authorities = metadata.authorities,
                        additionals = metadata.additionals
                    );
                } else {
                    validate_udp_echo(
                        &reply,
                        target_ip,
                        target_port,
                        vip,
                        src_port,
                        &udp_probe_payload(payload_bytes),
                    )
                    .map_err(|error| format!("UDP echo validation failed: {error}"))?;
                }
            }
            if require_reply {
                validate_l3_probe_reply(probe, &reply, target_ip, target_port, vip, src_port)?;
            }
            let parsed = atrust_client::parse_ipv4_flow(&reply).ok();
            info!(
                event = "probe.l3_session.packet_received",
                bytes = reply.len(),
                parsed_as_ipv4 = parsed.is_some(),
                protocol = parsed
                    .as_ref()
                    .map(|flow| flow.protocol.scheme())
                    .unwrap_or("<unparsed>")
            );
        }
        Ok(None) if matches!(probe, L3Probe::Udp) => {
            return Err(if dns_name.is_some() {
                "L3 session closed before the DNS reply".into()
            } else {
                "L3 session closed before the UDP echo reply".into()
            });
        }
        Ok(None) if require_reply => {
            return Err("L3 session closed before the required packet reply".into());
        }
        Ok(None) => warn!(event = "probe.l3_session.closed_before_reply"),
        Err(_) if matches!(probe, L3Probe::Udp) => {
            return Err(if dns_name.is_some() {
                format!("DNS query timed out after {reply_timeout_seconds}s").into()
            } else {
                format!("UDP echo timed out after {reply_timeout_seconds}s").into()
            });
        }
        Err(_) if require_reply => {
            return Err(format!(
                "required L3 packet reply timed out after {reply_timeout_seconds}s"
            )
            .into());
        }
        Err(_) => warn!(
            event = "probe.l3_session.reply_timeout",
            seconds = reply_timeout_seconds
        ),
    }
    Ok(())
}

fn validate_l3_probe_reply(
    probe: L3Probe,
    reply: &[u8],
    target_ip: std::net::Ipv4Addr,
    target_port: u16,
    vip: std::net::Ipv4Addr,
    src_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let flow = atrust_client::parse_ipv4_flow(reply)?;
    if flow.src_addr != target_ip || flow.dst_addr != vip {
        return Err("L3 reply addresses do not reverse the submitted flow".into());
    }
    match probe {
        L3Probe::IcmpEcho => {
            let ihl = usize::from(reply[0] & 0x0f) * 4;
            if reply.get(ihl).copied() != Some(0) {
                return Err("ICMP response is not an echo reply".into());
            }
        }
        L3Probe::TcpSyn => {
            if flow.src_port != target_port || flow.dst_port != src_port {
                return Err("TCP response ports do not reverse the submitted flow".into());
            }
        }
        L3Probe::Udp => {}
    }
    Ok(())
}

/// Resolves the data-plane node: explicit override wins, otherwise the first
/// advertised primary. Gateways commonly advertise a server-side loopback, so
/// the override is the normal case during bring-up.
async fn resolve_data_node(
    client: &AuthClient,
    configuration: &AuthConfiguration,
    endpoint: &GatewayEndpoint,
    node_group_id: Option<&str>,
    request: NodeChoice<'_>,
) -> Result<(String, u16), Box<dyn std::error::Error>> {
    let resources = client.client_resource(configuration).await?;
    select_data_node(&resources, endpoint, node_group_id, request).await
}

/// What the caller asked for, and what it costs to probe.
#[derive(Clone, Copy)]
struct NodeChoice<'a> {
    node: Option<&'a str>,
    allow_unadvertised: bool,
    /// Skips the latency probe and takes `node` as given. Only meaningful with
    /// an explicit `node`, since without one the ranking is what picks.
    skip_probe: bool,
    tls_policy: TlsPolicy,
    connect_timeout: Duration,
    trace_file: Option<&'a Path>,
}

/// Probes every advertised endpoint and returns the one to dial.
///
/// Selection never silently substitutes: an explicit `--node` that is absent
/// from the advertised list, or present but unreachable, is an error. A quiet
/// fallback would make every later measurement unattributable — the operator
/// would believe they tested one node while having tested another.
async fn select_data_node(
    resources: &atrust_auth::ClientResources,
    endpoint: &GatewayEndpoint,
    node_group_id: Option<&str>,
    request: NodeChoice<'_>,
) -> Result<(String, u16), Box<dyn std::error::Error>> {
    let nodes = select_data_nodes(resources, endpoint, node_group_id, request).await?;
    let chosen = nodes.first().expect("selection always returns a node");
    Ok((chosen.host.clone(), chosen.port))
}

/// Returns all reachable endpoints in failover order. An explicit node remains
/// pinned and therefore yields exactly one candidate.
async fn select_data_nodes(
    resources: &atrust_auth::ClientResources,
    endpoint: &GatewayEndpoint,
    node_group_id: Option<&str>,
    request: NodeChoice<'_>,
) -> Result<Vec<atrust_auth::ResolvedNodeEndpoint>, Box<dyn std::error::Error>> {
    let candidates = match node_group_id {
        Some(group_id) => resources
            .node_group_endpoints(group_id, endpoint)
            .into_iter()
            .map(|node| (group_id.to_owned(), node))
            .collect(),
        None => resources.all_nodes(endpoint),
    };
    let unadvertised = if request.allow_unadvertised {
        UnadvertisedNode::Allow
    } else {
        UnadvertisedNode::Reject
    };
    // The probe completes a full TLS handshake and drops it with zero
    // application bytes. Skipping it leaves the dial as the only connection this
    // process makes to the node, isolating the application dial from prior probes.
    let selection = if request.skip_probe {
        warn!(
            event = "probe.node_select.probe_skipped",
            requested = request.node.unwrap_or_default()
        );
        select_node_with(
            &candidates,
            request.node,
            unadvertised,
            |_host, _port| async { (NodeTlsProbeOutcome::Ok, Duration::ZERO) },
        )
        .await?
    } else {
        select_node(
            &candidates,
            request.node,
            unadvertised,
            request.tls_policy,
            request.connect_timeout,
        )
        .await?
    };
    report_node_selection(&selection, request.trace_file)?;
    Ok(selection.failover_endpoints())
}

/// Logs the full latency ranking, not just the winner: the alternatives are the
/// evidence for why this endpoint was picked.
fn report_node_selection(
    selection: &atrust_auth::NodeSelection,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    for (rank, measurement) in selection.ranked.iter().enumerate() {
        info!(
            event = "probe.node_select.candidate",
            rank,
            group_id = %measurement.group_id,
            address = %measurement.address(),
            from_sdpc_placeholder = measurement.endpoint.from_sdpc_placeholder,
            outcome = %measurement.outcome,
            reachable = measurement.reachable(),
            elapsed_ms = u64::try_from(measurement.elapsed.as_millis()).unwrap_or(u64::MAX)
        );
    }
    info!(
        event = "probe.node_select.chosen",
        address = %selection.chosen.address(),
        group_id = %selection.chosen.group_id,
        source = selection.source.as_str(),
        elapsed_ms = u64::try_from(selection.chosen.elapsed.as_millis()).unwrap_or(u64::MAX),
        candidates = selection.ranked.len()
    );
    append_probe_trace(
        trace_file,
        "node_selected",
        json!({
            "chosen": selection.chosen.address(),
            "source": selection.source.as_str(),
            "candidates": selection
                .ranked
                .iter()
                .map(|measurement| json!({
                    "group_id": measurement.group_id,
                    "address": measurement.address(),
                    "outcome": measurement.outcome.to_string(),
                    "reachable": measurement.reachable(),
                    "elapsed_ms": u64::try_from(measurement.elapsed.as_millis()).unwrap_or(u64::MAX),
                }))
                .collect::<Vec<_>>(),
        }),
    )?;
    Ok(())
}

/// Logs and traces a Get-IP outcome.
///
/// The VIP is session-scoped, not a credential, and the `53 00` status body is
/// the one place a mask or second-VIP hint could appear — it is recorded verbatim
/// so a live Xidian run can be compared against a capture.
fn report_get_ip(
    response: &atrust_l3::GetIpv4Response,
    node_port: u16,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(
        event = "probe.get_ip.succeeded",
        node_port,
        address_family = "ipv4",
        vip = %response.address,
        private = response.address.is_private(),
        address_type = response.address_type,
        vip_data_len = response.vip_data.len(),
        status_bodies = response.status_bodies.len(),
        status_text = %response.status_text()
    );
    append_probe_trace(
        trace_file,
        "get_ip_succeeded",
        json!({
            "node_port": node_port,
            "address_family": "ipv4",
            "vip": response.address.to_string(),
            "private": response.address.is_private(),
            "address_type": response.address_type,
            // Raw body: for addrType 5 this carries the IPv6 VIP, and the bytes
            // trailing an IPv4 VIP are still unexplained. Keep them verbatim.
            "vip_data_hex": response
                .vip_data
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "status_bodies": response
                .status_bodies
                .iter()
                .map(|body| String::from_utf8_lossy(body).into_owned())
                .collect::<Vec<_>>(),
        }),
    )?;
    Ok(())
}

/// Builds an ICMP echo request from `src` to `dst`.
fn build_icmp_echo(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr) -> Vec<u8> {
    let mut icmp = vec![
        8, 0, // echo request, code 0
        0, 0, // checksum placeholder
        0x13, 0x37, // identifier
        0x00, 0x01, // sequence
    ];
    icmp.extend_from_slice(b"hermes-l3-probe");
    let checksum = ones_complement_sum(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    ipv4_packet(src, dst, 1, &icmp)
}

/// Builds a bare TCP SYN from `src:src_port` to `dst:dst_port`.
fn build_tcp_syn(
    src: std::net::Ipv4Addr,
    src_port: u16,
    dst: std::net::Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&0x1234_5678_u32.to_be_bytes()); // sequence
    tcp.extend_from_slice(&0u32.to_be_bytes()); // ack
    tcp.push(5 << 4); // data offset 5 words, no flags in low nibble
    tcp.push(0x02); // SYN
    tcp.extend_from_slice(&64240u16.to_be_bytes()); // window
    tcp.extend_from_slice(&[0, 0]); // checksum placeholder
    tcp.extend_from_slice(&[0, 0]); // urgent pointer

    // TCP checksum covers a pseudo-header of the IP addresses, protocol and length.
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let checksum = ones_complement_sum(&pseudo);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());

    ipv4_packet(src, dst, 6, &tcp)
}

fn udp_probe_payload(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(17))
        .collect()
}

/// Builds one UDP datagram whose payload can be reproduced for echo validation.
fn build_udp_probe(
    src: std::net::Ipv4Addr,
    src_port: u16,
    dst: std::net::Ipv4Addr,
    dst_port: u16,
    payload_bytes: usize,
) -> Vec<u8> {
    debug_assert!(payload_bytes <= 65_507);
    build_udp_packet(
        src,
        src_port,
        dst,
        dst_port,
        &udp_probe_payload(payload_bytes),
    )
}

fn build_udp_packet(
    src: std::net::Ipv4Addr,
    src_port: u16,
    dst: std::net::Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).expect("validated UDP payload length");
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let checksum = match ones_complement_sum(&pseudo) {
        0 => u16::MAX,
        checksum => checksum,
    };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    ipv4_packet(src, dst, 17, &udp)
}

fn validate_udp_echo(
    packet: &[u8],
    expected_src: std::net::Ipv4Addr,
    expected_src_port: u16,
    expected_dst: std::net::Ipv4Addr,
    expected_dst_port: u16,
    expected_payload: &[u8],
) -> Result<(), String> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return Err("reply is not a complete IPv4 UDP packet".to_owned());
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len + 8 > packet.len() {
        return Err("reply has an invalid IPv4 header length".to_owned());
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        return Err(format!(
            "IPv4 length says {total_len} bytes but received {}",
            packet.len()
        ));
    }
    if ones_complement_sum(&packet[..header_len]) != 0 {
        return Err("invalid IPv4 header checksum".to_owned());
    }
    if packet[9] != 17 {
        return Err(format!("expected UDP protocol 17, got {}", packet[9]));
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return Err("fragmented UDP replies are not supported".to_owned());
    }
    let src = std::net::Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = std::net::Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if src != expected_src || dst != expected_dst {
        return Err(format!("unexpected addresses {src} -> {dst}"));
    }

    let udp = &packet[header_len..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port != expected_src_port || dst_port != expected_dst_port {
        return Err(format!("unexpected UDP ports {src_port} -> {dst_port}"));
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len != udp.len() || udp_len < 8 {
        return Err(format!(
            "UDP length says {udp_len} bytes but received {}",
            udp.len()
        ));
    }
    if udp[8..] != *expected_payload {
        return Err(format!(
            "UDP payload mismatch: expected {} bytes, received {}",
            expected_payload.len(),
            udp.len() - 8
        ));
    }
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if checksum != 0 {
        let mut pseudo = Vec::with_capacity(12 + udp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(udp);
        if ones_complement_sum(&pseudo) != 0 {
            return Err("invalid UDP checksum".to_owned());
        }
    }
    Ok(())
}

/// Wraps `payload` in an IPv4 header with a valid header checksum.
fn ipv4_packet(
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    protocol: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut header = vec![
        0x45, // version 4, IHL 5
        0x00, // DSCP / ECN
    ];
    header.extend_from_slice(&total_len.to_be_bytes());
    header.extend_from_slice(&0xbeef_u16.to_be_bytes()); // identification
    header.extend_from_slice(&[0x40, 0x00]); // don't fragment
    header.push(64); // TTL
    header.push(protocol);
    header.extend_from_slice(&[0, 0]); // checksum placeholder
    header.extend_from_slice(&src.octets());
    header.extend_from_slice(&dst.octets());
    let checksum = ones_complement_sum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());

    header.extend_from_slice(payload);
    header
}

/// Internet checksum (RFC 1071): one's complement of the one's complement sum.
fn ones_complement_sum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a data-plane destination: raw IPv4 target when `host` parses as an IPv4
/// literal, otherwise a domain target (handshake sends the domain bytes verbatim).
/// Reports which resource authorizes a destination, and therefore which `appId`
/// and node group would carry it. Pure lookup: it never dials, sends an init
/// frame, or opens a tunnel, and `matched=false` is a valid result — that is
/// exactly the case the data plane must refuse to send.
///
/// Resource identifiers (`appId`, `nodeGroupId`, node addresses) are server
/// policy metadata, not session secrets, and this command is useless without
/// them, so they are logged in full.
#[allow(clippy::too_many_arguments)]
fn report_resource_match(
    resources: &atrust_auth::ClientResources,
    gateway: &GatewayEndpoint,
    host: &str,
    port: u16,
    protocol: FlowProtocol,
    show_all: bool,
    trace_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let index = resources.routing_index();
    let matched = index.match_destination(host, port, protocol);
    match matched {
        Some(destination) => {
            let (port_min, port_max) = destination.port_range();
            let endpoints = resources.node_group_endpoints(destination.node_group_id(), gateway);
            info!(
                event = "probe.resource_match",
                matched = true,
                target_host = %host,
                target_port = port,
                flow_protocol = protocol.as_str(),
                match_kind = destination.kind(),
                app_id = %destination.app_id(),
                node_group_id = %destination.node_group_id(),
                resource_protocol = destination.protocol().as_str(),
                resource_port_min = port_min,
                resource_port_max = port_max,
                node_endpoint_count = endpoints.len()
            );
            for endpoint in &endpoints {
                info!(
                    event = "probe.resource_match_node",
                    node_group_id = %destination.node_group_id(),
                    address = %endpoint.socket_display(),
                    from_sdpc_placeholder = endpoint.from_sdpc_placeholder
                );
            }
            append_probe_trace(
                trace_file,
                "resource_matched",
                json!({
                    "target_host": host,
                    "target_port": port,
                    "flow_protocol": protocol.as_str(),
                    "match_kind": destination.kind(),
                    "app_id": destination.app_id(),
                    "node_group_id": destination.node_group_id(),
                    "resource_protocol": destination.protocol().as_str(),
                    "resource_port_min": port_min,
                    "resource_port_max": port_max,
                    "node_endpoints": endpoints
                        .iter()
                        .map(|endpoint| endpoint.socket_display())
                        .collect::<Vec<_>>(),
                }),
            )?;
        }
        None => {
            warn!(
                event = "probe.resource_match",
                matched = false,
                target_host = %host,
                target_port = port,
                flow_protocol = protocol.as_str(),
                ip_resource_count = index.ip_len(),
                domain_resource_count = index.domain_len(),
                note = "no resource authorizes this destination; the data plane must not send it"
            );
            append_probe_trace(
                trace_file,
                "resource_unmatched",
                json!({
                    "target_host": host,
                    "target_port": port,
                    "flow_protocol": protocol.as_str(),
                }),
            )?;
        }
    }

    if show_all {
        // Lower-ranked candidates expose an ambiguous table: the gateway's own
        // precedence rule is unconfirmed, so the full list is the evidence.
        let candidates: Vec<(String, String, &'static str)> =
            match host.parse::<std::net::Ipv4Addr>() {
                Ok(destination) => index
                    .match_ip_all(atrust_auth::FlowKey {
                        destination,
                        port,
                        protocol,
                    })
                    .into_iter()
                    .map(|resource| {
                        (
                            resource.app_id.clone(),
                            resource.node_group_id.clone(),
                            "ip",
                        )
                    })
                    .collect(),
                Err(_) => index
                    .match_domain_all(atrust_auth::DomainFlow {
                        host,
                        port,
                        protocol,
                    })
                    .into_iter()
                    .map(|resource| {
                        (
                            resource.app_id.clone(),
                            resource.node_group_id.clone(),
                            "domain",
                        )
                    })
                    .collect(),
            };
        for (rank, (app_id, node_group_id, kind)) in candidates.iter().enumerate() {
            info!(
                event = "probe.resource_match_candidate",
                rank,
                match_kind = kind,
                app_id = %app_id,
                node_group_id = %node_group_id
            );
        }
        info!(
            event = "probe.resource_match_candidates",
            candidate_count = candidates.len()
        );
    }
    Ok(())
}

/// A control-plane session ready for data-plane use, however it was established.
struct EstablishedSession {
    configuration: AuthConfiguration,
    material: SessionMaterial,
    /// Gateway-scoped jar contents at the time the session became usable.
    cookies: Vec<hermes_transport::GatewayCookie>,
    login_method: LoginMethod,
}

/// Runs one local password login and assembles data-plane material from the
/// server-set SID. Never auto-solves a captcha and never retries credentials.
async fn password_session(
    client: &AuthClient,
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    login_domain: String,
) -> Result<EstablishedSession, Box<dyn std::error::Error>> {
    let username_env = env::var("HERMES_ATRUST_USERNAME")?;
    let password = SecretString::new(env::var("HERMES_ATRUST_PASSWORD")?)?;
    let credentials = PasswordCredentials::new(username_env, password, login_domain)?;
    let device_id = DeviceId::new(random_hex(32))?;
    let configuration = client
        .auth_config(AuthConfigOptions {
            modified: false,
            need_ticket: true,
        })
        .await?;
    let outcome = client
        .authenticate_password(&configuration, &credentials, &device_id, None)
        .await?;
    if outcome.captcha_required {
        return Err("server requires a graphical captcha; aborting without auto-solve".into());
    }
    info!(
        event = "probe.password_primary_complete",
        captcha_required = outcome.captcha_required,
        ticket_received = outcome.ticket.is_some()
    );

    // Refresh authConfig for the logged-in csrf and confirm the session by cookie.
    let configuration = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    let username = client.online_info(&configuration).await.ok();
    info!(
        event = "probe.password_session.online_info",
        username_present = username.is_some()
    );

    let origin = gateway_origin(endpoint)?;
    let sid_value = transport
        .session_cookie_value(&origin, "sid")
        .ok_or("no sid cookie present after password login")?;
    let sid_secret = SecretString::new(sid_value)?;
    let material =
        SessionMaterial::from_cookie_sid(&sid_secret, "sid", false, device_id, username, None)?;
    Ok(EstablishedSession {
        configuration,
        material,
        cookies: transport.session_cookies(&origin),
        login_method: LoginMethod::Password,
    })
}

async fn establish_e11_browser_session(
    client: &AuthClient,
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    login_domain: &str,
    login: &BrowserLoginResult,
    output: &Path,
    candidate: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    if login.gateway_cookies.is_empty() {
        return Err(format!("E11 R2 {candidate} browser returned no gateway cookies").into());
    }
    let origin = gateway_origin(endpoint)?;
    transport.import_gateway_cookies(&origin, &login.gateway_cookies)?;
    let configuration = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    let username = client.online_info(&configuration).await?;
    let resources = client.client_resource(&configuration).await?;
    let live_cookies = transport.session_cookies(&origin);
    let material = build_session_material(&live_cookies, Some(&username))?;
    save_session_file(
        output,
        endpoint,
        LoginMethod::Cas,
        Some(login_domain.to_owned()),
        &live_cookies,
        &material,
    )?;
    info!(
        event = "probe.e11.r2_short_window.session_ready",
        candidate,
        login_state = ?configuration.login_state,
        portal_hits = login.portal_hits,
        cookie_count = live_cookies.len(),
        ip_resource_count = resources.ip_resources.len(),
        domain_resource_count = resources.domain_resources.len(),
        node_group_count = resources.node_groups.len()
    );
    Ok(())
}

/// Restores a session persisted by an earlier login, so a CAS + MFA session
/// harvested in one process can drive the data plane in another.
///
/// The stored DeviceID / ConnectionID / SignKey are reused verbatim: a gateway
/// that binds any of them to the session would reject freshly generated ones.
async fn restore_session(
    client: &AuthClient,
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    path: &Path,
) -> Result<EstablishedSession, Box<dyn std::error::Error>> {
    let stored = import_session_file(transport, endpoint, path)?;
    let configuration = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    info!(
        event = "probe.session_file_auth_config",
        login_state = ?configuration.login_state,
        csrf_present = !configuration.csrf_token.is_empty()
    );
    // onlineInfo is the cheapest proof the restored cookies are still live; a
    // stale session must fail here rather than during the data-plane handshake.
    let username = client.online_info(&configuration).await?;
    info!(
        event = "probe.session_file_online_info",
        username_present = !username.is_empty()
    );
    let material = stored.to_material()?;
    let origin = gateway_origin(endpoint)?;
    Ok(EstablishedSession {
        configuration,
        material,
        cookies: transport.session_cookies(&origin),
        login_method: stored.login_method,
    })
}

#[derive(Clone, Copy)]
enum SidCoverageArm {
    SidOnly,
    SidWithSignature,
    SidFamily,
    FullCookies,
}

impl SidCoverageArm {
    const ALL: [Self; 4] = [
        Self::SidOnly,
        Self::SidWithSignature,
        Self::SidFamily,
        Self::FullCookies,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::SidOnly => "sid_only",
            Self::SidWithSignature => "sid_with_signature",
            Self::SidFamily => "sid_family",
            Self::FullCookies => "full_cookies",
        }
    }

    fn includes(self, name: &str, selected_sid: &str) -> bool {
        match self {
            Self::SidOnly => name == selected_sid,
            Self::SidWithSignature => name == selected_sid || name == format!("{selected_sid}.sig"),
            Self::SidFamily => matches!(name, "sid" | "sid.sig" | "sid-legacy" | "sid-legacy.sig"),
            Self::FullCookies => true,
        }
    }
}

struct SidCoverageConfig<'a> {
    node: Option<&'a str>,
    gateway_tls_policy: TlsPolicy,
    node_tls_policy: TlsPolicy,
    http_timeout: Duration,
    max_response_body: usize,
    get_ip_timeout: Duration,
}

async fn run_sid_coverage(
    endpoint: &GatewayEndpoint,
    session_file: &Path,
    config: SidCoverageConfig<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let stored = StoredSession::load(session_file)?;
    stored.ensure_gateway(endpoint)?;
    let material = stored.to_material()?;
    let selected_sid = material.sid_cookie_name.as_str();
    let all_cookies = stored.gateway_cookies();
    let origin = gateway_origin(endpoint)?;

    info!(
        event = "probe.sid_coverage.begin",
        arms = SidCoverageArm::ALL.len(),
        source_cookie_count = all_cookies.len(),
        sid_cookie_name = selected_sid,
        note = "each arm starts with an independent empty cookie jar"
    );

    for arm in SidCoverageArm::ALL {
        let cookies = all_cookies
            .iter()
            .filter(|cookie| arm.includes(&cookie.name, selected_sid))
            .cloned()
            .collect::<Vec<_>>();
        let transport = Arc::new(ReqwestTransport::new(&ReqwestTransportConfig {
            tls_policy: config.gateway_tls_policy,
            timeout: config.http_timeout,
            max_response_body: config.max_response_body,
        })?);
        transport.import_gateway_cookies(&origin, &cookies)?;
        let client = AuthClient::new(endpoint.clone(), transport);
        let arm_name = arm.name();

        let configuration = match client
            .auth_config(AuthConfigOptions {
                modified: true,
                need_ticket: false,
            })
            .await
        {
            Ok(configuration) => configuration,
            Err(error) => {
                warn!(event = "probe.sid_coverage.result", arm = arm_name, cookie_count = cookies.len(), stage = "auth_config", passed = false, error = %error);
                continue;
            }
        };
        info!(
            event = "probe.sid_coverage.stage",
            arm = arm_name,
            stage = "auth_config",
            passed = true
        );
        let username = match client.online_info(&configuration).await {
            Ok(username) => username,
            Err(error) => {
                warn!(event = "probe.sid_coverage.result", arm = arm_name, cookie_count = cookies.len(), stage = "online_info", passed = false, error = %error);
                continue;
            }
        };
        info!(
            event = "probe.sid_coverage.stage",
            arm = arm_name,
            stage = "online_info",
            passed = true
        );
        let resources = match client.client_resource(&configuration).await {
            Ok(resources) => resources,
            Err(error) => {
                warn!(event = "probe.sid_coverage.result", arm = arm_name, cookie_count = cookies.len(), stage = "client_resource", passed = false, error = %error);
                continue;
            }
        };
        info!(
            event = "probe.sid_coverage.stage",
            arm = arm_name,
            stage = "client_resource",
            passed = true
        );
        let (node_host, node_port) = match select_data_node(
            &resources,
            endpoint,
            None,
            NodeChoice {
                node: config.node,
                allow_unadvertised: false,
                skip_probe: false,
                tls_policy: config.node_tls_policy,
                connect_timeout: config.get_ip_timeout,
                trace_file: None,
            },
        )
        .await
        {
            Ok(node) => node,
            Err(error) => {
                warn!(event = "probe.sid_coverage.result", arm = arm_name, cookie_count = cookies.len(), stage = "node_selection", passed = false, error = %error);
                continue;
            }
        };
        let get_ip = atrust_l3::get_ipv4(atrust_l3::GetIpv4Request {
            node_host: &node_host,
            node_port,
            tls_policy: config.node_tls_policy,
            sid: &material.sid,
            timeout: config.get_ip_timeout,
        })
        .await;
        match get_ip {
            Ok(response) => info!(
                event = "probe.sid_coverage.result",
                arm = arm_name,
                cookie_count = cookies.len(),
                stage = "complete",
                passed = true,
                username_present = !username.is_empty(),
                ip_resources = resources.ip_resources.len(),
                domain_resources = resources.domain_resources.len(),
                node_groups = resources.node_groups.len(),
                vip_present = !response.address.is_unspecified()
            ),
            Err(error) => {
                warn!(event = "probe.sid_coverage.result", arm = arm_name, cookie_count = cookies.len(), stage = "get_ip", passed = false, error = %error)
            }
        }
    }

    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum MinimalMaterialArm {
    B0,
    K1,
    B0Check,
    C1,
    D1,
    F1,
    B0Final,
}

impl MinimalMaterialArm {
    const SEQUENCE: [Self; 9] = [
        Self::B0,
        Self::K1,
        Self::B0Check,
        Self::C1,
        Self::B0Check,
        Self::D1,
        Self::B0Check,
        Self::F1,
        Self::B0Final,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::B0 => "B0",
            Self::K1 => "K1",
            Self::B0Check => "B0-check",
            Self::C1 => "C1",
            Self::D1 => "D1",
            Self::F1 => "F1",
            Self::B0Final => "B0-final",
        }
    }

    const fn is_baseline(self) -> bool {
        matches!(self, Self::B0 | Self::B0Check | Self::B0Final)
    }
}

struct MinimalMaterialCoverageConfig<'a> {
    l3_target: &'a str,
    l3_probe: L3Probe,
    payload_bytes: usize,
    src_port: u16,
    https_target: &'a str,
    node: Option<&'a str>,
    gateway_tls_policy: TlsPolicy,
    node_tls_policy: TlsPolicy,
    target_tls_policy: TlsPolicy,
    target_tls_profile: TargetTlsProfile,
    verify_target_hostname: bool,
    http_timeout: Duration,
    max_response_body: usize,
    connect_timeout: Duration,
    handshake_timeout: Duration,
    reply_timeout: Duration,
    application_timeout: Duration,
}

async fn run_minimal_material_coverage(
    endpoint: &GatewayEndpoint,
    session_file: &Path,
    config: MinimalMaterialCoverageConfig<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let stored = StoredSession::load(session_file)?;
    stored.ensure_gateway(endpoint)?;
    let all_cookies = stored.gateway_cookies();
    let sid_name = stored.sid_cookie_name.as_str();
    let sid_cookies = all_cookies
        .into_iter()
        .filter(|cookie| {
            cookie.name.eq_ignore_ascii_case(sid_name)
                || cookie.name.eq_ignore_ascii_case(&format!("{sid_name}.sig"))
        })
        .collect::<Vec<_>>();
    if sid_cookies.len() != 2
        || !sid_cookies
            .iter()
            .any(|cookie| cookie.name.eq_ignore_ascii_case(sid_name))
        || !sid_cookies
            .iter()
            .any(|cookie| cookie.name.eq_ignore_ascii_case(&format!("{sid_name}.sig")))
    {
        return Err(format!(
            "minimal-material coverage requires exactly {sid_name} and {sid_name}.sig"
        )
        .into());
    }

    let (l3_host, l3_port) = parse_host_port(config.l3_target)?;
    let l3_ip: std::net::Ipv4Addr = l3_host
        .parse()
        .map_err(|_| format!("--l3-target must be an IPv4 literal, got {l3_host}"))?;
    let (https_host, https_port) = parse_host_port(config.https_target)?;
    let l3_protocol = match config.l3_probe {
        L3Probe::IcmpEcho => FlowProtocol::Icmp,
        L3Probe::TcpSyn => FlowProtocol::Tcp,
        L3Probe::Udp => FlowProtocol::Udp,
    };
    let origin = gateway_origin(endpoint)?;
    let mut candidate_passes = 0usize;
    let mut baseline_failed = false;

    info!(
        event = "probe.minimal_material_coverage.begin",
        arms = MinimalMaterialArm::SEQUENCE.len(),
        candidate_arms = 4,
        cookie_count_per_arm = sid_cookies.len(),
        note = "one arm at a time; every arm runs the complete control-plane, L3, TCP, and HTTPS proof"
    );
    eprintln!(
        "minimal-material coverage: starting {} arms (B0/K1/B0-check/C1/B0-check/D1/B0-check/F1/B0-final)",
        MinimalMaterialArm::SEQUENCE.len()
    );

    for (sequence, arm) in MinimalMaterialArm::SEQUENCE.into_iter().enumerate() {
        let arm_name = arm.name();
        info!(
            event = "probe.minimal_material_coverage.arm_begin",
            sequence = sequence + 1,
            arm = arm_name,
            baseline = arm.is_baseline()
        );
        eprintln!(
            "[{}/{}] {arm_name}: starting",
            sequence + 1,
            MinimalMaterialArm::SEQUENCE.len()
        );
        let result = run_minimal_material_arm(
            endpoint,
            &origin,
            &stored,
            &sid_cookies,
            arm,
            &l3_host,
            l3_ip,
            l3_port,
            l3_protocol,
            &https_host,
            https_port,
            &config,
        )
        .await;
        match result {
            Ok(()) => {
                if !arm.is_baseline() {
                    candidate_passes += 1;
                }
                info!(
                    event = "probe.minimal_material_coverage.arm_result",
                    sequence = sequence + 1,
                    arm = arm_name,
                    baseline = arm.is_baseline(),
                    passed = true
                );
                eprintln!(
                    "[{}/{}] {arm_name}: PASS",
                    sequence + 1,
                    MinimalMaterialArm::SEQUENCE.len()
                );
            }
            Err(error) => {
                if error.to_string() == "minimal-material coverage interrupted" {
                    eprintln!(
                        "[{}/{}] {arm_name}: INTERRUPTED",
                        sequence + 1,
                        MinimalMaterialArm::SEQUENCE.len()
                    );
                    return Err(error);
                }
                baseline_failed |= arm.is_baseline();
                warn!(
                    event = "probe.minimal_material_coverage.arm_result",
                    sequence = sequence + 1,
                    arm = arm_name,
                    baseline = arm.is_baseline(),
                    passed = false,
                    error = %error
                );
                eprintln!(
                    "[{}/{}] {arm_name}: FAIL ({error})",
                    sequence + 1,
                    MinimalMaterialArm::SEQUENCE.len()
                );
            }
        }
    }

    let passed = !baseline_failed;
    info!(
        event = "probe.minimal_material_coverage.result",
        passed,
        baseline_passed = !baseline_failed,
        candidate_passes,
        candidate_arms = 4
    );
    eprintln!(
        "minimal-material coverage: {} (baselines={}, candidates={candidate_passes}/4)",
        if passed { "COMPLETE" } else { "INVALID" },
        if baseline_failed { "failed" } else { "passed" }
    );
    if baseline_failed {
        return Err(
            "one or more interleaved B0 baselines failed; candidate results are not attributable"
                .into(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_minimal_material_arm(
    endpoint: &GatewayEndpoint,
    origin: &Url,
    stored: &StoredSession,
    sid_cookies: &[hermes_transport::GatewayCookie],
    arm: MinimalMaterialArm,
    l3_host: &str,
    l3_ip: std::net::Ipv4Addr,
    l3_port: u16,
    l3_protocol: FlowProtocol,
    https_host: &str,
    https_port: u16,
    config: &MinimalMaterialCoverageConfig<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let transport = Arc::new(ReqwestTransport::new(&ReqwestTransportConfig {
        tls_policy: config.gateway_tls_policy,
        timeout: config.http_timeout,
        max_response_body: config.max_response_body,
    })?);
    transport.import_gateway_cookies(origin, sid_cookies)?;
    let client = Arc::new(AuthClient::new(endpoint.clone(), transport));
    let configuration = client
        .auth_config(AuthConfigOptions {
            modified: true,
            need_ticket: false,
        })
        .await?;
    report_minimal_material_stage(arm, "auth_config");
    let username = client.online_info(&configuration).await?;
    report_minimal_material_stage(arm, "online_info");
    let resources = client.client_resource(&configuration).await?;
    report_minimal_material_stage(arm, "client_resource");

    let routing = resources.routing_index();
    let l3_route = routing
        .match_destination(l3_host, l3_port, l3_protocol)
        .ok_or_else(|| {
            format!(
                "resource table does not authorize {} target {l3_host}:{l3_port}",
                l3_protocol.as_str()
            )
        })?;
    let tcp_route = routing
        .match_destination(https_host, https_port, FlowProtocol::Tcp)
        .ok_or_else(|| {
            format!("resource table does not authorize TCP target {https_host}:{https_port}")
        })?;
    if l3_route.node_group_id() != tcp_route.node_group_id() {
        return Err(
            "L3 and HTTPS targets must resolve to the same node group for this controlled chain"
                .into(),
        );
    }
    let node_group_id = l3_route.node_group_id().to_owned();
    let nodes = select_data_nodes(
        &resources,
        endpoint,
        Some(&node_group_id),
        NodeChoice {
            node: config.node,
            allow_unadvertised: false,
            skip_probe: false,
            tls_policy: config.node_tls_policy,
            connect_timeout: config.connect_timeout,
            trace_file: None,
        },
    )
    .await?;
    let node_port = nodes.first().expect("selection always returns a node").port;
    let endpoint_override = nodes
        .into_iter()
        .map(|node| atrust_client::L3NodeEndpoint::new(node.host, node.port))
        .collect::<Vec<_>>();
    report_minimal_material_stage(arm, "node_selection");

    let material = minimal_material_for_arm(stored, arm, username)?;
    let runtime = atrust_client::AtrustClient::start(
        Arc::clone(&client),
        configuration,
        material,
        atrust_client::AtrustClientConfig::new(endpoint.clone(), config.node_tls_policy)
            .with_connect_timeout(config.connect_timeout)
            .with_tcp_handshake_timeout(config.handshake_timeout)
            .with_node_group_endpoint_override(node_group_id, Some(endpoint_override)),
    )
    .await?;

    let outcome: Result<(), Box<dyn std::error::Error>> = tokio::select! {
        result = async {
            run_l3_probe(
                &runtime,
                config.l3_probe,
                l3_ip,
                l3_port,
                config.src_port,
                config.payload_bytes,
                None,
                false,
                false,
                config.reply_timeout.as_secs(),
                true,
                node_port,
                None,
            )
            .await?;
            report_minimal_material_stage(arm, "l3_round_trip");

            let dialed = runtime.dial_tcp(https_host, https_port).await?;
            report_minimal_material_stage(arm, "tcp_tunnel");
            let stats = tokio::time::timeout(
                config.application_timeout,
                probe_https_stream(
                    dialed.tunnel,
                    https_host,
                    https_port,
                    config.target_tls_policy,
                    config.target_tls_profile,
                    config.verify_target_hostname,
                    config.max_response_body,
                ),
            )
            .await
            .map_err(|_| application_timeout_error())??;
            log_http_probe("https", &stats);
            report_minimal_material_stage(arm, "https_round_trip");
            Ok(())
        } => result,
        signal = tokio::signal::ctrl_c() => {
            signal?;
            Err("minimal-material coverage interrupted".into())
        }
    };

    runtime.shutdown().await;
    outcome
}

fn report_minimal_material_stage(arm: MinimalMaterialArm, stage: &'static str) {
    info!(
        event = "probe.minimal_material_coverage.stage",
        arm = arm.name(),
        stage,
        passed = true
    );
    eprintln!("  {}: {stage} ok", arm.name());
}

fn minimal_material_for_arm(
    stored: &StoredSession,
    arm: MinimalMaterialArm,
    username: String,
) -> Result<SessionMaterial, Box<dyn std::error::Error>> {
    let original_device = DeviceId::new(stored.device_id.clone())?;
    let original_connection = ConnectionId::new(stored.connection_id.clone())?;
    let original_sign_key = || SignKey::from_hex(&stored.sign_key_hex);
    let fresh_device = || DeviceId::new(random_hex(32));

    let (device_id, connection_id, sign_key, provisional) = match arm {
        MinimalMaterialArm::B0 | MinimalMaterialArm::B0Check | MinimalMaterialArm::B0Final => (
            original_device,
            original_connection,
            original_sign_key()?,
            stored.sign_key_provisional,
        ),
        MinimalMaterialArm::K1 => (
            original_device,
            original_connection,
            generate_provisional_sign_key()?,
            true,
        ),
        MinimalMaterialArm::C1 => (
            original_device.clone(),
            ConnectionId::from_device(&original_device)?,
            original_sign_key()?,
            stored.sign_key_provisional,
        ),
        MinimalMaterialArm::D1 => {
            let device = fresh_device()?;
            let connection = ConnectionId::from_device(&device)?;
            (
                device,
                connection,
                original_sign_key()?,
                stored.sign_key_provisional,
            )
        }
        MinimalMaterialArm::F1 => {
            let device = fresh_device()?;
            let connection = ConnectionId::from_device(&device)?;
            (device, connection, generate_provisional_sign_key()?, true)
        }
    };
    Ok(SessionMaterial::from_parts(
        SessionId::new(stored.sid.clone())?,
        device_id,
        connection_id,
        sign_key,
        Some(username),
        provisional,
        stored.sid_cookie_name.clone(),
        true,
    ))
}

async fn run_e11_auth_config_candidate(
    client: &AuthClient,
    candidate: u64,
    elapsed_seconds: u64,
) -> Result<AuthConfiguration, AuthError> {
    let configuration = 'attempts: loop {
        for attempt in 1..=3_u8 {
            match client
                .auth_config(AuthConfigOptions {
                    modified: true,
                    need_ticket: false,
                })
                .await
            {
                Ok(configuration) => break 'attempts configuration,
                Err(error) if error.is_session_invalid() || attempt == 3 => {
                    error!(
                        event = "probe.e11.failed",
                        stage = "candidate_auth_config",
                        candidate,
                        elapsed_seconds,
                        attempt,
                        error = %error
                    );
                    return Err(error);
                }
                Err(error) => {
                    warn!(
                        event = "probe.e11.transient_retry",
                        stage = "candidate_auth_config",
                        candidate,
                        elapsed_seconds,
                        attempt,
                        error = %error
                    );
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        }
    };
    e11_online_info_with_retry(
        client,
        &configuration,
        "candidate_online_info",
        candidate,
        elapsed_seconds,
    )
    .await?;
    info!(
        event = "probe.e11.candidate_passed",
        candidate,
        elapsed_seconds,
        login_state = ?configuration.login_state
    );
    Ok(configuration)
}

async fn validate_e11_control_plane(
    client: &AuthClient,
    configuration: &AuthConfiguration,
    candidate: u64,
    elapsed_seconds: u64,
) -> Result<(), AuthError> {
    e11_online_info_with_retry(
        client,
        configuration,
        "checkpoint_online_info",
        candidate,
        elapsed_seconds,
    )
    .await?;
    e11_client_resource_with_retry(client, configuration, candidate, elapsed_seconds).await?;
    info!(
        event = "probe.e11.checkpoint_passed",
        candidate, elapsed_seconds
    );
    Ok(())
}

async fn e11_online_info_with_retry(
    client: &AuthClient,
    configuration: &AuthConfiguration,
    stage: &'static str,
    candidate: u64,
    elapsed_seconds: u64,
) -> Result<(), AuthError> {
    for attempt in 1..=3_u8 {
        match client.online_info(configuration).await {
            Ok(_) => return Ok(()),
            Err(error) if error.is_session_invalid() || attempt == 3 => {
                error!(
                    event = "probe.e11.failed",
                    stage,
                    candidate,
                    elapsed_seconds,
                    attempt,
                    error = %error
                );
                return Err(error);
            }
            Err(error) => {
                warn!(
                    event = "probe.e11.transient_retry",
                    stage,
                    candidate,
                    elapsed_seconds,
                    attempt,
                    error = %error
                );
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
    unreachable!("three-attempt loop always returns")
}

async fn e11_client_resource_with_retry(
    client: &AuthClient,
    configuration: &AuthConfiguration,
    candidate: u64,
    elapsed_seconds: u64,
) -> Result<(), AuthError> {
    for attempt in 1..=3_u8 {
        match client.client_resource(configuration).await {
            Ok(_) => return Ok(()),
            Err(error) if error.is_session_invalid() || attempt == 3 => {
                error!(
                    event = "probe.e11.failed",
                    stage = "checkpoint_client_resource",
                    candidate,
                    elapsed_seconds,
                    attempt,
                    error = %error
                );
                return Err(error);
            }
            Err(error) => {
                warn!(
                    event = "probe.e11.transient_retry",
                    stage = "checkpoint_client_resource",
                    candidate,
                    elapsed_seconds,
                    attempt,
                    error = %error
                );
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    }
    unreachable!("three-attempt loop always returns")
}

fn report_e11_cookie_result(
    transport: &ReqwestTransport,
    origin: &Url,
    sid_cookie_name: &str,
    initial_sid: &str,
    candidate: u64,
) {
    let sid_present = transport.session_cookie_value(origin, sid_cookie_name);
    info!(
        event = "probe.e11.candidate_cookie_result",
        candidate,
        sid_present = sid_present.is_some(),
        sid_rotated = sid_present.is_some_and(|sid| sid != initial_sid)
    );
}

fn e11_total_seconds(
    first_renewal_after_seconds: u64,
    first_validation_after_seconds: u64,
    renewal_interval_seconds: u64,
    repeat_renewals: u8,
) -> Result<u64, &'static str> {
    if first_renewal_after_seconds >= first_validation_after_seconds {
        return Err("first renewal must precede first validation");
    }
    let total_seconds = first_validation_after_seconds
        .checked_add(
            renewal_interval_seconds
                .checked_mul(u64::from(repeat_renewals))
                .ok_or("E11 schedule overflow")?,
        )
        .ok_or("E11 schedule overflow")?;
    if total_seconds > 20 * 60 * 60 {
        return Err("E11 schedule exceeds the 20 hour experiment budget");
    }
    Ok(total_seconds)
}

/// Loads a stored session and imports its cookies into the process jar.
fn import_session_file(
    transport: &ReqwestTransport,
    endpoint: &GatewayEndpoint,
    path: &Path,
) -> Result<StoredSession, Box<dyn std::error::Error>> {
    let stored = StoredSession::load(path)?;
    stored.ensure_gateway(endpoint)?;
    let cookies = stored.gateway_cookies();
    let origin = gateway_origin(endpoint)?;
    transport.import_gateway_cookies(&origin, &cookies)?;
    info!(
        event = "probe.session_file_loaded",
        login_method = stored.login_method.as_str(),
        login_domain = stored.login_domain.as_deref().unwrap_or(""),
        cookie_count = cookies.len(),
        saved_unix_ms = stored.saved_unix_ms as u64,
        sign_key_provisional = stored.sign_key_provisional,
        path = %path.display()
    );
    Ok(stored)
}

fn save_session_file(
    path: &Path,
    endpoint: &GatewayEndpoint,
    login_method: LoginMethod,
    login_domain: Option<String>,
    cookies: &[hermes_transport::GatewayCookie],
    material: &SessionMaterial,
) -> Result<(), Box<dyn std::error::Error>> {
    let stored = StoredSession::capture(endpoint, login_method, login_domain, cookies, material);
    stored.save(path)?;
    info!(
        event = "probe.session_file_saved",
        login_method = login_method.as_str(),
        cookie_count = cookies.len(),
        path = %path.display()
    );
    Ok(())
}

fn gateway_origin(endpoint: &GatewayEndpoint) -> Result<Url, url::ParseError> {
    Url::parse(&format!("https://{}/", gateway_authority(endpoint)))
}

/// Presence-only session summary for the log stream, which is not owner-only.
fn log_session_material(material: &SessionMaterial) {
    let fields = material.log_fields();
    info!(
        event = "probe.session_material",
        sid_present = fields.sid_present,
        device_id_present = fields.device_id_present,
        connection_id_present = fields.connection_id_present,
        sign_key_present = fields.sign_key_present,
        username_present = fields.username_present,
        sign_key_provisional = fields.sign_key_provisional,
        sid_cookie_name = fields.sid_cookie_name,
        sid_sig_present = fields.sid_sig_present
    );
}

/// Full session material for the trace file. Unlike the log stream this records
/// raw values: the SID, DeviceID, ConnectionID, and SignKey are exactly what the
/// init JSON carries, and comparing them against a capture is the whole point of
/// the trace. The trace file is 0600; see `--browser-trace-file`.
fn session_material_trace(material: &SessionMaterial) -> serde_json::Value {
    let fields = material.log_fields();
    json!({
        "sid": material.sid.as_str(),
        "device_id": material.device_id.as_str(),
        "connection_id": material.connection_id.as_str(),
        "sign_key_hex": material.sign_key.to_hex_lower(),
        "username": material.username,
        "sid_cookie_name": fields.sid_cookie_name,
        "sid_sig_present": fields.sid_sig_present,
        "sign_key_provisional": fields.sign_key_provisional,
    })
}

fn build_session_material(
    cookies: &[hermes_transport::GatewayCookie],
    username: Option<&str>,
) -> Result<SessionMaterial, atrust_auth::MaterialError> {
    let source = extract_sid_from_cookies(cookies)?;
    let device_id =
        DeviceId::new(random_hex(32)).map_err(atrust_auth::MaterialError::Identifier)?;
    SessionMaterial::from_cookie_sid(
        &source.value,
        source.cookie_name,
        source.sid_sig_present,
        device_id,
        username.map(str::to_owned),
        None,
    )
}

/// Phase B: TLS-only reachability smoke of data-plane nodes. Connects TCP and
/// completes the TLS handshake to each candidate, then closes. It never sends an
/// init frame, opens a tunnel, or uses any session material (SID / SignKey), so
/// it is safe to run before the data-plane protocol is confirmed. Node addresses
/// are intentionally logged because this command is an explicit diagnostic probe.
async fn probe_nodes_tls(
    candidates: &[(String, atrust_auth::ResolvedNodeEndpoint)],
    tls_policy: TlsPolicy,
    connect_timeout: Duration,
    trace_file: Option<&Path>,
) -> Result<NodeProbeSummary, Box<dyn std::error::Error>> {
    if candidates.is_empty() {
        warn!(event = "probe.node_probe_no_candidates");
        return Ok(NodeProbeSummary::default());
    }
    let mut attempted = 0usize;
    let mut succeeded = 0usize;
    for (group_id, node) in candidates {
        let result = probe_node_tls(&node.host, node.port, tls_policy, connect_timeout).await;
        attempted += 1;
        if result.success() {
            succeeded += 1;
        }
        let elapsed_ms = u64::try_from(result.elapsed.as_millis()).unwrap_or(u64::MAX);
        info!(
            event = "probe.node_tls",
            group_id = %group_id,
            host = %node.host,
            address = %node.socket_display(),
            port = node.port,
            from_sdpc_placeholder = node.from_sdpc_placeholder,
            outcome = %result.outcome,
            success = result.success(),
            elapsed_ms
        );
        append_probe_trace(
            trace_file,
            "node_tls_probed",
            json!({
                "group_id": group_id,
                "host": node.host,
                "address": node.socket_display(),
                "port": node.port,
                "from_sdpc_placeholder": node.from_sdpc_placeholder,
                "outcome": result.outcome.to_string(),
                "success": result.success(),
                "elapsed_ms": elapsed_ms,
            }),
        )?;
    }
    info!(
        event = "probe.node_tls_summary",
        attempted,
        succeeded,
        failed = attempted - succeeded
    );
    append_probe_trace(
        trace_file,
        "node_tls_summary",
        json!({
            "attempted": attempted,
            "succeeded": succeeded,
            "failed": attempted - succeeded,
        }),
    )?;
    Ok(NodeProbeSummary {
        attempted,
        succeeded,
    })
}

/// Aggregate result of a Phase B TLS-only smoke pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct NodeProbeSummary {
    attempted: usize,
    succeeded: usize,
}

fn append_probe_trace(
    path: Option<&Path>,
    kind: &str,
    data: serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = path {
        append_trace_event(path, kind, data)?;
    }
    Ok(())
}

fn write_compat_client_data(
    path: &Path,
    endpoint: &GatewayEndpoint,
    cookies: &[hermes_transport::GatewayCookie],
) -> Result<(), Box<dyn std::error::Error>> {
    let file = hermes_transport::open_private_file(
        path,
        OpenOptions::new().create(true).truncate(true).write(true),
    )?;
    let mut writer = BufWriter::new(file);
    let host = gateway_authority(endpoint);
    let value = json!({
        "cookies": cookies.iter().map(|cookie| json!({
            "host": host,
            "scheme": "https",
            "name": cookie.name,
            "value": cookie.value,
        })).collect::<Vec<_>>(),
        "device_id": "",
    });
    serde_json::to_writer(&mut writer, &value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn parse_host_port(value: &str) -> Result<(String, u16), Box<dyn std::error::Error>> {
    let value = value.trim();
    if value.is_empty() {
        return Err("address must not be empty".into());
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or("IPv6 address must be bracketed as [host]:port")?;
        let port = after
            .strip_prefix(':')
            .ok_or("IPv6 address must include :port")?
            .parse::<u16>()?;
        if port == 0 {
            return Err("port must not be zero".into());
        }
        return Ok((host.to_owned(), port));
    }
    let (host, port) = value.rsplit_once(':').ok_or("address must be host:port")?;
    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    let port = port.parse::<u16>()?;
    if port == 0 {
        return Err("port must not be zero".into());
    }
    Ok((host.to_owned(), port))
}

fn log_client_resources(endpoint: &GatewayEndpoint, resources: &atrust_auth::ClientResources) {
    info!(
        event = "probe.client_resource",
        ip_resource_count = resources.ip_resources.len(),
        domain_resource_count = resources.domain_resources.len(),
        node_group_count = resources.node_groups.len(),
        major_node_group_present = resources.major_node_group_id.is_some(),
        dns_primary_present = resources.dns.primary.is_some(),
        dns_secondary_present = resources.dns.secondary.is_some()
    );
    let resolved = resources.resolve_node_groups(endpoint);
    let mut total_endpoints = 0usize;
    let mut sdpc_placeholders = 0usize;
    for group in &resolved {
        total_endpoints += group.endpoints.len();
        sdpc_placeholders += group
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.from_sdpc_placeholder)
            .count();
        info!(
            event = "probe.node_group_resolved",
            node_group_id_present = !group.id.is_empty(),
            endpoint_count = group.endpoints.len(),
            is_major = resources
                .major_node_group_id
                .as_deref()
                .is_some_and(|major| major == group.id)
        );
    }
    let primaries = resources.primary_nodes(endpoint);
    info!(
        event = "probe.nodes_summary",
        resolved_group_count = resolved.len(),
        resolved_endpoint_count = total_endpoints,
        primary_node_count = primaries.len(),
        sdpc_placeholder_count = sdpc_placeholders
    );
}

fn gateway_authority(endpoint: &GatewayEndpoint) -> String {
    if endpoint.port() == 443 {
        let host = endpoint.host();
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    } else {
        endpoint.to_string()
    }
}

fn random_hex(length: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut rng = rand::rng();
    (0..length)
        .map(|_| HEX[rng.random_range(0..HEX.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn manual_node(host: String, port: u16) -> (String, atrust_auth::ResolvedNodeEndpoint) {
        (
            "major".to_owned(),
            atrust_auth::ResolvedNodeEndpoint {
                host,
                port,
                address_type: "manual".to_owned(),
                from_sdpc_placeholder: false,
            },
        )
    }

    #[test]
    fn e11_schedule_is_seventeen_hours_and_enforces_the_budget() {
        assert_eq!(e11_total_seconds(7_200, 14_400, 11_700, 4), Ok(61_200));
        assert_eq!(
            e11_total_seconds(14_400, 14_400, 11_700, 4),
            Err("first renewal must precede first validation")
        );
        assert_eq!(
            e11_total_seconds(7_200, 14_400, 11_700, 5),
            Err("E11 schedule exceeds the 20 hour experiment budget")
        );
    }

    #[test]
    fn udp_probe_has_valid_lengths_checksums_and_payload() {
        let src = "10.210.29.48".parse().unwrap();
        let dst = "202.117.112.71".parse().unwrap();
        let packet = build_udp_probe(src, 40_000, dst, 7, 1_372);

        assert_eq!(packet.len(), 1_400);
        assert_eq!(packet[9], 17);
        assert_eq!(ones_complement_sum(&packet[..20]), 0);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 1_400);
        assert_eq!(u16::from_be_bytes([packet[24], packet[25]]), 1_380);
        assert_eq!(&packet[28..], udp_probe_payload(1_372));
    }

    #[test]
    fn udp_echo_validation_accepts_exact_echo_and_rejects_corruption() {
        let vip = "10.210.29.48".parse().unwrap();
        let target = "202.117.112.71".parse().unwrap();
        let payload = udp_probe_payload(33);
        let mut reply = build_udp_probe(target, 7, vip, 40_000, payload.len());

        validate_udp_echo(&reply, target, 7, vip, 40_000, &payload).unwrap();
        *reply.last_mut().unwrap() ^= 1;
        assert!(
            validate_udp_echo(&reply, target, 7, vip, 40_000, &payload)
                .unwrap_err()
                .contains("payload mismatch")
        );
    }

    #[test]
    fn dns_query_payload_encodes_a_question() {
        let payload = dns_query_payload("www.xidian.edu.cn", 0x1234, 1).unwrap();
        assert_eq!(&payload[..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([payload[2], payload[3]]), 0x0100);
        assert_eq!(u16::from_be_bytes([payload[4], payload[5]]), 1);
        assert!(payload.windows(b"www".len()).any(|part| part == b"www"));
        assert_eq!(&payload[payload.len() - 4..], &[0, 1, 0, 1]);
    }

    #[test]
    fn strict_l3_reply_validation_rejects_unrelated_packets() {
        let vip = "10.210.29.48".parse().unwrap();
        let target = "202.117.112.71".parse().unwrap();
        let mut echo_reply = build_icmp_echo(target, vip);
        echo_reply[20] = 0;
        validate_l3_probe_reply(L3Probe::IcmpEcho, &echo_reply, target, 0, vip, 0).unwrap();

        let unrelated = build_icmp_echo("192.0.2.9".parse().unwrap(), vip);
        assert!(validate_l3_probe_reply(L3Probe::IcmpEcho, &unrelated, target, 0, vip, 0).is_err());
    }

    #[test]
    fn udp_probe_supports_ipv4_maximum_payload() {
        let packet = build_udp_probe(
            "192.0.2.1".parse().unwrap(),
            1,
            "198.51.100.2".parse().unwrap(),
            2,
            65_507,
        );
        assert_eq!(packet.len(), usize::from(u16::MAX));
    }

    #[test]
    fn cli_accepts_udp_payload_size_and_rejects_oversize() {
        let valid = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "l3-session",
            "--target",
            "192.0.2.1:7",
            "--probe",
            "udp",
            "--payload-bytes",
            "1372",
        ]);
        assert!(valid.is_ok());

        let oversized = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "l3-session",
            "--target",
            "192.0.2.1:7",
            "--probe",
            "udp",
            "--payload-bytes",
            "65508",
        ]);
        assert!(oversized.is_err());

        let dns = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "l3-session",
            "--target",
            "192.0.2.1:53",
            "--probe",
            "udp",
            "--dns-name",
            "www.xidian.edu.cn",
        ]);
        assert!(dns.is_ok());
    }

    #[test]
    fn minimal_material_sequence_has_interleaved_baselines() {
        assert_eq!(
            MinimalMaterialArm::SEQUENCE.map(MinimalMaterialArm::name),
            [
                "B0", "K1", "B0-check", "C1", "B0-check", "D1", "B0-check", "F1", "B0-final",
            ]
        );
    }

    #[test]
    fn minimal_material_arms_change_only_the_intended_fields() {
        let stored = StoredSession {
            version: atrust_auth::SESSION_STORE_VERSION,
            saved_unix_ms: 0,
            gateway_host: "gateway.test".to_owned(),
            gateway_port: 443,
            login_method: LoginMethod::Cas,
            login_domain: None,
            cookies: Vec::new(),
            sid: "sid-value".to_owned(),
            sid_cookie_name: "sid".to_owned(),
            sid_sig_present: true,
            device_id: "device-value".to_owned(),
            connection_id: "connection-value".to_owned(),
            sign_key_hex: "11".repeat(32),
            sign_key_provisional: false,
            username: Some("stored-user".to_owned()),
            passport_token: None,
            passport_token_expires_unix_ms: None,
            client_platform: None,
        };

        let b0 =
            minimal_material_for_arm(&stored, MinimalMaterialArm::B0, "user".to_owned()).unwrap();
        let k1 =
            minimal_material_for_arm(&stored, MinimalMaterialArm::K1, "user".to_owned()).unwrap();
        let c1 =
            minimal_material_for_arm(&stored, MinimalMaterialArm::C1, "user".to_owned()).unwrap();
        let d1 =
            minimal_material_for_arm(&stored, MinimalMaterialArm::D1, "user".to_owned()).unwrap();
        let f1 =
            minimal_material_for_arm(&stored, MinimalMaterialArm::F1, "user".to_owned()).unwrap();

        assert_eq!(b0.device_id.as_str(), stored.device_id);
        assert_eq!(b0.connection_id.as_str(), stored.connection_id);
        assert_eq!(b0.sign_key.to_hex_lower(), stored.sign_key_hex);
        assert_eq!(k1.device_id.as_str(), stored.device_id);
        assert_eq!(k1.connection_id.as_str(), stored.connection_id);
        assert_ne!(k1.sign_key.to_hex_lower(), stored.sign_key_hex);
        assert_eq!(c1.device_id.as_str(), stored.device_id);
        assert_ne!(c1.connection_id.as_str(), stored.connection_id);
        assert_eq!(c1.sign_key.to_hex_lower(), stored.sign_key_hex);
        assert_ne!(d1.device_id.as_str(), stored.device_id);
        assert_ne!(d1.connection_id.as_str(), stored.connection_id);
        assert_eq!(d1.sign_key.to_hex_lower(), stored.sign_key_hex);
        assert_ne!(f1.device_id.as_str(), stored.device_id);
        assert_ne!(f1.connection_id.as_str(), stored.connection_id);
        assert_ne!(f1.sign_key.to_hex_lower(), stored.sign_key_hex);
    }

    #[test]
    fn cli_separates_plain_and_tunneled_tls_http() {
        let https = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "tcp-dial",
            "--target",
            "service.test:443",
            "--send-https",
            "--target-tls-profile",
            "tls12-only-no-resumption",
        ]);
        assert!(https.is_ok());

        let conflicting = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "tcp-dial",
            "--target",
            "service.test:443",
            "--send-http",
            "--send-https",
        ]);
        assert!(conflicting.is_err());

        let raw_conflicting = Cli::try_parse_from([
            "atrust-probe",
            "--host",
            "gateway.test",
            "tcp-dial",
            "--target",
            "service.test:443",
            "--send-https",
            "--raw-client-hello-file",
            "/tmp/client-hello.bin",
        ]);
        assert!(raw_conflicting.is_err());
    }

    #[tokio::test]
    async fn http_probe_accumulates_split_response_without_exposing_body() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let peer = tokio::spawn(async move {
            let mut request = vec![0_u8; 256];
            let read = server.read(&mut request).await.unwrap();
            let request = &request[..read];
            assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
            assert!(
                request
                    .windows(b"Host: service.test\r\n".len())
                    .any(|window| window == b"Host: service.test\r\n")
            );
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n")
                .await
                .unwrap();
            server
                .write_all(b"Connection: close\r\n\r\nhello")
                .await
                .unwrap();
        });

        let stats = probe_http_stream(&mut client, "service.test", 443, true, 1024)
            .await
            .unwrap();
        peer.await.unwrap();
        assert_eq!(stats.response_bytes, 62);
        assert!(stats.looks_like_http);
        assert_eq!(stats.status_code, Some(200));
        assert!(stats.clean_eof);
    }

    #[tokio::test]
    async fn phase_b_empty_candidates_is_ok_and_zero() {
        let summary = probe_nodes_tls(&[], TlsPolicy::Verify, Duration::from_secs(1), None)
            .await
            .unwrap();
        assert_eq!(summary, NodeProbeSummary::default());
    }

    #[tokio::test]
    async fn phase_b_plain_tcp_peer_counts_as_failure_never_success() {
        // A plain-TCP listener speaks no TLS: the TCP connect half succeeds but the
        // TLS handshake must fail, so Phase B counts it attempted-but-not-succeeded.
        // This never sends an init frame and needs no session material.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Accept once and drop, giving the client an immediate TLS read EOF.
            let _ = listener.accept().await;
        });
        let candidates = vec![manual_node(addr.ip().to_string(), addr.port())];
        let summary = probe_nodes_tls(&candidates, TlsPolicy::Verify, Duration::from_secs(3), None)
            .await
            .unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.succeeded, 0);
    }

    #[test]
    fn compat_client_data_export_is_private() {
        let path = std::env::temp_dir().join(format!(
            "hermes-compat-client-data-{}-{}.json",
            std::process::id(),
            random_hex(8)
        ));
        let endpoint = GatewayEndpoint::new("gateway.test", 443).unwrap();
        let cookies = vec![hermes_transport::GatewayCookie {
            name: "sid".to_owned(),
            value: "secret-session".to_owned(),
            domain: Some("gateway.test".to_owned()),
            path: Some("/".to_owned()),
            secure: true,
            http_only: true,
        }];

        write_compat_client_data(&path, &endpoint, &cookies).unwrap();
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["device_id"], "");
        assert_eq!(value["cookies"][0]["host"], "gateway.test");
        assert_eq!(value["cookies"][0]["scheme"], "https");
        assert_eq!(value["cookies"][0]["name"], "sid");
        assert_eq!(value["cookies"][0]["value"], "secret-session");
        std::fs::remove_file(path).unwrap();
    }
}

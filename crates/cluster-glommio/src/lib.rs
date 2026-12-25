//! Linux `io_uring` Glommio multi-transport host driver for [`cluster_core`].
//!
//! Runs any pure `#![no_std]` [`cluster_core::PartitionedApp`] / [`MetalApp`] unchanged on a
//! thread-per-core Glommio `LocalExecutor` with **zero Tokio dependencies**,
//! supporting Ops-selected transports:
//! - [`GlommioTransportKind::Udp`]: split UDP sockets (IPv4 & IPv6)
//! - [`GlommioTransportKind::TcpMux`]: single-port TCP priority mux using
//!   [`MuxFrameDecoder`] + [`MuxOutboundQueue`] (zero UDP)
//! - [`GlommioTransportKind::MtlsMux`] (`feature = "tls"`): single-port TLS 1.3
//!   mutual-TLS priority mux (zero UDP, passes `ClusterProfile::ZeroTrustMtls`)
//! - [`GlommioTransportKind::QuicMux`] (`feature = "quic"`): single-port QUIC v1
//!   encrypted priority mux with separate control/bulk streams (passes
//!   `ClusterProfile::QuicMesh`)
//!
//! Includes durable CRC32C `journal-core` WAL files, direct peer-to-peer
//! chunked tablet handoff (`DirectPeerStream`), optional `s3-core` S3
//! checkpoints/hydration, transparent IPv4/IPv6 HTTP/1.1 or HTTPS/mTLS
//! forwarding, and fail-closed [`cluster_core::ClusterPolicy`] startup validation.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "tls")]
pub mod tls;
mod wal;

#[cfg(feature = "quic")]
pub use crate::quic::GlommioQuicConfig;
#[cfg(feature = "tls")]
pub use crate::tls::{DEFAULT_CLUSTER_MUX_ALPN, GlommioTlsConfig};

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap},
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "quic")]
use cluster_core::InboundControl;
use cluster_core::{
    AppOutcome, AppRequest, AppResponse, BootstrapStepOutcome, ClusterAction, ClusterBootConfig,
    ClusterEngine, ControlChannel, ControlEnvelope, DeferredAppTask, DiscoveryObject,
    DiscoveryObjectStore, DiscoveryStoreError, MetalApp, MuxFrame, MuxFrameDecoder,
    MuxOutboundQueue, NodeRuntimeInfo, PeerAddrFilter, PeerCapabilities, S3DiscoveryConfig,
    S3DiscoveryOrchestrator, SeedPeer, SharedPolicyHook, TransportCapabilities,
    encode_forwarded_request_head, encode_mux_frame, gc_obsolete_snapshots, http_status_line,
    hydrate_latest_snapshot,
};
use crate::wal::GlommioAsyncWal;
use futures_lite::{
    future,
    io::{AsyncReadExt, AsyncWriteExt},
};
use glommio::{
    LocalExecutorBuilder,
    channels::local_channel::{self, LocalSender},
    net::{TcpListener, TcpStream, UdpSocket},
    timer::sleep,
};
use glommio_cluster_inspect::{AdminConfig, AdminMode, NvmeInspect};
use http1_core::{
    Http1Error, Http1ResponseDecoder, ParsedUrl, encode_request_head, encode_response,
    encode_response_with_headers, find_header_end, parse_content_length, parse_request_head,
};
use s3_core::{
    ObjectStore, ObjectStoreError, PutCondition, S3Client, S3Clock, S3CoreConfig, S3HttpClient,
    S3HttpRequest, S3HttpResponse,
};

const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_UDP_PACKET_BYTES: usize = 65_535;
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const MUX_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const MUX_RECONNECT_BACKOFF: Duration = Duration::from_millis(80);
const MUX_OUTBOUND_QUEUE_CAP: usize = 256;
const DEFAULT_DISCOVERY_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_DISCOVERY_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_ASYNC_APP_TASKS: usize = 64;

/// Boxed shard-local (`!Send`-capable) future returned by [`GlommioAsyncAppHandler`]
/// for [`AppOutcome::DeferAsync`] off-control-loop I/O.
pub type GlommioAsyncAppFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>>>>;

/// Host-supplied asynchronous executor callback handling [`AppOutcome::DeferAsync`]
/// tasks concurrently on the Glommio `io_uring` thread without stalling Raft/SWIM.
pub type GlommioAsyncAppHandler =
    Arc<dyn Fn(DeferredAppTask) -> GlommioAsyncAppFuture + Send + Sync>;

/// Ops-selectable Linux `io_uring` control-plane transport backend.
#[derive(Clone, Debug, Default)]
pub enum GlommioTransportKind {
    /// Split UDP sockets for SWIM/Handoff and Raft (IPv4 & IPv6).
    #[default]
    Udp,
    /// Single-port TCP priority mux (`MuxFrameDecoder` + `MuxOutboundQueue`, zero UDP).
    TcpMux,
    /// Single-port TLS 1.3 mutual-TLS priority mux (zero UDP, passes `ZeroTrustMtls`).
    #[cfg(feature = "tls")]
    MtlsMux(GlommioTlsConfig),
    /// Single-port QUIC v1 encrypted priority mux with separate control/bulk streams
    /// (passes `QuicMesh`, zero cross-lane HOL blocking).
    #[cfg(feature = "quic")]
    QuicMux(GlommioQuicConfig),
}

impl GlommioTransportKind {
    /// Declared [`TransportCapabilities`] checked fail-closed against `ClusterPolicy`.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        match self {
            Self::Udp => TransportCapabilities::udp("glommio-io-uring-udp"),
            Self::TcpMux => TransportCapabilities::tcp_mux("glommio-io-uring-tcp-mux"),
            #[cfg(feature = "tls")]
            Self::MtlsMux(_) => TransportCapabilities::mtls_mux("glommio-io-uring-mtls-mux"),
            #[cfg(feature = "quic")]
            Self::QuicMux(cfg) => {
                TransportCapabilities::quic_mux("glommio-io-uring-quic-mux", cfg.mutual_tls)
            }
        }
    }
}

/// Glommio `io_uring` [`S3Clock`] backed by [`glommio::timer::sleep`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GlommioS3Clock;

impl S3Clock for GlommioS3Clock {
    async fn sleep(&self, duration: Duration) {
        sleep(duration).await;
    }
}

/// Pure-Rust HTTP/1.1 & HTTPS (TLS 1.3) [`S3HttpClient`] over
/// [`glommio::net::TcpStream`] + [`http1_core`].
#[derive(Clone, Default)]
pub struct GlommioS3HttpClient {
    #[cfg(feature = "tls")]
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl std::fmt::Debug for GlommioS3HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "tls")]
        let custom_tls = self.tls_config.is_some();
        #[cfg(not(feature = "tls"))]
        let custom_tls = false;
        f.debug_struct("GlommioS3HttpClient")
            .field("custom_tls", &custom_tls)
            .finish()
    }
}

impl GlommioS3HttpClient {
    /// Creates an S3 HTTP/1.1 client using WebPKI roots for `https://` endpoints
    /// when `feature = "tls"` is enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an S3 HTTP/1.1 client using a custom [`rustls::ClientConfig`] for
    /// `https://` endpoints (such as private CA or mTLS object stores).
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_tls_config(tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            tls_config: Some(tls_config),
        }
    }
}

impl S3HttpClient for GlommioS3HttpClient {
    async fn send(&self, req: S3HttpRequest) -> Result<S3HttpResponse, ObjectStoreError> {
        let timeout = req.timeout;
        #[cfg(feature = "tls")]
        let tls_cfg = self.tls_config.clone();
        match glommio::future::timeout(
            timeout,
            send_s3_http_once(
                req,
                #[cfg(feature = "tls")]
                tls_cfg,
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(ObjectStoreError::Transient(String::from(
                "Glommio S3 HTTP request timed out",
            ))),
        }
    }
}

fn map_http1_error(err: Http1Error) -> ObjectStoreError {
    match err {
        Http1Error::InvalidUrl(msg) | Http1Error::InvalidRequest(msg) => {
            ObjectStoreError::InvalidConfig(msg)
        }
        Http1Error::HeaderTooLarge { .. }
        | Http1Error::BodyTooLarge { .. }
        | Http1Error::Malformed(_) => ObjectStoreError::CorruptData(err.to_string()),
        Http1Error::Incomplete => ObjectStoreError::Transient(String::from(
            "unexpected EOF reading HTTP/1.1 response",
        )),
    }
}

async fn send_s3_http_once(
    req: S3HttpRequest,
    #[cfg(feature = "tls")] custom_tls: Option<Arc<rustls::ClientConfig>>,
) -> Result<S3HttpResponse, ObjectStoreError> {
    let parsed = ParsedUrl::parse(&req.url).map_err(map_http1_error)?;
    #[cfg(not(feature = "tls"))]
    if parsed.is_https {
        return Err(ObjectStoreError::InvalidConfig(String::from(
            "GlommioS3HttpClient requires feature = \"tls\" for https:// endpoints",
        )));
    }
    let head = encode_request_head(req.method.as_str(), &parsed, &req.headers, req.body.len())
        .map_err(map_http1_error)?;
    let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|e| ObjectStoreError::Io(format!("connect: {e}")))?;
    let _ = tcp.set_nodelay(true);

    #[cfg(feature = "tls")]
    let mut stream = if parsed.is_https {
        let host_clean = parsed.host.trim_start_matches('[').trim_end_matches(']');
        let sni = rustls_pki_types::ServerName::try_from(host_clean.to_owned())
            .map_err(|e| ObjectStoreError::InvalidConfig(format!("s3 tls server name: {e}")))?;
        let tls_cfg = custom_tls.unwrap_or_else(crate::tls::default_https_client_config);
        let tls = crate::tls::GlommioTlsStream::connect(tcp, tls_cfg, sni)
            .await
            .map_err(|e| ObjectStoreError::Io(format!("tls handshake: {e}")))?;
        GlommioConnStream::Tls(Box::new(tls))
    } else {
        GlommioConnStream::Plain(tcp)
    };
    #[cfg(not(feature = "tls"))]
    let mut stream = GlommioConnStream::Plain(tcp);

    stream
        .write_all(&head)
        .await
        .map_err(|e| ObjectStoreError::Io(format!("write head: {e}")))?;
    if !req.body.is_empty() {
        stream
            .write_all(&req.body)
            .await
            .map_err(|e| ObjectStoreError::Io(format!("write body: {e}")))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| ObjectStoreError::Io(format!("flush: {e}")))?;

    let mut decoder = Http1ResponseDecoder::new(req.method.as_str(), req.max_response_bytes)
        .with_max_header_bytes(s3_core::MAX_HTTP_HEADER_BYTES);
    let mut tmp = vec![0u8; 8192];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| ObjectStoreError::Io(format!("read: {e}")))?;
        if n == 0 {
            let resp = decoder.finish_eof().map_err(map_http1_error)?;
            return Ok(S3HttpResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
            });
        }
        if decoder.feed(&tmp[..n]).map_err(map_http1_error)? {
            let resp = decoder.into_response().map_err(map_http1_error)?;
            return Ok(S3HttpResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
            });
        }
    }
}

/// Configuration for hosting a [`ClusterEngine`] + [`MetalApp`] node on Linux `io_uring` Glommio.
#[derive(Clone)]
pub struct GlommioHostConfig {
    /// Cluster topology, Ops policy, ports, seeds, admin, and S3 configuration.
    pub boot: ClusterBootConfig,
    /// Local bind IP address (IPv4 or IPv6, for example `127.0.0.1` or `::1`).
    pub bind_ip: IpAddr,
    /// Selected control-plane transport (`Udp` or 1-port `TcpMux`).
    pub transport: GlommioTransportKind,
    /// Optional local directory for durable `journal-core` Raft and tablet WAL files.
    pub data_dir: Option<PathBuf>,
    /// Optional explicit boot epoch override (`None` uses `boot.node_epoch` or UTC Unix seconds).
    pub node_epoch: Option<u64>,
    /// Periodic engine and app tick interval (default `20ms`).
    pub tick_interval: Duration,
    /// Timeout for HTTP client reads/writes and transparent peer forwarding (default `3s`).
    pub http_timeout: Duration,
    /// Maximum accepted HTTP request/forwarded response body bytes (default `1 MiB`).
    pub max_http_body_bytes: usize,
    /// `io_uring` submission/completion queue depth for the spawned executor (default `64`).
    pub ring_depth: usize,
    /// Periodic S3 dynamic membership heartbeat & seed poll interval (default `2s`).
    pub discovery_poll_interval: Duration,
    /// Maximum wait for S3 `bootstrap_expect` peer convergence at cold boot (default `30s`).
    pub discovery_bootstrap_timeout: Duration,
    /// Optional TLS 1.3 mTLS configuration for encrypting the app HTTP listener
    /// and transparent cross-node request forwarding (`https://`).
    #[cfg(feature = "tls")]
    pub app_tls: Option<GlommioTlsConfig>,
    /// Optional custom enterprise [`cluster_core::PolicyHook`] for transport
    /// validation, dynamic peer admission, and Jepsen fault-injection hooks.
    pub policy_hook: Option<SharedPolicyHook>,
    /// Optional off-control-loop async I/O handler invoked whenever
    /// [`cluster_core::PartitionedApp::handle_http`] returns [`AppOutcome::DeferAsync`].
    pub async_handler: Option<GlommioAsyncAppHandler>,
}

impl fmt::Debug for GlommioHostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("GlommioHostConfig");
        s.field("boot", &self.boot)
            .field("bind_ip", &self.bind_ip)
            .field("transport", &self.transport)
            .field("data_dir", &self.data_dir)
            .field("node_epoch", &self.node_epoch)
            .field("tick_interval", &self.tick_interval)
            .field("http_timeout", &self.http_timeout)
            .field("max_http_body_bytes", &self.max_http_body_bytes)
            .field("ring_depth", &self.ring_depth)
            .field("discovery_poll_interval", &self.discovery_poll_interval)
            .field(
                "discovery_bootstrap_timeout",
                &self.discovery_bootstrap_timeout,
            );
        #[cfg(feature = "tls")]
        s.field("has_app_tls", &self.app_tls.is_some());
        s.field("has_policy_hook", &self.policy_hook.is_some())
            .field("has_async_handler", &self.async_handler.is_some())
            .finish()
    }
}

impl GlommioHostConfig {
    /// Creates a [`GlommioHostConfig`] with default UDP transport, tick, ring depth, and HTTP limits.
    #[must_use]
    pub fn new(boot: ClusterBootConfig, bind_ip: IpAddr) -> Self {
        Self {
            boot,
            bind_ip,
            transport: GlommioTransportKind::Udp,
            data_dir: None,
            node_epoch: None,
            tick_interval: DEFAULT_TICK_INTERVAL,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            max_http_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            ring_depth: 64,
            discovery_poll_interval: DEFAULT_DISCOVERY_POLL_INTERVAL,
            discovery_bootstrap_timeout: DEFAULT_DISCOVERY_BOOTSTRAP_TIMEOUT,
            #[cfg(feature = "tls")]
            app_tls: None,
            policy_hook: None,
            async_handler: None,
        }
    }

    /// Attaches an asynchronous off-control-loop I/O handler for [`AppOutcome::DeferAsync`].
    #[must_use]
    pub fn with_async_handler<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(DeferredAppTask) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, String>> + 'static,
    {
        self.async_handler = Some(Arc::new(move |task| Box::pin(handler(task))));
        self
    }

    /// Overrides the periodic S3 dynamic membership poll interval.
    #[must_use]
    pub const fn with_discovery_poll_interval(mut self, interval: Duration) -> Self {
        self.discovery_poll_interval = interval;
        self
    }

    /// Overrides the cold-boot S3 `bootstrap_expect` timeout.
    #[must_use]
    pub const fn with_discovery_bootstrap_timeout(mut self, timeout: Duration) -> Self {
        self.discovery_bootstrap_timeout = timeout;
        self
    }

    /// Selects the control-plane transport (`Udp`, `TcpMux`, `MtlsMux`, or `QuicMux`).
    #[must_use]
    pub fn with_transport(mut self, transport: GlommioTransportKind) -> Self {
        self.transport = transport;
        self
    }

    /// Enables TLS 1.3 mTLS encryption for both the app listener and cross-node
    /// transparent HTTP forwarding.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_app_tls(mut self, tls: GlommioTlsConfig) -> Self {
        self.app_tls = Some(tls);
        self
    }

    /// Configures a local directory for CRC32C `journal-core` WAL persistence.
    #[must_use]
    pub fn with_data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Configures an explicit monotonic boot epoch.
    #[must_use]
    pub const fn with_node_epoch(mut self, epoch: u64) -> Self {
        self.node_epoch = Some(epoch);
        self
    }

    /// Attaches a custom [`cluster_core::PolicyHook`] evaluated at startup and on
    /// every inbound control-plane packet.
    #[must_use]
    pub fn with_policy_hook(mut self, hook: SharedPolicyHook) -> Self {
        self.policy_hook = Some(hook);
        self
    }
}

/// Resolved addresses of a running Glommio cluster node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundNodeAddrs {
    /// Resolved cluster node ID.
    pub node_id: u32,
    /// Bound SWIM gossip (or 1-port mux) socket address.
    pub swim_addr: SocketAddr,
    /// Bound Raft consensus (or 1-port mux) socket address.
    pub raft_addr: SocketAddr,
    /// Bound application HTTP TCP address.
    pub app_addr: SocketAddr,
    /// Bound admin HTTP TCP address (`Some` for dedicated or shared mode).
    pub admin_addr: Option<SocketAddr>,
    /// Active transport capability metadata.
    pub transport_caps: TransportCapabilities,
}

/// Handle to a running Glommio `io_uring` cluster node thread.
#[derive(Debug)]
pub struct GlommioClusterNodeHandle {
    addrs: BoundNodeAddrs,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl GlommioClusterNodeHandle {
    /// Resolved cluster node ID.
    #[must_use]
    pub const fn node_id(&self) -> u32 {
        self.addrs.node_id
    }

    /// Bound SWIM gossip (or 1-port mux) address.
    #[must_use]
    pub const fn swim_addr(&self) -> SocketAddr {
        self.addrs.swim_addr
    }

    /// Bound Raft consensus (or 1-port mux) address.
    #[must_use]
    pub const fn raft_addr(&self) -> SocketAddr {
        self.addrs.raft_addr
    }

    /// Primary control socket address.
    #[must_use]
    pub const fn control_addr(&self) -> SocketAddr {
        self.addrs.swim_addr
    }

    /// Bound application HTTP TCP address.
    #[must_use]
    pub const fn app_addr(&self) -> SocketAddr {
        self.addrs.app_addr
    }

    /// Bound admin HTTP TCP address (`Some` for dedicated or shared mode).
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.addrs.admin_addr
    }

    /// Capabilities of the active control transport.
    #[must_use]
    pub const fn transport_capabilities(&self) -> TransportCapabilities {
        self.addrs.transport_caps
    }

    /// Gracefully stops the Glommio executor thread and releases all sockets.
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for GlommioClusterNodeHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

enum S3Job {
    Put {
        tablet_id: u32,
        key: String,
        bytes: Vec<u8>,
        for_drain_epoch: Option<u64>,
    },
    Hydrate {
        tablet_id: u32,
        prefix: String,
    },
    GcSnapshots {
        prefix: String,
        confirmed_key: String,
        retain_count: usize,
    },
}

struct PendingDurableReply {
    reply: LocalSender<AppResponse>,
    response: AppResponse,
}

struct ActionExecResult {
    tablet_wal_ok: bool,
}

struct LocalPeerMuxLane {
    queue: RefCell<MuxOutboundQueue>,
    wake_tx: LocalSender<()>,
}

enum ControlSender {
    Udp {
        swim_sock: Rc<UdpSocket>,
        raft_sock: Rc<UdpSocket>,
    },
    TcpMux {
        #[cfg(feature = "tls")]
        tls: Option<GlommioTlsConfig>,
        peers: RefCell<HashMap<SocketAddr, Rc<LocalPeerMuxLane>>>,
        priority_reserved_pct: u8,
        with_crc: bool,
        shutdown: Arc<AtomicBool>,
    },
    #[cfg(feature = "quic")]
    Quic {
        outbound_tx: LocalSender<ControlEnvelope>,
    },
}

impl ControlSender {
    async fn send(&self, env: ControlEnvelope) -> bool {
        match self {
            Self::Udp {
                swim_sock,
                raft_sock,
            } => {
                let sock = match env.channel {
                    ControlChannel::Raft => raft_sock,
                    _ => swim_sock,
                };
                sock.send_to(&env.payload, env.to_addr).await.is_ok()
            }
            Self::TcpMux {
                #[cfg(feature = "tls")]
                tls,
                peers,
                priority_reserved_pct,
                with_crc,
                shutdown,
            } => {
                let lane = {
                    let mut map = peers.borrow_mut();
                    if let Some(existing) = map.get(&env.to_addr) {
                        Rc::clone(existing)
                    } else {
                        let (wake_tx, wake_rx) = local_channel::new_unbounded::<()>();
                        let lane = Rc::new(LocalPeerMuxLane {
                            queue: RefCell::new(MuxOutboundQueue::new(
                                MUX_OUTBOUND_QUEUE_CAP,
                                *priority_reserved_pct,
                            )),
                            wake_tx,
                        });
                        map.insert(env.to_addr, Rc::clone(&lane));
                        let lane_bg = Rc::clone(&lane);
                        let addr = env.to_addr;
                        let crc = *with_crc;
                        let sh = Arc::clone(shutdown);
                        #[cfg(feature = "tls")]
                        let tls_bg = tls.clone();
                        glommio::spawn_local(mux_peer_tx_loop(
                            addr,
                            #[cfg(feature = "tls")]
                            tls_bg,
                            lane_bg,
                            wake_rx,
                            crc,
                            sh,
                        ))
                        .detach();
                        lane
                    }
                };
                let pushed = lane.queue.borrow_mut().push(MuxFrame {
                    channel: env.channel,
                    priority: env.channel.is_priority(),
                    payload: env.payload,
                });
                if pushed {
                    let _ = lane.wake_tx.try_send(());
                }
                pushed
            }
            #[cfg(feature = "quic")]
            Self::Quic { outbound_tx } => outbound_tx.try_send(env).is_ok(),
        }
    }
}

struct NodeState<A: MetalApp> {
    engine: ClusterEngine<A::Partition>,
    app: A,
    service_name: String,
    driver_label: String,
    wal: Option<GlommioAsyncWal>,
    pending_durable_s3: BTreeMap<u64, PendingDurableReply>,
    staged_write_waiters: Vec<LocalSender<()>>,
    async_handler: Option<GlommioAsyncAppHandler>,
    async_inflight: Rc<Cell<usize>>,
    boot_instant: Instant,
    app_requests: u64,
    rx_packets: u64,
    tx_packets: u64,
}

impl<A: MetalApp> NodeState<A> {
    fn wake_staged_write_waiters(&mut self) {
        for tx in self.staged_write_waiters.drain(..) {
            let _ = tx.try_send(());
        }
    }

    fn now_ns(&self) -> u64 {
        self.boot_instant
            .elapsed()
            .as_nanos()
            .min(u128::from(u64::MAX)) as u64
    }

    fn now_ms(&self) -> u64 {
        self.boot_instant
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    fn runtime_info(&self) -> NodeRuntimeInfo {
        NodeRuntimeInfo {
            runtime: String::from("glommio"),
            service_name: self.service_name.clone(),
            arch: String::from(std::env::consts::ARCH),
            nic_driver: self.driver_label.clone(),
            uptime_ms: self.now_ms(),
            unix_secs: unix_now_secs(),
            cores: 1,
            nvme: self
                .wal
                .as_ref()
                .map_or_else(NvmeInspect::default, GlommioAsyncWal::inspect),
            net_rx_packets: self.rx_packets,
            net_tx_packets: self.tx_packets,
            net_tx_drops: 0,
            app_requests: self.app_requests,
        }
    }
}

/// Spawns a dedicated Linux `io_uring` Glommio thread running `app_factory()`
/// as a cluster node and waits until all control and HTTP sockets are bound.
///
/// Fails closed with [`io::ErrorKind::PermissionDenied`] if the selected
/// transport or Raft durability violates `cfg.boot.policy`.
pub fn spawn_glommio_cluster_node<A, F>(
    app_factory: F,
    cfg: GlommioHostConfig,
) -> io::Result<GlommioClusterNodeHandle>
where
    A: MetalApp + 'static,
    F: FnOnce() -> A + Send + 'static,
{
    // Fail-closed policy check BEFORE spawning the io_uring thread.
    let caps = cfg.transport.capabilities();
    cfg.boot
        .policy
        .validate_transport(&caps, cfg.policy_hook.as_deref())
        .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;
    cfg.boot
        .policy
        .validate_raft_persistence(cfg.data_dir.is_some())
        .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_flag = Arc::clone(&shutdown);
    let (ready_tx, ready_rx) = std_mpsc::sync_channel::<io::Result<BoundNodeAddrs>>(1);
    let ring_depth = cfg.ring_depth.max(32);

    let handle = thread::Builder::new()
        .name(format!(
            "glommio-cluster-{}",
            cfg.boot.node_id.unwrap_or(0)
        ))
        .stack_size(4 * 1024 * 1024)
        .spawn(move || {
            let ex = LocalExecutorBuilder::default()
                .ring_depth(ring_depth)
                .make();
            match ex {
                Ok(executor) => {
                    executor.run(async move {
                        let app = app_factory();
                        let _ = run_glommio_cluster_node_inner(
                            app,
                            cfg,
                            shutdown_flag,
                            Some(ready_tx),
                        )
                        .await;
                    });
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(io::Error::other(format!(
                        "glommio executor init failed: {err}"
                    ))));
                }
            }
        })?;

    let addrs = ready_rx
        .recv()
        .map_err(|_| io::Error::other("glommio node thread exited before bind"))??;
    Ok(GlommioClusterNodeHandle {
        addrs,
        shutdown,
        thread: Some(handle),
    })
}

/// Runs `app` as a cluster node inside the caller's existing Glommio
/// `LocalExecutor` until `shutdown` becomes `true`.
pub async fn run_glommio_cluster_node<A: MetalApp + 'static>(
    app: A,
    cfg: GlommioHostConfig,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    run_glommio_cluster_node_inner(app, cfg, shutdown, None).await
}

enum BoundControlListeners {
    Udp {
        swim_sock: Rc<UdpSocket>,
        raft_sock: Rc<UdpSocket>,
    },
    TcpMux {
        mux_listener: TcpListener,
        #[cfg(feature = "tls")]
        tls: Option<GlommioTlsConfig>,
    },
    #[cfg(feature = "quic")]
    Quic {
        udp_sock: Rc<UdpSocket>,
        quic_cfg: GlommioQuicConfig,
    },
}

struct BoundGlommioResources {
    control: BoundControlListeners,
    app_listener: TcpListener,
    admin_listener: Option<TcpListener>,
    addrs: BoundNodeAddrs,
    wal: Option<GlommioAsyncWal>,
    wal_worker: Option<glommio::Task<()>>,
    recovered_raft: Option<Vec<u8>>,
    recovered_tablet_records: Vec<cluster_core::TabletWalRecord>,
    s3_client: Option<S3Client<GlommioS3HttpClient, GlommioS3Clock>>,
}

async fn run_glommio_cluster_node_inner<A: MetalApp + 'static>(
    app: A,
    mut cfg: GlommioHostConfig,
    shutdown: Arc<AtomicBool>,
    ready_tx: Option<std_mpsc::SyncSender<io::Result<BoundNodeAddrs>>>,
) -> io::Result<()> {
    let caps = cfg.transport.capabilities();
    if let Err(v) = cfg
        .boot
        .policy
        .validate_transport(&caps, cfg.policy_hook.as_deref())
    {
        let err = io::Error::new(io::ErrorKind::PermissionDenied, v.to_string());
        if let Some(tx) = ready_tx {
            let _ = tx.send(Err(io::Error::new(err.kind(), err.to_string())));
        }
        return Err(err);
    }
    if let Err(v) = cfg
        .boot
        .policy
        .validate_raft_persistence(cfg.data_dir.is_some())
    {
        let err = io::Error::new(io::ErrorKind::PermissionDenied, v.to_string());
        if let Some(tx) = ready_tx {
            let _ = tx.send(Err(io::Error::new(err.kind(), err.to_string())));
        }
        return Err(err);
    }

    // Open & validate io_uring WAL durability BEFORE binding OS sockets so
    // corrupt WAL fail-closed errors return immediately without touching ports.
    let (wal_opt, wal_worker, recovered_raft, recovered_tablet_records) = match &cfg.data_dir {
        Some(dir) => match GlommioAsyncWal::open(dir).await {
            Ok((w, rec, worker)) => (Some(w), Some(worker), rec.raft_state, rec.tablet_records),
            Err(err) => {
                if let Some(tx) = ready_tx {
                    let _ = tx.send(Err(io::Error::new(err.kind(), err.to_string())));
                }
                return Err(err);
            }
        },
        None => (None, None, None, Vec::new()),
    };

    let bind_result: io::Result<BoundGlommioResources> = (|| {
        let (control, swim_addr, raft_addr) = match cfg.transport.clone() {
            GlommioTransportKind::Udp => {
                let swim_sock = Rc::new(
                    UdpSocket::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.swim_port))
                        .map_err(|e| io::Error::other(format!("bind swim udp: {e}")))?,
                );
                let raft_sock = Rc::new(
                    UdpSocket::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.raft_port))
                        .map_err(|e| io::Error::other(format!("bind raft udp: {e}")))?,
                );
                let swim_addr = swim_sock
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("swim local_addr: {e}")))?;
                let raft_addr = raft_sock
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("raft local_addr: {e}")))?;
                (
                    BoundControlListeners::Udp {
                        swim_sock,
                        raft_sock,
                    },
                    swim_addr,
                    raft_addr,
                )
            }
            GlommioTransportKind::TcpMux => {
                let port = cfg.boot.mux_port.unwrap_or(cfg.boot.swim_port);
                let mux_listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, port))
                    .map_err(|e| io::Error::other(format!("bind tcp mux: {e}")))?;
                let bound = mux_listener
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("mux local_addr: {e}")))?;
                cfg.boot.mux_port = Some(bound.port());
                (
                    BoundControlListeners::TcpMux {
                        mux_listener,
                        #[cfg(feature = "tls")]
                        tls: None,
                    },
                    bound,
                    bound,
                )
            }
            #[cfg(feature = "tls")]
            GlommioTransportKind::MtlsMux(tls_cfg) => {
                let port = cfg.boot.mux_port.unwrap_or(cfg.boot.swim_port);
                let mux_listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, port))
                    .map_err(|e| io::Error::other(format!("bind mtls mux: {e}")))?;
                let bound = mux_listener
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("mtls mux local_addr: {e}")))?;
                cfg.boot.mux_port = Some(bound.port());
                (
                    BoundControlListeners::TcpMux {
                        mux_listener,
                        tls: Some(tls_cfg),
                    },
                    bound,
                    bound,
                )
            }
            #[cfg(feature = "quic")]
            GlommioTransportKind::QuicMux(quic_cfg) => {
                let port = cfg.boot.mux_port.unwrap_or(cfg.boot.swim_port);
                let udp_sock = Rc::new(
                    UdpSocket::bind(SocketAddr::new(cfg.bind_ip, port))
                        .map_err(|e| io::Error::other(format!("bind quic mux udp: {e}")))?,
                );
                let bound = udp_sock
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("quic mux local_addr: {e}")))?;
                cfg.boot.mux_port = Some(bound.port());
                (
                    BoundControlListeners::Quic { udp_sock, quic_cfg },
                    bound,
                    bound,
                )
            }
        };

        let app_listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.app_port))
            .map_err(|e| io::Error::other(format!("bind app tcp: {e}")))?;
        let app_addr = app_listener
            .local_addr()
            .map_err(|e| io::Error::other(format!("app local_addr: {e}")))?;

        cfg.boot.swim_port = swim_addr.port();
        cfg.boot.raft_port = raft_addr.port();
        cfg.boot.app_port = app_addr.port();

        let (admin_listener, admin_addr) = match cfg.boot.admin.mode {
            AdminMode::DedicatedPort { port } => {
                let l = TcpListener::bind(SocketAddr::new(cfg.bind_ip, port))
                    .map_err(|e| io::Error::other(format!("bind admin tcp: {e}")))?;
                let bound = l
                    .local_addr()
                    .map_err(|e| io::Error::other(format!("admin local_addr: {e}")))?;
                cfg.boot.admin = AdminConfig::dedicated(bound.port(), cfg.boot.admin.prefix.clone());
                (Some(l), Some(bound))
            }
            AdminMode::SharedPort => (None, Some(app_addr)),
            AdminMode::Disabled => (None, None),
        };

        let s3_client = if cfg.boot.s3_enabled() {
            let s3_cfg = S3CoreConfig::new(
                cfg.boot.s3_endpoint.clone(),
                cfg.boot.s3_bucket.clone(),
                cfg.boot
                    .s3_static_access_key
                    .clone()
                    .unwrap_or_else(|| String::from("local")),
                cfg.boot
                    .s3_static_secret_key
                    .clone()
                    .unwrap_or_else(|| String::from("local")),
            )
            .with_region(cfg.boot.s3_region.clone())
            .with_virtual_host_style(!cfg.boot.s3_path_style);
            Some(
                S3Client::new(s3_cfg, GlommioS3HttpClient::new(), GlommioS3Clock)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("s3: {e}")))?,
            )
        } else {
            None
        };

        let node_id = cfg.boot.resolve_node_id(cfg.bind_ip);
        let addrs = BoundNodeAddrs {
            node_id,
            swim_addr,
            raft_addr,
            app_addr,
            admin_addr,
            transport_caps: caps,
        };
        Ok(BoundGlommioResources {
            control,
            app_listener,
            admin_listener,
            addrs,
            wal: wal_opt,
            wal_worker,
            recovered_raft,
            recovered_tablet_records,
            s3_client,
        })
    })();

    let BoundGlommioResources {
        control,
        app_listener,
        admin_listener,
        addrs,
        wal,
        wal_worker,
        recovered_raft,
        recovered_tablet_records,
        s3_client,
    } = match bind_result {
        Ok(v) => v,
        Err(err) => {
            if let Some(tx) = ready_tx {
                let _ = tx.send(Err(io::Error::new(err.kind(), err.to_string())));
            }
            return Err(err);
        }
    };

    let node_epoch = cfg
        .node_epoch
        .or(cfg.boot.node_epoch)
        .unwrap_or_else(|| unix_now_secs().max(1));
    let service_name = String::from(app.service_name());
    let max_frame_bytes = cfg.boot.policy.transport.max_frame_bytes;
    let priority_pct = cfg.boot.policy.transport.control_priority_reserved_pct;
    let with_crc = cfg.boot.policy.security.require_crc32c;

    let discovery_cfg = S3DiscoveryConfig::from_boot_config(
        &cfg.boot,
        addrs.node_id,
        node_epoch,
        addrs.swim_addr,
        addrs.app_addr,
        cfg.discovery_poll_interval,
    );

    if let (Some(disc), Some(client)) = (discovery_cfg.as_ref(), s3_client.as_ref())
        && (cfg.boot.initial_voters.is_empty() || cfg.boot.seeds.is_empty())
    {
        let orch = S3DiscoveryOrchestrator::new(disc.clone());
        match glommio_s3_bootstrap_discovery(
            client,
            &orch,
            cfg.discovery_bootstrap_timeout,
            &shutdown,
        )
        .await
        {
            Ok((voters, discovered_seeds)) => {
                S3DiscoveryOrchestrator::merge_bootstrap_into_config(
                    &mut cfg.boot,
                    voters,
                    discovered_seeds,
                );
            }
            Err(err) => {
                let io_err = io::Error::other(err);
                if let Some(tx) = ready_tx {
                    let _ = tx.send(Err(io::Error::new(io_err.kind(), io_err.to_string())));
                }
                return Err(io_err);
            }
        }
    }

    let mut engine = ClusterEngine::<A::Partition>::with_capabilities_and_hook(
        cfg.boot.clone(),
        cfg.bind_ip,
        node_epoch,
        PeerCapabilities::default(),
        cfg.policy_hook.clone(),
        recovered_raft.as_deref(),
        0,
    );
    if !recovered_tablet_records.is_empty() {
        let _ = engine.load_recovered_tablet_wal(recovered_tablet_records);
    }
    let state = Rc::new(RefCell::new(NodeState {
        engine,
        app,
        service_name,
        driver_label: String::from(caps.name),
        wal,
        pending_durable_s3: BTreeMap::new(),
        staged_write_waiters: Vec::new(),
        async_handler: cfg.async_handler.clone(),
        async_inflight: Rc::new(Cell::new(0)),
        boot_instant: Instant::now(),
        app_requests: 0,
        rx_packets: 0,
        tx_packets: 0,
    }));

    let mut stop_senders: Vec<LocalSender<()>> = Vec::new();
    let mut local_tasks = Vec::new();
    let peer_filter = PeerAddrFilter::from_policy(&cfg.boot.policy);

    enum ControlLoopSetup {
        Udp(Rc<UdpSocket>, Rc<UdpSocket>),
        TcpMux {
            listener: TcpListener,
            #[cfg(feature = "tls")]
            tls: Option<GlommioTlsConfig>,
        },
        #[cfg(feature = "quic")]
        Quic {
            udp_sock: Rc<UdpSocket>,
            quic_cfg: GlommioQuicConfig,
            outbound_rx: local_channel::LocalReceiver<ControlEnvelope>,
        },
    }

    let (sender, control_setup) = match control {
        BoundControlListeners::Udp {
            swim_sock,
            raft_sock,
        } => (
            Rc::new(ControlSender::Udp {
                swim_sock: Rc::clone(&swim_sock),
                raft_sock: Rc::clone(&raft_sock),
            }),
            ControlLoopSetup::Udp(swim_sock, raft_sock),
        ),
        BoundControlListeners::TcpMux {
            mux_listener,
            #[cfg(feature = "tls")]
            tls,
        } => (
            Rc::new(ControlSender::TcpMux {
                #[cfg(feature = "tls")]
                tls: tls.clone(),
                peers: RefCell::new(HashMap::new()),
                priority_reserved_pct: priority_pct,
                with_crc,
                shutdown: Arc::clone(&shutdown),
            }),
            ControlLoopSetup::TcpMux {
                listener: mux_listener,
                #[cfg(feature = "tls")]
                tls,
            },
        ),
        #[cfg(feature = "quic")]
        BoundControlListeners::Quic { udp_sock, quic_cfg } => {
            let (outbound_tx, outbound_rx) = local_channel::new_unbounded::<ControlEnvelope>();
            (
                Rc::new(ControlSender::Quic { outbound_tx }),
                ControlLoopSetup::Quic {
                    udp_sock,
                    quic_cfg,
                    outbound_rx,
                },
            )
        }
    };

    // Optional S3 worker on the same thread-per-core LocalExecutor.
    let s3_tx: Option<Rc<LocalSender<S3Job>>> = if let Some(client) = s3_client {
        let (tx, rx) = local_channel::new_unbounded::<S3Job>();
        let tx = Rc::new(tx);
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        let st = Rc::clone(&state);
        let snd = Rc::clone(&sender);
        let s3_tx_clone = Rc::clone(&tx);
        local_tasks.push(glommio::spawn_local(s3_worker_loop(
            client,
            rx,
            stop_rx,
            st,
            snd,
            Some(s3_tx_clone),
            discovery_cfg,
        )));
        Some(tx)
    } else {
        None
    };

    // Control RX loops (split UDP, 1-port TCP/mTLS Mux, or 1-port QUIC Mux).
    match control_setup {
        ControlLoopSetup::Udp(swim_sock, raft_sock) => {
            let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
            stop_senders.push(stop_tx);
            local_tasks.push(glommio::spawn_local(udp_rx_loop(
                swim_sock,
                Rc::clone(&sender),
                Rc::clone(&state),
                s3_tx.clone(),
                stop_rx,
                peer_filter.clone(),
                true,
            )));

            let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
            stop_senders.push(stop_tx);
            local_tasks.push(glommio::spawn_local(udp_rx_loop(
                raft_sock,
                Rc::clone(&sender),
                Rc::clone(&state),
                s3_tx.clone(),
                stop_rx,
                peer_filter.clone(),
                false,
            )));
        }
        ControlLoopSetup::TcpMux {
            listener,
            #[cfg(feature = "tls")]
            tls,
        } => {
            let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
            stop_senders.push(stop_tx);
            local_tasks.push(glommio::spawn_local(mux_accept_loop(
                listener,
                #[cfg(feature = "tls")]
                tls,
                Rc::clone(&sender),
                Rc::clone(&state),
                s3_tx.clone(),
                stop_rx,
                peer_filter.clone(),
                max_frame_bytes,
                with_crc,
                Arc::clone(&shutdown),
            )));
        }
        #[cfg(feature = "quic")]
        ControlLoopSetup::Quic {
            udp_sock,
            quic_cfg,
            outbound_rx,
        } => {
            let (inbound_tx, inbound_rx) = local_channel::new_unbounded::<InboundControl>();
            let (stop_tx1, stop_rx1) = local_channel::new_unbounded::<()>();
            stop_senders.push(stop_tx1);
            local_tasks.push(glommio::spawn_local(Box::pin(
                crate::quic::run_glommio_quic_mux_driver(
                    udp_sock,
                    quic_cfg,
                    outbound_rx,
                    inbound_tx,
                    stop_rx1,
                    Arc::clone(&shutdown),
                    peer_filter.clone(),
                    max_frame_bytes,
                    priority_pct,
                    with_crc,
                ),
            )));

            let (stop_tx2, stop_rx2) = local_channel::new_unbounded::<()>();
            stop_senders.push(stop_tx2);
            local_tasks.push(glommio::spawn_local(quic_inbound_dispatch_loop(
                inbound_rx,
                Rc::clone(&sender),
                Rc::clone(&state),
                s3_tx.clone(),
                stop_rx2,
            )));
        }
    }

    // App HTTP (or HTTPS/mTLS) listener (+ shared admin when configured).
    {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(http_accept_loop(
            app_listener,
            Rc::clone(&state),
            Rc::clone(&sender),
            s3_tx.clone(),
            stop_rx,
            matches!(cfg.boot.admin.mode, AdminMode::SharedPort),
            false,
            cfg.http_timeout,
            cfg.max_http_body_bytes,
            #[cfg(feature = "tls")]
            cfg.app_tls.clone(),
        )));
    }

    // Dedicated admin HTTP listener when enabled.
    if let Some(listener) = admin_listener {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(http_accept_loop(
            listener,
            Rc::clone(&state),
            Rc::clone(&sender),
            s3_tx.clone(),
            stop_rx,
            true,
            true,
            cfg.http_timeout,
            cfg.max_http_body_bytes,
            #[cfg(feature = "tls")]
            None,
        )));
    }

    if let Some(tx) = ready_tx {
        let _ = tx.send(Ok(addrs));
    }

    let tick_interval = cfg.tick_interval.max(Duration::from_millis(5));
    while !shutdown.load(Ordering::Acquire) {
        sleep(tick_interval).await;
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let actions = {
            let mut st = state.borrow_mut();
            let now_ns = st.now_ns();
            let now_ms = st.now_ms();
            let mut acts = st.engine.tick(now_ns);
            let NodeState { engine, app, .. } = &mut *st;
            acts.extend(engine.dispatch_app_tick(app, now_ms, now_ns));
            acts
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &sender, &s3_tx).await;
        }
    }

    // Signal all local loops to exit cleanly and drop listeners/sockets.
    drop(stop_senders);
    for task in local_tasks {
        task.await;
    }
    // Drop WAL sender inside `state` so the io_uring WAL worker flushes and closes files cleanly.
    {
        let mut st = state.borrow_mut();
        st.wal = None;
        st.pending_durable_s3.clear();
        st.wake_staged_write_waiters();
    }
    if let Some(worker) = wal_worker {
        worker.await;
    }
    Ok(())
}

async fn execute_actions<A: MetalApp>(
    actions: Vec<ClusterAction>,
    state: &Rc<RefCell<NodeState<A>>>,
    sender: &Rc<ControlSender>,
    s3_tx: &Option<Rc<LocalSender<S3Job>>>,
) -> ActionExecResult {
    // Pass 1: persist WAL frames asynchronously over io_uring BEFORE emitting
    // Raft/SWIM/Handoff envelopes or ACKing HTTP writes (never hold RefCell across .await!).
    let (wal, now_ns) = {
        let st = state.borrow();
        (st.wal.clone(), st.now_ns())
    };
    let mut raft_persist_ok = true;
    let mut tablet_wal_ok = true;
    for act in &actions {
        match act {
            ClusterAction::PersistRaftState { bytes } => {
                if let Some(ref w) = wal
                    && w.append_raft(bytes.clone(), now_ns).await.is_err()
                {
                    raft_persist_ok = false;
                }
            }
            ClusterAction::PersistTabletWal {
                tablet_id,
                epoch,
                lsn,
                payload,
            } => {
                if let Some(ref w) = wal
                    && w.append_tablet(*tablet_id, *epoch, *lsn, payload.clone(), now_ns)
                        .await
                        .is_err()
                {
                    tablet_wal_ok = false;
                }
            }
            ClusterAction::CompactTabletWal {
                tablet_id,
                epoch,
                checkpointed_lsn,
            } => {
                if let Some(ref w) = wal {
                    w.compact_tablet(*tablet_id, *epoch, *checkpointed_lsn);
                }
            }
            _ => {}
        }
    }

    // Pass 2: transmit control envelopes, dispatch S3 jobs, and collect durable S3 completions.
    let mut durable_completions = Vec::new();
    for act in actions {
        match act.into_control_envelope() {
            Ok(env) => {
                if !raft_persist_ok && env.channel == ControlChannel::Raft {
                    continue;
                }
                if sender.send(env).await {
                    let mut st = state.borrow_mut();
                    st.tx_packets = st.tx_packets.saturating_add(1);
                }
            }
            Err(ClusterAction::S3PutTabletSnapshot {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
                ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.try_send(S3Job::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    });
                }
            }
            Err(ClusterAction::S3HydrateTablet {
                tablet_id, prefix, ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.try_send(S3Job::Hydrate { tablet_id, prefix });
                }
            }
            Err(ClusterAction::S3GcTabletSnapshots {
                prefix,
                confirmed_key,
                retain_count,
                ..
            }) => {
                if let Some(tx) = s3_tx {
                    let _ = tx.try_send(S3Job::GcSnapshots {
                        prefix,
                        confirmed_key,
                        retain_count,
                    });
                }
            }
            Err(ClusterAction::CompleteDurableS3Write(done)) => {
                durable_completions.push(done);
            }
            Err(_) => {}
        }
    }

    // Pass 3: finalize any synchronous `?durable=s3` write-through completions
    // (persist local io_uring WAL before committing RAM and waking the HTTP task).
    for done in durable_completions {
        let pending = state
            .borrow_mut()
            .pending_durable_s3
            .remove(&done.durable_write_id);
        if !done.ok {
            {
                let mut st = state.borrow_mut();
                st.engine
                    .abort_staged_write(done.tablet_id, done.lsn, false);
                st.wake_staged_write_waiters();
            }
            if let Some(pending) = pending {
                let msg = done.error.as_deref().unwrap_or("s3_durable_write_failed");
                let _ = pending
                    .reply
                    .try_send(AppResponse::error_json("503 Service Unavailable", msg));
            }
            continue;
        }
        let wal_now = state.borrow().now_ns();
        if let Some(ref w) = wal
            && w.append_tablet(
                done.tablet_id,
                done.epoch,
                done.lsn,
                done.wal_payload,
                wal_now,
            )
            .await
            .is_err()
        {
            {
                let mut st = state.borrow_mut();
                st.engine
                    .abort_staged_write(done.tablet_id, done.lsn, false);
                st.wake_staged_write_waiters();
            }
            if let Some(pending) = pending {
                let _ = pending.reply.try_send(AppResponse::error_json(
                    "503 Service Unavailable",
                    "wal_persist_failed",
                ));
            }
            continue;
        }
        let commit_res = {
            let mut st = state.borrow_mut();
            let commit_ns = st.now_ns();
            let res = st.engine.commit_staged_durable_s3(
                done.tablet_id,
                done.epoch,
                done.lsn,
                done.key,
                done.etag,
                commit_ns,
            );
            st.wake_staged_write_waiters();
            res
        };
        if let Some(pending) = pending {
            let final_resp = match commit_res {
                Ok(_) => pending.response,
                Err(err) => AppResponse::error_json("503 Service Unavailable", err),
            };
            let _ = pending.reply.try_send(final_resp);
        }
    }

    ActionExecResult { tablet_wal_ok }
}

enum GlommioConnStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<crate::tls::GlommioTlsStream>),
}

impl GlommioConnStream {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush().await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush().await,
        }
    }
}

#[cfg(feature = "quic")]
async fn quic_inbound_dispatch_loop<A: MetalApp>(
    inbound_rx: local_channel::LocalReceiver<InboundControl>,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
) {
    loop {
        let msg = future::or(
            async { inbound_rx.recv().await },
            async {
                let _ = stop_rx.recv().await;
                None
            },
        )
        .await;
        let Some(msg) = msg else {
            break;
        };
        let actions = {
            let mut st = state.borrow_mut();
            st.rx_packets = st.rx_packets.saturating_add(1);
            let now_ns = st.now_ns();
            match msg.channel {
                ControlChannel::Swim => st.engine.on_swim_udp(msg.from_addr, &msg.payload, now_ns),
                ControlChannel::Raft => st.engine.on_raft_udp(msg.from_addr, &msg.payload, now_ns),
                ControlChannel::Handoff => {
                    st.engine
                        .on_handoff_packet(msg.from_addr, &msg.payload, now_ns)
                }
                ControlChannel::Admin | ControlChannel::AppData => Vec::new(),
            }
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &sender, &s3_tx).await;
        }
    }
}

async fn udp_rx_loop<A: MetalApp>(
    rx_sock: Rc<UdpSocket>,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
    filter: PeerAddrFilter,
    is_swim: bool,
) {
    let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
    loop {
        let res = future::or(
            async { Some(rx_sock.recv_from(&mut buf).await) },
            async {
                let _ = stop_rx.recv().await;
                None
            },
        )
        .await;
        let Some(pkt) = res else {
            break;
        };
        let Ok((n, from)) = pkt else {
            continue;
        };
        if !filter.allows(from) {
            continue;
        }
        let actions = {
            let mut st = state.borrow_mut();
            st.rx_packets = st.rx_packets.saturating_add(1);
            let now_ns = st.now_ns();
            if !is_swim {
                st.engine.on_raft_udp(from, &buf[..n], now_ns)
            } else if n >= 5 && (buf[4] == 20 || buf[4] == 21) {
                st.engine.on_handoff_packet(from, &buf[..n], now_ns)
            } else {
                st.engine.on_swim_udp(from, &buf[..n], now_ns)
            }
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &sender, &s3_tx).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn mux_accept_loop<A: MetalApp + 'static>(
    listener: TcpListener,
    #[cfg(feature = "tls")] tls: Option<GlommioTlsConfig>,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
    filter: PeerAddrFilter,
    max_frame_bytes: usize,
    require_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    loop {
        let accepted = future::or(
            async { Some(listener.accept().await) },
            async {
                let _ = stop_rx.recv().await;
                None
            },
        )
        .await;
        let Some(res) = accepted else {
            break;
        };
        let Ok(stream) = res else {
            continue;
        };
        let peer = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0));
        if !filter.allows(peer) {
            drop(stream);
            continue;
        }
        let _ = stream.set_nodelay(true);
        let snd = Rc::clone(&sender);
        let st = Rc::clone(&state);
        let s3 = s3_tx.clone();
        let sh = Arc::clone(&shutdown);
        #[cfg(feature = "tls")]
        let tls_clone = tls.clone();
        glommio::spawn_local(Box::pin(async move {
            #[cfg(feature = "tls")]
            let conn = if let Some(tls_cfg) = tls_clone {
                let Ok(Ok(tls_stream)) = glommio::future::timeout(
                    MUX_DIAL_TIMEOUT,
                    crate::tls::GlommioTlsStream::accept(stream, Arc::clone(&tls_cfg.server_config)),
                )
                .await
                else {
                    return;
                };
                GlommioConnStream::Tls(Box::new(tls_stream))
            } else {
                GlommioConnStream::Plain(stream)
            };
            #[cfg(not(feature = "tls"))]
            let conn = GlommioConnStream::Plain(stream);

            mux_read_conn(
                conn,
                peer,
                snd,
                st,
                s3,
                max_frame_bytes,
                require_crc,
                sh,
            )
            .await;
        }))
        .detach();
    }
}

#[allow(clippy::too_many_arguments)]
async fn mux_read_conn<A: MetalApp>(
    mut stream: GlommioConnStream,
    peer: SocketAddr,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    max_frame_bytes: usize,
    require_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    let mut dec = MuxFrameDecoder::new(max_frame_bytes, require_crc);
    let mut tmp = vec![0u8; 8192];
    while !shutdown.load(Ordering::Acquire) {
        let Ok(n) = stream.read(&mut tmp).await else {
            break;
        };
        if n == 0 {
            break;
        }
        dec.push_bytes(&tmp[..n]);
        loop {
            match dec.try_decode() {
                Ok(Some(frame)) => {
                    let actions = {
                        let mut st = state.borrow_mut();
                        st.rx_packets = st.rx_packets.saturating_add(1);
                        let now_ns = st.now_ns();
                        match frame.channel {
                            ControlChannel::Swim => {
                                st.engine.on_swim_udp(peer, &frame.payload, now_ns)
                            }
                            ControlChannel::Raft => {
                                st.engine.on_raft_udp(peer, &frame.payload, now_ns)
                            }
                            ControlChannel::Handoff => {
                                st.engine.on_handoff_packet(peer, &frame.payload, now_ns)
                            }
                            ControlChannel::Admin | ControlChannel::AppData => Vec::new(),
                        }
                    };
                    if !actions.is_empty() {
                        execute_actions(actions, &state, &sender, &s3_tx).await;
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

async fn mux_peer_tx_loop(
    addr: SocketAddr,
    #[cfg(feature = "tls")] tls: Option<GlommioTlsConfig>,
    lane: Rc<LocalPeerMuxLane>,
    wake_rx: local_channel::LocalReceiver<()>,
    with_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    let mut conn: Option<GlommioConnStream> = None;
    while !shutdown.load(Ordering::Acquire) {
        let maybe_frame = lane.queue.borrow_mut().pop();
        let Some(frame) = maybe_frame else {
            let woken = future::or(
                async { wake_rx.recv().await.is_some() },
                async {
                    sleep(Duration::from_millis(50)).await;
                    !shutdown.load(Ordering::Acquire)
                },
            )
            .await;
            if !woken {
                break;
            }
            continue;
        };
        let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
        if let Some(ref mut s) = conn {
            if s.write_all(&wire).await.is_ok() && s.flush().await.is_ok() {
                continue;
            }
            conn = None;
        }
        if let Ok(Ok(tcp)) = glommio::future::timeout(MUX_DIAL_TIMEOUT, TcpStream::connect(addr)).await
        {
            let _ = tcp.set_nodelay(true);
            #[cfg(feature = "tls")]
            let maybe_stream = if let Some(ref tls_cfg) = tls {
                glommio::future::timeout(
                    MUX_DIAL_TIMEOUT,
                    crate::tls::GlommioTlsStream::connect(
                        tcp,
                        Arc::clone(&tls_cfg.client_config),
                        tls_cfg.server_name.clone(),
                    ),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .map(|s| GlommioConnStream::Tls(Box::new(s)))
            } else {
                Some(GlommioConnStream::Plain(tcp))
            };
            #[cfg(not(feature = "tls"))]
            let maybe_stream = Some(GlommioConnStream::Plain(tcp));

            if let Some(mut s) = maybe_stream
                && s.write_all(&wire).await.is_ok()
                && s.flush().await.is_ok()
            {
                conn = Some(s);
                continue;
            }
        }
        sleep(MUX_RECONNECT_BACKOFF).await;
    }
}

struct S3StoreAdapter<'a, S>(&'a S);

impl<S: ObjectStore> DiscoveryObjectStore for S3StoreAdapter<'_, S> {
    async fn put_overwrite(&self, key: &str, bytes: Vec<u8>) -> Result<(), DiscoveryStoreError> {
        self.0
            .put(key, bytes, PutCondition::Overwrite)
            .await
            .map(|_| ())
            .map_err(map_store_err)
    }

    async fn put_if_not_exists(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DiscoveryStoreError> {
        self.0
            .put(key, bytes, PutCondition::IfNotExists)
            .await
            .map(|_| ())
            .map_err(map_store_err)
    }

    async fn get_object(&self, key: &str) -> Result<DiscoveryObject, DiscoveryStoreError> {
        let got = self.0.get(key).await.map_err(map_store_err)?;
        Ok(DiscoveryObject {
            etag: got.etag,
            bytes: got.bytes,
        })
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, DiscoveryStoreError> {
        let objs = self.0.list_prefix(prefix).await.map_err(map_store_err)?;
        Ok(objs.into_iter().map(|o| o.key).collect())
    }

    async fn delete_object(&self, key: &str) -> Result<(), DiscoveryStoreError> {
        self.0.delete(key).await.map_err(map_store_err)
    }
}

fn map_store_err(err: ObjectStoreError) -> DiscoveryStoreError {
    match &err {
        ObjectStoreError::NotFound(m) => DiscoveryStoreError::NotFound(m.clone()),
        ObjectStoreError::PreconditionFailed { .. } => {
            DiscoveryStoreError::PreconditionFailed(err.to_string())
        }
        _ => DiscoveryStoreError::Other(err.to_string()),
    }
}

async fn glommio_s3_bootstrap_discovery(
    client: &S3Client<GlommioS3HttpClient, GlommioS3Clock>,
    orch: &S3DiscoveryOrchestrator,
    timeout: Duration,
    shutdown: &Arc<AtomicBool>,
) -> Result<(Vec<u32>, Vec<SeedPeer>), String> {
    let store = S3StoreAdapter(client);
    let deadline = Instant::now() + timeout;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(String::from("shutdown during Glommio S3 bootstrap discovery"));
        }
        match orch.bootstrap_step(&store, unix_now_secs()).await {
            BootstrapStepOutcome::JoinedExisting { voters, seeds }
            | BootstrapStepOutcome::WonLock { voters, seeds } => return Ok((voters, seeds)),
            BootstrapStepOutcome::RetryImmediate => continue,
            BootstrapStepOutcome::Pending { .. } => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out after {}ms waiting for S3 bootstrap_expect={} peers",
                timeout.as_millis(),
                orch.config().bootstrap_expect
            ));
        }
        sleep(orch.config().poll_interval.min(Duration::from_millis(150))).await;
    }
}

async fn s3_worker_loop<A: MetalApp>(
    client: S3Client<GlommioS3HttpClient, GlommioS3Clock>,
    rx: local_channel::LocalReceiver<S3Job>,
    stop_rx: local_channel::LocalReceiver<()>,
    state: Rc<RefCell<NodeState<A>>>,
    sender: Rc<ControlSender>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    discovery: Option<S3DiscoveryConfig>,
) {
    enum WorkerWake {
        Job(Option<S3Job>),
        Stop,
        DiscoveryTick,
    }

    let orch = discovery.map(S3DiscoveryOrchestrator::new);
    let mut next_disc_at = orch
        .as_ref()
        .map(|o| Instant::now() + o.config().poll_interval);

    loop {
        let wake = if let Some(deadline) = next_disc_at {
            let wait_for = deadline.saturating_duration_since(Instant::now());
            future::or(
                future::or(
                    async { WorkerWake::Job(rx.recv().await) },
                    async {
                        let _ = stop_rx.recv().await;
                        WorkerWake::Stop
                    },
                ),
                async {
                    sleep(wait_for).await;
                    WorkerWake::DiscoveryTick
                },
            )
            .await
        } else {
            future::or(
                async { WorkerWake::Job(rx.recv().await) },
                async {
                    let _ = stop_rx.recv().await;
                    WorkerWake::Stop
                },
            )
            .await
        };

        let job = match wake {
            WorkerWake::Stop => break,
            WorkerWake::Job(None) => break,
            WorkerWake::Job(Some(j)) => j,
            WorkerWake::DiscoveryTick => {
                if let Some(ref o) = orch {
                    next_disc_at = Some(Instant::now() + o.config().poll_interval);
                    let seeds = o
                        .refresh_seeds(&S3StoreAdapter(&client), unix_now_secs())
                        .await;
                    if !seeds.is_empty() {
                        let actions = {
                            let mut st = state.borrow_mut();
                            let now_ns = st.now_ns();
                            st.engine.ingest_discovered_seeds(&seeds, now_ns)
                        };
                        if !actions.is_empty() {
                            execute_actions(actions, &state, &sender, &s3_tx).await;
                        }
                    }
                }
                continue;
            }
        };

        let started = Instant::now();
        let actions = match job {
            S3Job::Put {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
            } => {
                let len = bytes.len() as u64;
                let res = client.put(&key, bytes, PutCondition::Overwrite).await;
                let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                let mut st = state.borrow_mut();
                let now_ns = st.now_ns();
                match res {
                    Ok(meta) => st.engine.on_s3_put_complete(
                        tablet_id,
                        key,
                        Some(meta.etag),
                        len,
                        latency_ms,
                        for_drain_epoch,
                        true,
                        None,
                        now_ns,
                    ),
                    Err(err) => st.engine.on_s3_put_complete(
                        tablet_id,
                        key,
                        None,
                        len,
                        latency_ms,
                        for_drain_epoch,
                        false,
                        Some(err.to_string()),
                        now_ns,
                    ),
                }
            }
            S3Job::GcSnapshots {
                prefix,
                confirmed_key,
                retain_count,
            } => {
                let _ = gc_obsolete_snapshots(
                    &S3StoreAdapter(&client),
                    &prefix,
                    &confirmed_key,
                    retain_count,
                )
                .await;
                Vec::new()
            }
            S3Job::Hydrate { tablet_id, prefix } => {
                let res = hydrate_latest_snapshot(&S3StoreAdapter(&client), &prefix).await;
                let latency_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                let mut st = state.borrow_mut();
                let now_ns = st.now_ns();
                match res {
                    Ok(Some((key, etag, data))) => st.engine.on_s3_hydrate_complete(
                        tablet_id,
                        Some(key),
                        Some(etag),
                        Some(data),
                        latency_ms,
                        true,
                        None,
                        now_ns,
                    ),
                    Ok(None) => st.engine.on_s3_hydrate_complete(
                        tablet_id,
                        None,
                        None,
                        None,
                        latency_ms,
                        true,
                        None,
                        now_ns,
                    ),
                    Err(err) => st.engine.on_s3_hydrate_complete(
                        tablet_id,
                        None,
                        None,
                        None,
                        latency_ms,
                        false,
                        Some(err.to_string()),
                        now_ns,
                    ),
                }
            }
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &sender, &s3_tx).await;
        }
    }

    // Best-effort clean deregistration from S3 discovery on graceful shutdown.
    if let Some(ref o) = orch {
        o.deregister_self(&S3StoreAdapter(&client)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn http_accept_loop<A: MetalApp + 'static>(
    listener: TcpListener,
    state: Rc<RefCell<NodeState<A>>>,
    sender: Rc<ControlSender>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
    allow_admin: bool,
    admin_only: bool,
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] app_tls: Option<GlommioTlsConfig>,
) {
    loop {
        let accepted = future::or(
            async { Some(listener.accept().await) },
            async {
                let _ = stop_rx.recv().await;
                None
            },
        )
        .await;
        let Some(res) = accepted else {
            break;
        };
        let Ok(stream) = res else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let st = Rc::clone(&state);
        let snd = Rc::clone(&sender);
        let s3 = s3_tx.clone();
        #[cfg(feature = "tls")]
        let tls_clone = app_tls.clone();
        glommio::spawn_local(Box::pin(async move {
            #[cfg(feature = "tls")]
            let conn = if let Some(ref tls_cfg) = tls_clone {
                let Ok(Ok(tls_stream)) = glommio::future::timeout(
                    timeout,
                    crate::tls::GlommioTlsStream::accept(stream, Arc::clone(&tls_cfg.server_config)),
                )
                .await
                else {
                    return;
                };
                GlommioConnStream::Tls(Box::new(tls_stream))
            } else {
                GlommioConnStream::Plain(stream)
            };
            #[cfg(not(feature = "tls"))]
            let conn = GlommioConnStream::Plain(stream);

            let _ = glommio::future::timeout(
                timeout,
                handle_http_conn(
                    conn,
                    st,
                    snd,
                    s3,
                    allow_admin,
                    admin_only,
                    timeout,
                    max_body,
                    #[cfg(feature = "tls")]
                    tls_clone,
                ),
            )
            .await;
        }))
        .detach();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_conn<A: MetalApp + 'static>(
    mut stream: GlommioConnStream,
    state: Rc<RefCell<NodeState<A>>>,
    sender: Rc<ControlSender>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    allow_admin: bool,
    admin_only: bool,
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] fwd_tls: Option<GlommioTlsConfig>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = vec![0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"header too large\n",
            )
            .await?;
            return Ok(());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let Ok(head) = parse_request_head(&buf[..hdr_end]) else {
        write_response(&mut stream, "400 Bad Request", "text/plain", b"bad request\n").await?;
        return Ok(());
    };
    let content_len = match parse_content_length(head.headers_raw) {
        Ok(Some(len)) if len <= max_body => len,
        Ok(Some(_)) => {
            write_response(
                &mut stream,
                "413 Payload Too Large",
                "text/plain",
                b"payload too large\n",
            )
            .await?;
            return Ok(());
        }
        Ok(None) => 0,
        Err(_) => {
            write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"invalid content-length\n",
            )
            .await?;
            return Ok(());
        }
    };

    let method = head.method.to_owned();
    let path = head.path.to_owned();
    let raw_path = head.raw_path.to_owned();
    let parsed_flags =
        AppRequest::from_http_parts(&method, &path, &raw_path, head.headers_raw, &[]);
    let forwarded = parsed_flags.forwarded;
    let no_forward = parsed_flags.no_forward;

    let mut body = buf.split_off(hdr_end + 4);
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > max_body {
            write_response(
                &mut stream,
                "413 Payload Too Large",
                "text/plain",
                b"payload too large\n",
            )
            .await?;
            return Ok(());
        }
    }
    body.truncate(content_len);

    if allow_admin {
        let admin_resp = {
            let st = state.borrow();
            let rt = st.runtime_info();
            st.engine.handle_admin_http(&path, &rt)
        };
        if let Some((status, ct, resp_body)) = admin_resp {
            write_response(&mut stream, status, ct, &resp_body).await?;
            return Ok(());
        }
        if admin_only {
            write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n").await?;
            return Ok(());
        }
    }

    {
        let mut st = state.borrow_mut();
        st.app_requests = st.app_requests.saturating_add(1);
    }
    let dispatch_deadline = Instant::now() + timeout;
    let busy_body = AppResponse::error_json("503 Service Unavailable", "tablet_busy").body;
    let (outcome, actions) = loop {
        let mut wait_rx = None;
        let (outcome, actions) = {
            let mut st = state.borrow_mut();
            let now_ns = st.now_ns();
            let req = AppRequest {
                method: &method,
                path: &path,
                raw_path: &raw_path,
                body: &body,
                forwarded,
                no_forward,
            };
            let NodeState { engine, app, .. } = &mut *st;
            let (out, acts) = engine.dispatch_http(app, &req, now_ns);
            if acts.is_empty()
                && matches!(
                    &out,
                    AppOutcome::Respond(r)
                        if r.status == "503 Service Unavailable" && r.body == busy_body
                )
                && Instant::now() < dispatch_deadline
            {
                let (tx, rx) = local_channel::new_bounded::<()>(1);
                st.staged_write_waiters.push(tx);
                wait_rx = Some(rx);
            }
            (out, acts)
        };
        let Some(rx) = wait_rx else {
            break (outcome, actions);
        };
        let Some(rem) = dispatch_deadline.checked_duration_since(Instant::now()) else {
            break (outcome, actions);
        };
        if glommio::future::timeout(rem, rx.recv()).await.is_err() {
            break (outcome, actions);
        }
    };
    match outcome {
        AppOutcome::DeferAsync(task) => {
            if !actions.is_empty() {
                execute_actions(actions, &state, &sender, &s3_tx).await;
            }
            let (handler, inflight) = {
                let st = state.borrow();
                (st.async_handler.clone(), Rc::clone(&st.async_inflight))
            };
            let async_result = match handler {
                Some(h) => {
                    let cur = inflight.get();
                    if cur >= MAX_CONCURRENT_ASYNC_APP_TASKS {
                        let resp = AppResponse::error_json(
                            "429 Too Many Requests",
                            "async_io_concurrency_limit",
                        );
                        write_http_response(&mut stream, &resp).await?;
                        return Ok(());
                    }
                    inflight.set(cur + 1);
                    let _guard = AsyncInflightGuard(inflight);
                    h(task.clone()).await
                }
                None => Err(String::from("async_io_handler_not_configured")),
            };

            let (post_outcome, post_actions) = loop {
                let mut wait_rx = None;
                let (out, acts) = {
                    let mut st = state.borrow_mut();
                    let now_ns = st.now_ns();
                    let NodeState { engine, app, .. } = &mut *st;
                    let (out, acts) = engine.dispatch_async_complete(
                        app,
                        &task,
                        async_result.clone(),
                        now_ns,
                    );
                    if acts.is_empty()
                        && matches!(
                            &out,
                            AppOutcome::Respond(r)
                                if r.status == "503 Service Unavailable" && r.body == busy_body
                        )
                        && Instant::now() < dispatch_deadline
                    {
                        let (tx, rx) = local_channel::new_bounded::<()>(1);
                        st.staged_write_waiters.push(tx);
                        wait_rx = Some(rx);
                    }
                    (out, acts)
                };
                let Some(rx) = wait_rx else {
                    break (out, acts);
                };
                let Some(rem) = dispatch_deadline.checked_duration_since(Instant::now()) else {
                    break (out, acts);
                };
                if glommio::future::timeout(rem, rx.recv()).await.is_err() {
                    break (out, acts);
                }
            };
            finish_http_outcome(
                post_outcome,
                post_actions,
                &mut stream,
                &state,
                &sender,
                &s3_tx,
                &method,
                &raw_path,
                &body,
                timeout,
                max_body,
                #[cfg(feature = "tls")]
                fwd_tls.as_ref(),
            )
            .await?;
        }
        other => {
            finish_http_outcome(
                other,
                actions,
                &mut stream,
                &state,
                &sender,
                &s3_tx,
                &method,
                &raw_path,
                &body,
                timeout,
                max_body,
                #[cfg(feature = "tls")]
                fwd_tls.as_ref(),
            )
            .await?;
        }
    }
    Ok(())
}

struct AsyncInflightGuard(Rc<Cell<usize>>);

impl Drop for AsyncInflightGuard {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_http_outcome<A: MetalApp + 'static>(
    outcome: AppOutcome,
    actions: Vec<ClusterAction>,
    stream: &mut GlommioConnStream,
    state: &Rc<RefCell<NodeState<A>>>,
    sender: &Rc<ControlSender>,
    s3_tx: &Option<Rc<LocalSender<S3Job>>>,
    method: &str,
    raw_path: &str,
    body: &[u8],
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] fwd_tls: Option<&GlommioTlsConfig>,
) -> io::Result<()> {
    match outcome {
        AppOutcome::Respond(resp) => {
            if !actions.is_empty() {
                execute_actions(actions, state, sender, s3_tx).await;
            }
            write_http_response(stream, &resp).await?;
        }
        AppOutcome::PersistThenRespond {
            tablet_id,
            epoch,
            lsn,
            response,
        } => {
            // Run WAL flush + staged commit/abort in an uncancellable local task
            // so HTTP timeout or client drop never leaks `staged_writes` or
            // diverges on-disk WAL from in-memory state.
            let (reply_tx, reply_rx) = local_channel::new_bounded::<AppResponse>(1);
            let st_bg = Rc::clone(state);
            let snd_bg = Rc::clone(sender);
            let s3_bg = s3_tx.clone();
            glommio::spawn_local(async move {
                let exec_res = if !actions.is_empty() {
                    execute_actions(actions, &st_bg, &snd_bg, &s3_bg).await
                } else {
                    ActionExecResult {
                        tablet_wal_ok: true,
                    }
                };
                let final_resp = {
                    let mut st = st_bg.borrow_mut();
                    let resp = if !exec_res.tablet_wal_ok {
                        st.engine.abort_staged_write(tablet_id, lsn, false);
                        AppResponse::error_json("503 Service Unavailable", "wal_persist_failed")
                    } else {
                        let commit_ns = st.now_ns();
                        match st
                            .engine
                            .commit_staged_write(tablet_id, epoch, lsn, commit_ns)
                        {
                            Ok(_) => response,
                            Err(err) => AppResponse::error_json("503 Service Unavailable", err),
                        }
                    };
                    st.wake_staged_write_waiters();
                    resp
                };
                let _ = reply_tx.try_send(final_resp);
            })
            .detach();
            let final_resp = match reply_rx.recv().await {
                Some(resp) => resp,
                None => AppResponse::error_json("503 Service Unavailable", "wal_task_cancelled"),
            };
            write_http_response(stream, &final_resp).await?;
        }
        AppOutcome::DeferDurableS3 {
            durable_write_id,
            tablet_id,
            lsn,
            response,
            ..
        } => {
            if s3_tx.is_none() {
                {
                    let mut st = state.borrow_mut();
                    st.engine.abort_staged_write(tablet_id, lsn, false);
                    st.wake_staged_write_waiters();
                }
                let resp = AppResponse::error_json("503 Service Unavailable", "s3_not_enabled");
                write_http_response(stream, &resp).await?;
                return Ok(());
            }
            let (tx, rx) = local_channel::new_bounded::<AppResponse>(1);
            state.borrow_mut().pending_durable_s3.insert(
                durable_write_id,
                PendingDurableReply {
                    reply: tx,
                    response,
                },
            );
            if !actions.is_empty() {
                execute_actions(actions, state, sender, s3_tx).await;
            }
            let final_resp = match glommio::future::timeout(timeout, rx.recv()).await {
                Ok(Some(r)) => r,
                _ => {
                    state
                        .borrow_mut()
                        .pending_durable_s3
                        .remove(&durable_write_id);
                    AppResponse::error_json("504 Gateway Timeout", "durable_s3_timeout")
                }
            };
            write_http_response(stream, &final_resp).await?;
        }
        AppOutcome::DeferAsync(_) => {
            let resp = AppResponse::error_json(
                "500 Internal Server Error",
                "nested_defer_async_not_supported",
            );
            write_http_response(stream, &resp).await?;
        }
        AppOutcome::Forward {
            owner_http_addr, ..
        } => {
            if !actions.is_empty() {
                execute_actions(actions, state, sender, s3_tx).await;
            }
            match forward_http_request(
                owner_http_addr,
                method,
                raw_path,
                body,
                timeout,
                max_body,
                #[cfg(feature = "tls")]
                fwd_tls,
            )
            .await
            {
                Ok((status, ct, resp_body)) => {
                    write_response(stream, status, &ct, &resp_body).await?;
                }
                Err(err) => {
                    let resp =
                        AppResponse::error_json("502 Bad Gateway", &format!("forward_failed: {err}"));
                    write_http_response(stream, &resp).await?;
                }
            }
        }
        AppOutcome::ForwardLocalCore { .. } => {
            let resp = AppResponse::service_unavailable("local shard forwarding not active");
            write_http_response(stream, &resp).await?;
        }
    }
    Ok(())
}

async fn forward_http_request(
    owner_addr: SocketAddr,
    method: &str,
    raw_path: &str,
    body: &[u8],
    timeout: Duration,
    max_body: usize,
    #[cfg(feature = "tls")] fwd_tls: Option<&GlommioTlsConfig>,
) -> Result<(&'static str, String, Vec<u8>), String> {
    #[cfg(feature = "tls")]
    let scheme = if fwd_tls.is_some() { "https" } else { "http" };
    #[cfg(not(feature = "tls"))]
    let scheme = "http";
    let head = encode_forwarded_request_head(scheme, owner_addr, method, raw_path, body.len())?;

    let tcp = glommio::future::timeout(timeout, TcpStream::connect(owner_addr))
        .await
        .map_err(|_| String::from("connect timeout"))?
        .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_nodelay(true);

    #[cfg(feature = "tls")]
    let mut stream = if let Some(tls_cfg) = fwd_tls {
        let tls = glommio::future::timeout(
            timeout,
            crate::tls::GlommioTlsStream::connect(
                tcp,
                Arc::clone(&tls_cfg.client_config),
                tls_cfg.server_name.clone(),
            ),
        )
        .await
        .map_err(|_| String::from("tls handshake timeout"))?
        .map_err(|e| format!("tls handshake: {e}"))?;
        GlommioConnStream::Tls(Box::new(tls))
    } else {
        GlommioConnStream::Plain(tcp)
    };
    #[cfg(not(feature = "tls"))]
    let mut stream = GlommioConnStream::Plain(tcp);

    stream
        .write_all(&head)
        .await
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut decoder = Http1ResponseDecoder::new(method, max_body);
    let mut tmp = vec![0u8; 4096];
    let wire = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break decoder.finish_eof().map_err(|e| format!("{e}"))?;
        }
        if decoder.feed(&tmp[..n]).map_err(|e| format!("{e}"))? {
            break decoder.into_response().map_err(|e| format!("{e}"))?;
        }
    };
    let ct = wire
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| String::from("application/octet-stream"));
    Ok((http_status_line(wire.status), ct, wire.body))
}

async fn write_response(
    stream: &mut GlommioConnStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(128 + body.len());
    encode_response(status, content_type, body, false, None, &mut wire);
    stream.write_all(&wire).await?;
    stream.flush().await
}

async fn write_http_response(
    stream: &mut GlommioConnStream,
    resp: &AppResponse,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(160 + resp.body.len());
    encode_response_with_headers(
        resp.status,
        resp.content_type,
        &resp.body,
        false,
        None,
        resp.headers.as_slice(),
        &mut wire,
    );
    stream.write_all(&wire).await?;
    stream.flush().await
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs())
}

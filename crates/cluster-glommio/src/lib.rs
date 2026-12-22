//! Linux `io_uring` Glommio multi-transport host driver for [`cluster_core`].
//!
//! Runs any pure `#![no_std]` [`cluster_core::PartitionedApp`] / [`MetalApp`] unchanged on a
//! thread-per-core Glommio `LocalExecutor` with **zero Tokio dependencies**,
//! supporting Ops-selected transports:
//! - [`GlommioTransportKind::Udp`]: split UDP sockets (IPv4 & IPv6)
//! - [`GlommioTransportKind::TcpMux`]: single-port TCP priority mux using
//!   [`MuxFrameDecoder`] + [`MuxOutboundQueue`] (zero UDP)
//!
//! Includes durable CRC32C `journal-core` WAL files, direct peer-to-peer
//! chunked tablet handoff (`DirectPeerStream`), optional `s3-core` S3
//! checkpoints/hydration, transparent IPv4/IPv6 HTTP/1.1 forwarding, and
//! fail-closed [`cluster_core::ClusterPolicy`] startup validation.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cluster_core::{
    AppOutcome, AppRequest, AppResponse, ClusterAction, ClusterBootConfig, ClusterEngine,
    ControlChannel, ControlEnvelope, MetalApp, MuxFrame, MuxFrameDecoder, MuxOutboundQueue,
    NodeRuntimeInfo, TransportCapabilities, encode_mux_frame,
};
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
    find_header_end, has_header_truthy, parse_content_length, parse_request_head,
};
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, RecoveryMode, encode_event_frame, encode_segment_header, scan_segment,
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

/// Ops-selectable Linux `io_uring` control-plane transport backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GlommioTransportKind {
    /// Split UDP sockets for SWIM/Handoff and Raft (IPv4 & IPv6).
    #[default]
    Udp,
    /// Single-port TCP priority mux (`MuxFrameDecoder` + `MuxOutboundQueue`, zero UDP).
    TcpMux,
}

impl GlommioTransportKind {
    /// Declared [`TransportCapabilities`] checked fail-closed against `ClusterPolicy`.
    #[must_use]
    pub const fn capabilities(self) -> TransportCapabilities {
        match self {
            Self::Udp => TransportCapabilities::udp("glommio-io-uring-udp"),
            Self::TcpMux => TransportCapabilities::tcp_mux("glommio-io-uring-tcp-mux"),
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

/// Pure-Rust HTTP/1.1 [`S3HttpClient`] over [`glommio::net::TcpStream`] + [`http1_core`].
#[derive(Clone, Copy, Debug, Default)]
pub struct GlommioS3HttpClient;

impl S3HttpClient for GlommioS3HttpClient {
    async fn send(&self, req: S3HttpRequest) -> Result<S3HttpResponse, ObjectStoreError> {
        let timeout = req.timeout;
        match glommio::future::timeout(timeout, send_s3_http_once(req)).await {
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

async fn send_s3_http_once(req: S3HttpRequest) -> Result<S3HttpResponse, ObjectStoreError> {
    let parsed = ParsedUrl::parse(&req.url).map_err(map_http1_error)?;
    if parsed.is_https {
        return Err(ObjectStoreError::InvalidConfig(String::from(
            "GlommioS3HttpClient supports plain http:// endpoints",
        )));
    }
    let head = encode_request_head(req.method.as_str(), &parsed, &req.headers, req.body.len())
        .map_err(map_http1_error)?;
    let mut tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
        .await
        .map_err(|e| ObjectStoreError::Io(format!("connect: {e}")))?;
    let _ = tcp.set_nodelay(true);
    tcp.write_all(&head)
        .await
        .map_err(|e| ObjectStoreError::Io(format!("write head: {e}")))?;
    if !req.body.is_empty() {
        tcp.write_all(&req.body)
            .await
            .map_err(|e| ObjectStoreError::Io(format!("write body: {e}")))?;
    }
    tcp.flush()
        .await
        .map_err(|e| ObjectStoreError::Io(format!("flush: {e}")))?;

    let mut decoder = Http1ResponseDecoder::new(req.method.as_str(), req.max_response_bytes)
        .with_max_header_bytes(s3_core::MAX_HTTP_HEADER_BYTES);
    let mut tmp = [0u8; 8192];
    loop {
        let n = tcp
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
#[derive(Clone, Debug)]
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
        }
    }

    /// Selects the control-plane transport (`Udp` or 1-port `TcpMux`).
    #[must_use]
    pub const fn with_transport(mut self, transport: GlommioTransportKind) -> Self {
        self.transport = transport;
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

#[derive(Debug)]
struct LocalWalStore {
    raft_file: File,
    tablet_file: File,
    raft_seq: u64,
    tablet_seq: u64,
    wal_frames: u64,
    wal_bytes: u64,
    last_fua_us: u64,
    max_fua_us: u64,
}

impl LocalWalStore {
    fn open(dir: &Path) -> io::Result<(Self, Option<Vec<u8>>)> {
        fs::create_dir_all(dir)?;
        let raft = open_or_recover_wal(&dir.join("raft.wal"))?;
        let tablet = open_or_recover_wal(&dir.join("tablet.wal"))?;
        Ok((
            Self {
                raft_file: raft.file,
                tablet_file: tablet.file,
                raft_seq: raft.max_seq,
                tablet_seq: tablet.max_seq,
                wal_frames: raft.frames.saturating_add(tablet.frames),
                wal_bytes: raft.bytes.saturating_add(tablet.bytes),
                last_fua_us: 0,
                max_fua_us: 0,
            },
            raft.last_payload,
        ))
    }

    fn append_raft(&mut self, bytes: &[u8], now_ns: u64) -> io::Result<()> {
        self.raft_seq = self.raft_seq.saturating_add(1);
        let mut frame = Vec::with_capacity(bytes.len() + 64);
        encode_event_frame(
            "raft",
            self.raft_seq,
            now_ns,
            bytes,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("raft wal encode: {e}")))?;
        let started = Instant::now();
        self.raft_file.write_all(&frame)?;
        self.raft_file.sync_data()?;
        self.record_sync(frame.len() as u64, started.elapsed());
        Ok(())
    }

    fn append_tablet(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> io::Result<()> {
        self.tablet_seq = self.tablet_seq.saturating_add(1);
        let pid = format!("t-{tablet_id}");
        let mut frame = Vec::with_capacity(payload.len() + 64);
        encode_event_frame(
            &pid,
            lsn.max(1),
            now_ns,
            payload,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("tablet wal encode: {e}")))?;
        let started = Instant::now();
        self.tablet_file.write_all(&frame)?;
        self.tablet_file.sync_data()?;
        self.record_sync(frame.len() as u64, started.elapsed());
        Ok(())
    }

    fn record_sync(&mut self, bytes: u64, elapsed: Duration) {
        let us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.wal_frames = self.wal_frames.saturating_add(1);
        self.wal_bytes = self.wal_bytes.saturating_add(bytes);
        self.last_fua_us = us;
        self.max_fua_us = self.max_fua_us.max(us);
    }

    fn inspect(&self) -> NvmeInspect {
        NvmeInspect {
            enabled: true,
            wal_frames: self.wal_frames,
            wal_bytes: self.wal_bytes,
            last_fua_us: self.last_fua_us,
            max_fua_us: self.max_fua_us,
        }
    }
}

struct RecoveredWalFile {
    file: File,
    max_seq: u64,
    last_payload: Option<Vec<u8>>,
    frames: u64,
    bytes: u64,
}

fn open_or_recover_wal(path: &Path) -> io::Result<RecoveredWalFile> {
    if path.exists() {
        let raw = fs::read(path)?;
        if raw.len() >= journal_core::WAL_SEGMENT_HEADER_LEN
            && let Ok(scan) = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail)
        {
            let frames = scan.frames.len() as u64;
            let valid_len = scan.valid_end_offset as u64;
            let mut max_seq = 0u64;
            let mut recovered = None;
            for f in &scan.frames {
                max_seq = max_seq.max(f.seq_nr);
                recovered = Some(f.payload.to_vec());
            }
            if scan.truncated_tail_bytes > 0 {
                let f = OpenOptions::new().write(true).open(path)?;
                f.set_len(valid_len)?;
                f.sync_data()?;
            }
            let file = OpenOptions::new().append(true).open(path)?;
            return Ok(RecoveredWalFile {
                file,
                max_seq,
                last_payload: recovered,
                frames,
                bytes: valid_len,
            });
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    let hdr = encode_segment_header();
    file.write_all(&hdr)?;
    file.sync_data()?;
    let file = OpenOptions::new().append(true).open(path)?;
    Ok(RecoveredWalFile {
        file,
        max_seq: 0,
        last_payload: None,
        frames: 0,
        bytes: hdr.len() as u64,
    })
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
        peers: RefCell<HashMap<SocketAddr, Rc<LocalPeerMuxLane>>>,
        priority_reserved_pct: u8,
        with_crc: bool,
        shutdown: Arc<AtomicBool>,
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
                        glommio::spawn_local(mux_peer_tx_loop(addr, lane_bg, wake_rx, crc, sh))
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
        }
    }
}

struct NodeState<A: MetalApp> {
    engine: ClusterEngine<A::Partition>,
    app: A,
    service_name: String,
    driver_label: String,
    wal: Option<LocalWalStore>,
    boot_instant: Instant,
    app_requests: u64,
    rx_packets: u64,
    tx_packets: u64,
}

impl<A: MetalApp> NodeState<A> {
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
                .map_or_else(NvmeInspect::default, LocalWalStore::inspect),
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
        .validate_transport(&caps, None)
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
    },
}

struct BoundGlommioResources {
    control: BoundControlListeners,
    app_listener: TcpListener,
    admin_listener: Option<TcpListener>,
    addrs: BoundNodeAddrs,
    wal: Option<LocalWalStore>,
    recovered_raft: Option<Vec<u8>>,
    s3_client: Option<S3Client<GlommioS3HttpClient, GlommioS3Clock>>,
}

async fn run_glommio_cluster_node_inner<A: MetalApp + 'static>(
    app: A,
    mut cfg: GlommioHostConfig,
    shutdown: Arc<AtomicBool>,
    ready_tx: Option<std_mpsc::SyncSender<io::Result<BoundNodeAddrs>>>,
) -> io::Result<()> {
    let caps = cfg.transport.capabilities();
    if let Err(v) = cfg.boot.policy.validate_transport(&caps, None) {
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

    let bind_result: io::Result<BoundGlommioResources> = (|| {
        let (control, swim_addr, raft_addr) = match cfg.transport {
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
                (BoundControlListeners::TcpMux { mux_listener }, bound, bound)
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

        let (wal, recovered_raft) = match &cfg.data_dir {
            Some(dir) => {
                let (w, rec) = LocalWalStore::open(dir)?;
                (Some(w), rec)
            }
            None => (None, None),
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
                S3Client::new(s3_cfg, GlommioS3HttpClient, GlommioS3Clock)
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
            wal,
            recovered_raft,
            s3_client,
        })
    })();

    let BoundGlommioResources {
        control,
        app_listener,
        admin_listener,
        addrs,
        wal,
        recovered_raft,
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

    let engine = ClusterEngine::<A::Partition>::new(
        cfg.boot.clone(),
        cfg.bind_ip,
        node_epoch,
        recovered_raft.as_deref(),
        0,
    );
    let state = Rc::new(RefCell::new(NodeState {
        engine,
        app,
        service_name,
        driver_label: String::from(caps.name),
        wal,
        boot_instant: Instant::now(),
        app_requests: 0,
        rx_packets: 0,
        tx_packets: 0,
    }));

    let mut stop_senders: Vec<LocalSender<()>> = Vec::new();
    let mut local_tasks = Vec::new();

    let (sender, udp_listeners, mux_listener_opt) = match control {
        BoundControlListeners::Udp {
            swim_sock,
            raft_sock,
        } => (
            Rc::new(ControlSender::Udp {
                swim_sock: Rc::clone(&swim_sock),
                raft_sock: Rc::clone(&raft_sock),
            }),
            Some((swim_sock, raft_sock)),
            None,
        ),
        BoundControlListeners::TcpMux { mux_listener } => (
            Rc::new(ControlSender::TcpMux {
                peers: RefCell::new(HashMap::new()),
                priority_reserved_pct: priority_pct,
                with_crc,
                shutdown: Arc::clone(&shutdown),
            }),
            None,
            Some(mux_listener),
        ),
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
        )));
        Some(tx)
    } else {
        None
    };

    // Control RX loops (either split UDP or 1-port TCP Mux).
    if let Some((swim_sock, raft_sock)) = udp_listeners {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(udp_rx_loop(
            swim_sock,
            Rc::clone(&sender),
            Rc::clone(&state),
            s3_tx.clone(),
            stop_rx,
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
            false,
        )));
    }
    if let Some(mux_listener) = mux_listener_opt {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(mux_accept_loop(
            mux_listener,
            Rc::clone(&sender),
            Rc::clone(&state),
            s3_tx.clone(),
            stop_rx,
            max_frame_bytes,
            with_crc,
            Arc::clone(&shutdown),
        )));
    }

    // App HTTP listener (+ shared admin when configured).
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
    Ok(())
}

async fn execute_actions<A: MetalApp>(
    actions: Vec<ClusterAction>,
    state: &Rc<RefCell<NodeState<A>>>,
    sender: &Rc<ControlSender>,
    s3_tx: &Option<Rc<LocalSender<S3Job>>>,
) {
    // Pass 1: persist WAL frames BEFORE emitting Raft/SWIM/Handoff envelopes.
    {
        let mut st = state.borrow_mut();
        let now_ns = st.now_ns();
        for act in &actions {
            match act {
                ClusterAction::PersistRaftState { bytes } => {
                    if let Some(w) = st.wal.as_mut() {
                        let _ = w.append_raft(bytes, now_ns);
                    }
                }
                ClusterAction::PersistTabletWal {
                    tablet_id,
                    lsn,
                    payload,
                } => {
                    if let Some(w) = st.wal.as_mut() {
                        let _ = w.append_tablet(*tablet_id, *lsn, payload, now_ns);
                    }
                }
                _ => {}
            }
        }
    }

    // Pass 2: transmit control envelopes and dispatch S3 jobs.
    for act in actions {
        match act.into_control_envelope() {
            Ok(env) => {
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
            Err(_) => {}
        }
    }
}

async fn udp_rx_loop<A: MetalApp>(
    rx_sock: Rc<UdpSocket>,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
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
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    stop_rx: local_channel::LocalReceiver<()>,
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
        let _ = stream.set_nodelay(true);
        let peer = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0));
        let snd = Rc::clone(&sender);
        let st = Rc::clone(&state);
        let s3 = s3_tx.clone();
        let sh = Arc::clone(&shutdown);
        glommio::spawn_local(mux_read_conn(
            stream,
            peer,
            snd,
            st,
            s3,
            max_frame_bytes,
            require_crc,
            sh,
        ))
        .detach();
    }
}

#[allow(clippy::too_many_arguments)]
async fn mux_read_conn<A: MetalApp>(
    mut stream: TcpStream,
    peer: SocketAddr,
    sender: Rc<ControlSender>,
    state: Rc<RefCell<NodeState<A>>>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    max_frame_bytes: usize,
    require_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    let mut dec = MuxFrameDecoder::new(max_frame_bytes, require_crc);
    let mut tmp = [0u8; 8192];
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
    lane: Rc<LocalPeerMuxLane>,
    wake_rx: local_channel::LocalReceiver<()>,
    with_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    let mut conn: Option<TcpStream> = None;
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
        if let Ok(Ok(mut tcp)) = glommio::future::timeout(MUX_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = tcp.set_nodelay(true);
            if tcp.write_all(&wire).await.is_ok() && tcp.flush().await.is_ok() {
                conn = Some(tcp);
                continue;
            }
        }
        sleep(MUX_RECONNECT_BACKOFF).await;
    }
}

async fn s3_worker_loop<A: MetalApp>(
    client: S3Client<GlommioS3HttpClient, GlommioS3Clock>,
    rx: local_channel::LocalReceiver<S3Job>,
    stop_rx: local_channel::LocalReceiver<()>,
    state: Rc<RefCell<NodeState<A>>>,
    sender: Rc<ControlSender>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
) {
    loop {
        let job = future::or(
            async { rx.recv().await },
            async {
                let _ = stop_rx.recv().await;
                None
            },
        )
        .await;
        let Some(job) = job else {
            break;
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
            S3Job::Hydrate { tablet_id, prefix } => {
                let res = hydrate_latest(&client, &prefix).await;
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
                        Some(err),
                        now_ns,
                    ),
                }
            }
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &sender, &s3_tx).await;
        }
    }
}

async fn hydrate_latest(
    client: &S3Client<GlommioS3HttpClient, GlommioS3Clock>,
    prefix: &str,
) -> Result<Option<(String, String, Vec<u8>)>, String> {
    let objs = client.list_prefix(prefix).await.map_err(|e| e.to_string())?;
    let Some(latest) = objs.into_iter().max_by(|a, b| a.key.cmp(&b.key)) else {
        return Ok(None);
    };
    let out = client.get(&latest.key).await.map_err(|e| e.to_string())?;
    Ok(Some((latest.key, out.etag, out.bytes)))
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
        glommio::spawn_local(async move {
            let _ = glommio::future::timeout(
                timeout,
                handle_http_conn(stream, st, snd, s3, allow_admin, admin_only, timeout, max_body),
            )
            .await;
        })
        .detach();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_conn<A: MetalApp>(
    mut stream: TcpStream,
    state: Rc<RefCell<NodeState<A>>>,
    sender: Rc<ControlSender>,
    s3_tx: Option<Rc<LocalSender<S3Job>>>,
    allow_admin: bool,
    admin_only: bool,
    timeout: Duration,
    max_body: usize,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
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
    let forwarded = has_header_truthy(head.headers_raw, "x-glommio-forwarded");
    let no_forward = has_header_truthy(head.headers_raw, "x-glommio-no-forward")
        || raw_path.split_once('?').is_some_and(|(_, qs)| {
            qs.split('&')
                .any(|p| p == "no_forward=1" || p == "no_forward=true")
        });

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

    let (outcome, actions) = {
        let mut st = state.borrow_mut();
        st.app_requests = st.app_requests.saturating_add(1);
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
        engine.dispatch_http(app, &req, now_ns)
    };
    if !actions.is_empty() {
        execute_actions(actions, &state, &sender, &s3_tx).await;
    }

    match outcome {
        AppOutcome::Respond(resp) => {
            write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
        }
        AppOutcome::Forward {
            owner_http_addr, ..
        } => {
            match forward_http_request(owner_http_addr, &method, &raw_path, &body, timeout, max_body)
                .await
            {
                Ok((status, ct, resp_body)) => {
                    write_response(&mut stream, status, &ct, &resp_body).await?;
                }
                Err(err) => {
                    let resp =
                        AppResponse::error_json("502 Bad Gateway", &format!("forward_failed: {err}"));
                    write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
                }
            }
        }
        AppOutcome::ForwardLocalCore { .. } => {
            let resp = AppResponse::service_unavailable("local shard forwarding not active");
            write_response(&mut stream, resp.status, resp.content_type, &resp.body).await?;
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
) -> Result<(&'static str, String, Vec<u8>), String> {
    let url = format!("http://{owner_addr}{raw_path}");
    let parsed = ParsedUrl::parse(&url).map_err(|e| format!("{e}"))?;
    let headers = vec![(String::from("x-glommio-forwarded"), String::from("1"))];
    let head = encode_request_head(method, &parsed, &headers, body.len())
        .map_err(|e| format!("{e}"))?;

    let mut tcp = glommio::future::timeout(timeout, TcpStream::connect(owner_addr))
        .await
        .map_err(|_| String::from("connect timeout"))?
        .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    tcp.write_all(&head)
        .await
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        tcp.write_all(body)
            .await
            .map_err(|e| format!("write body: {e}"))?;
    }
    tcp.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut decoder = Http1ResponseDecoder::new(method, max_body);
    let mut tmp = [0u8; 4096];
    let wire = loop {
        let n = tcp.read(&mut tmp).await.map_err(|e| format!("read: {e}"))?;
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
    Ok((status_line(wire.status), ct, wire.body))
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(128 + body.len());
    encode_response(status, content_type, body, false, None, &mut wire);
    stream.write_all(&wire).await?;
    stream.flush().await
}

fn status_line(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        201 => "201 Created",
        204 => "204 No Content",
        400 => "400 Bad Request",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        413 => "413 Payload Too Large",
        500 => "500 Internal Server Error",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        _ => "200 OK",
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs())
}

//! Linux `io_uring` Glommio host driver for [`glommio_metal_cluster_core`].
//!
//! Runs any pure `#![no_std]` [`MetalApp`] (such as `KvApp` or `TickerApp`)
//! unchanged on a thread-per-core Glommio `LocalExecutor` with **zero Tokio
//! dependencies**, using `glommio::net::{UdpSocket, TcpListener, TcpStream}`,
//! `http1-core`, durable CRC32C `journal-core` WAL files, and `s3-core` S3
//! checkpoints / cold-node hydration.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

use std::{
    cell::RefCell,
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
use glommio_metal_cluster_core::{
    AppOutcome, AppRequest, AppResponse, ClusterAction, ClusterBootConfig, ClusterEngine,
    MetalApp, NodeRuntimeInfo,
};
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
    /// Cluster topology, ports, seeds, admin, and S3 configuration.
    pub boot: ClusterBootConfig,
    /// Local bind IP address (IPv4 or IPv6, for example `127.0.0.1` or `::1`).
    pub bind_ip: IpAddr,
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
    /// Creates a [`GlommioHostConfig`] with default tick, ring depth, and HTTP limits.
    #[must_use]
    pub fn new(boot: ClusterBootConfig, bind_ip: IpAddr) -> Self {
        Self {
            boot,
            bind_ip,
            data_dir: None,
            node_epoch: None,
            tick_interval: DEFAULT_TICK_INTERVAL,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            max_http_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            ring_depth: 64,
        }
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
    /// Bound SWIM gossip UDP address.
    pub swim_addr: SocketAddr,
    /// Bound Raft consensus UDP address.
    pub raft_addr: SocketAddr,
    /// Bound application HTTP TCP address.
    pub app_addr: SocketAddr,
    /// Bound admin HTTP TCP address (`Some` for dedicated or shared mode).
    pub admin_addr: Option<SocketAddr>,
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

    /// Bound SWIM gossip UDP address.
    #[must_use]
    pub const fn swim_addr(&self) -> SocketAddr {
        self.addrs.swim_addr
    }

    /// Bound Raft consensus UDP address.
    #[must_use]
    pub const fn raft_addr(&self) -> SocketAddr {
        self.addrs.raft_addr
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

    fn append_tablet(&mut self, tablet_id: u32, lsn: u64, payload: &[u8], now_ns: u64) -> io::Result<()> {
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

struct NodeState<A: MetalApp> {
    engine: ClusterEngine<A::Partition>,
    app: A,
    service_name: String,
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
            nic_driver: String::from("glommio-io-uring"),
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
/// as a cluster node and waits until all UDP and TCP sockets are bound.
pub fn spawn_glommio_cluster_node<A, F>(
    app_factory: F,
    cfg: GlommioHostConfig,
) -> io::Result<GlommioClusterNodeHandle>
where
    A: MetalApp + 'static,
    F: FnOnce() -> A + Send + 'static,
{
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

struct BoundGlommioResources {
    swim_sock: Rc<UdpSocket>,
    raft_sock: Rc<UdpSocket>,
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
    let bind_result: io::Result<BoundGlommioResources> = (|| {
        let swim_sock = Rc::new(
            UdpSocket::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.swim_port))
                .map_err(|e| io::Error::other(format!("bind swim udp: {e}")))?,
        );
        let raft_sock = Rc::new(
            UdpSocket::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.raft_port))
                .map_err(|e| io::Error::other(format!("bind raft udp: {e}")))?,
        );
        let app_listener = TcpListener::bind(SocketAddr::new(cfg.bind_ip, cfg.boot.app_port))
            .map_err(|e| io::Error::other(format!("bind app tcp: {e}")))?;

        let swim_addr = swim_sock
            .local_addr()
            .map_err(|e| io::Error::other(format!("swim local_addr: {e}")))?;
        let raft_addr = raft_sock
            .local_addr()
            .map_err(|e| io::Error::other(format!("raft local_addr: {e}")))?;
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
        };
        Ok(BoundGlommioResources {
            swim_sock,
            raft_sock,
            app_listener,
            admin_listener,
            addrs,
            wal,
            recovered_raft,
            s3_client,
        })
    })();

    let BoundGlommioResources {
        swim_sock,
        raft_sock,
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
        wal,
        boot_instant: Instant::now(),
        app_requests: 0,
        rx_packets: 0,
        tx_packets: 0,
    }));

    let mut stop_senders: Vec<LocalSender<()>> = Vec::new();
    let mut local_tasks = Vec::new();

    // Optional S3 worker on the same thread-per-core LocalExecutor.
    let s3_tx: Option<Rc<LocalSender<S3Job>>> = if let Some(client) = s3_client {
        let (tx, rx) = local_channel::new_unbounded::<S3Job>();
        let tx = Rc::new(tx);
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        let st = Rc::clone(&state);
        let sw = Rc::clone(&swim_sock);
        let rf = Rc::clone(&raft_sock);
        let s3_tx_clone = Rc::clone(&tx);
        local_tasks.push(glommio::spawn_local(s3_worker_loop(
            client,
            rx,
            stop_rx,
            st,
            sw,
            rf,
            Some(s3_tx_clone),
        )));
        Some(tx)
    } else {
        None
    };

    // SWIM UDP RX task.
    {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(udp_rx_loop(
            Rc::clone(&swim_sock),
            Rc::clone(&swim_sock),
            Rc::clone(&raft_sock),
            Rc::clone(&state),
            s3_tx.clone(),
            stop_rx,
            true,
        )));
    }

    // Raft UDP RX task.
    {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(udp_rx_loop(
            Rc::clone(&raft_sock),
            Rc::clone(&swim_sock),
            Rc::clone(&raft_sock),
            Rc::clone(&state),
            s3_tx.clone(),
            stop_rx,
            false,
        )));
    }

    // App HTTP listener (+ shared admin when configured).
    {
        let (stop_tx, stop_rx) = local_channel::new_unbounded::<()>();
        stop_senders.push(stop_tx);
        local_tasks.push(glommio::spawn_local(http_accept_loop(
            app_listener,
            Rc::clone(&state),
            Rc::clone(&swim_sock),
            Rc::clone(&raft_sock),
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
            Rc::clone(&swim_sock),
            Rc::clone(&raft_sock),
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
            execute_actions(actions, &state, &swim_sock, &raft_sock, &s3_tx).await;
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
    swim_sock: &Rc<UdpSocket>,
    raft_sock: &Rc<UdpSocket>,
    s3_tx: &Option<Rc<LocalSender<S3Job>>>,
) {
    // Persist WAL frames BEFORE emitting Raft/SWIM UDP packets.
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

    for act in actions {
        match act {
            ClusterAction::SendSwimUdp { to, payload } => {
                if swim_sock.send_to(&payload, to).await.is_ok() {
                    let mut st = state.borrow_mut();
                    st.tx_packets = st.tx_packets.saturating_add(1);
                }
            }
            ClusterAction::SendRaftUdp { to, payload } => {
                if raft_sock.send_to(&payload, to).await.is_ok() {
                    let mut st = state.borrow_mut();
                    st.tx_packets = st.tx_packets.saturating_add(1);
                }
            }
            ClusterAction::S3PutTabletSnapshot {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
                ..
            } => {
                if let Some(tx) = s3_tx {
                    let _ = tx.try_send(S3Job::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    });
                }
            }
            ClusterAction::S3HydrateTablet {
                tablet_id, prefix, ..
            } => {
                if let Some(tx) = s3_tx {
                    let _ = tx.try_send(S3Job::Hydrate { tablet_id, prefix });
                }
            }
            ClusterAction::PersistRaftState { .. }
            | ClusterAction::PersistTabletWal { .. }
            | ClusterAction::RequestShardSnapshot { .. }
            | ClusterAction::InstallShardSnapshot { .. }
            | ClusterAction::MarkShardCheckpointed { .. }
            | ClusterAction::DropShardTablet { .. } => {}
        }
    }
}

async fn udp_rx_loop<A: MetalApp>(
    rx_sock: Rc<UdpSocket>,
    swim_sock: Rc<UdpSocket>,
    raft_sock: Rc<UdpSocket>,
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
            if is_swim {
                st.engine.on_swim_udp(from, &buf[..n], now_ns)
            } else {
                st.engine.on_raft_udp(from, &buf[..n], now_ns)
            }
        };
        if !actions.is_empty() {
            execute_actions(actions, &state, &swim_sock, &raft_sock, &s3_tx).await;
        }
    }
}

async fn s3_worker_loop<A: MetalApp>(
    client: S3Client<GlommioS3HttpClient, GlommioS3Clock>,
    rx: local_channel::LocalReceiver<S3Job>,
    stop_rx: local_channel::LocalReceiver<()>,
    state: Rc<RefCell<NodeState<A>>>,
    swim_sock: Rc<UdpSocket>,
    raft_sock: Rc<UdpSocket>,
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
                        Some(&data),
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
            execute_actions(actions, &state, &swim_sock, &raft_sock, &s3_tx).await;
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
    swim_sock: Rc<UdpSocket>,
    raft_sock: Rc<UdpSocket>,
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
        let sw = Rc::clone(&swim_sock);
        let rf = Rc::clone(&raft_sock);
        let s3 = s3_tx.clone();
        glommio::spawn_local(async move {
            let _ = glommio::future::timeout(
                timeout,
                handle_http_conn(stream, st, sw, rf, s3, allow_admin, admin_only, timeout, max_body),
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
    swim_sock: Rc<UdpSocket>,
    raft_sock: Rc<UdpSocket>,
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
            write_response(&mut stream, "431 Request Header Fields Too Large", "text/plain", b"header too large\n").await?;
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
            write_response(&mut stream, "413 Payload Too Large", "text/plain", b"payload too large\n").await?;
            return Ok(());
        }
        Ok(None) => 0,
        Err(_) => {
            write_response(&mut stream, "400 Bad Request", "text/plain", b"invalid content-length\n").await?;
            return Ok(());
        }
    };

    let method = head.method.to_owned();
    let path = head.path.to_owned();
    let raw_path = head.raw_path.to_owned();
    let forwarded = has_header_truthy(head.headers_raw, "x-glommio-forwarded");
    let no_forward = has_header_truthy(head.headers_raw, "x-glommio-no-forward")
        || raw_path
            .split_once('?')
            .is_some_and(|(_, qs)| qs.split('&').any(|p| p == "no_forward=1" || p == "no_forward=true"));

    let mut body = buf.split_off(hdr_end + 4);
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > max_body {
            write_response(&mut stream, "413 Payload Too Large", "text/plain", b"payload too large\n").await?;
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
        execute_actions(actions, &state, &swim_sock, &raft_sock, &s3_tx).await;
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

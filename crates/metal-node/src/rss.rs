//! Lock-free cross-core RSS telemetry, pre-rendered Admin HTTP snapshot cache,
//! intra-node / cross-node HTTP forwarding messages, and cancel-safe combined
//! NIC + cross-core channel idle wait (`wait_net_or_channels`).

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::Poll,
    time::Duration,
};

use cluster_core::{
    AppResponse, ClusterBootConfig, DeferredAppTask, ShardTopologySnapshot, TabletWalRecord,
};
use glommio_cluster_inspect::{AdminConfig, AdminMode, AdminRoute, PROMETHEUS_CONTENT_TYPE};
use glommio_metal_net::{
    ConnTimeoutConfig, HttpDeferredToken, HttpResponder, HttpServerConfig, MetalHttpWsServer,
    MetalNetStack, smoltcp::iface::SocketSet,
};
use glommio_metal_runtime::MetalReceiver;

/// Default connection timeout profile shared across Core 0 and AP HTTP/admin servers.
pub(crate) const DEFAULT_HTTP_TIMEOUTS: ConnTimeoutConfig = ConnTimeoutConfig {
    tls_handshake_ms: 3_000,
    http_header_ms: 2_500,
    write_stall_ms: 5_000,
    ws_idle_ms: 30_000,
};

/// Constructs the paired application HTTP(/TLS) server and optional dedicated-port
/// Admin server on `sockets`, unifying Core 0 and AP shard server setup across
/// clustered `MetalApp` and standalone `MetalAsyncService` runners.
pub(crate) fn build_http_and_admin_servers(
    sockets: &mut SocketSet<'static>,
    app_port: u16,
    max_req_bytes: usize,
    app_tls: AppTlsServerCfg,
    admin: &AdminConfig,
) -> (MetalHttpWsServer, Option<MetalHttpWsServer>) {
    let (tls_server_cfg, tls_port, tls_slots) = match app_tls {
        Some((sc, port)) => (Some(sc), port, 8usize),
        None => (None, 0u16, 0usize),
    };
    let app_server = MetalHttpWsServer::new(
        sockets,
        tls_server_cfg,
        HttpServerConfig {
            http_port: app_port,
            tls_port,
            http_slots: 16,
            tls_slots,
            tcp_rx_buf_bytes: 32_768,
            tcp_tx_buf_bytes: 65_536,
            max_req_bytes,
            timeouts: DEFAULT_HTTP_TIMEOUTS,
            ..HttpServerConfig::default()
        },
    );
    let admin_server = match admin.mode {
        AdminMode::DedicatedPort { port } => Some(MetalHttpWsServer::new(
            sockets,
            None,
            HttpServerConfig {
                http_port: port,
                tls_port: 0,
                http_slots: 8,
                tls_slots: 0,
                tcp_rx_buf_bytes: 16_384,
                tcp_tx_buf_bytes: 65_536,
                max_req_bytes: 8_192,
                timeouts: DEFAULT_HTTP_TIMEOUTS,
                ..HttpServerConfig::default()
            },
        )),
        AdminMode::SharedPort | AdminMode::Disabled => None,
    };
    (app_server, admin_server)
}

/// Serves a cached `/_glommio/{cluster,metrics,health}` response directly from `cached`.
pub(crate) fn respond_cached_admin(
    route: AdminRoute,
    cached: &AdminResponses,
    responder: &mut HttpResponder<'_>,
    keep_alive: bool,
) {
    match route {
        AdminRoute::Cluster => {
            responder.respond("200 OK", "application/json", &cached.cluster_json, keep_alive);
        }
        AdminRoute::Metrics => {
            responder.respond("200 OK", PROMETHEUS_CONTENT_TYPE, &cached.metrics_text, keep_alive);
        }
        AdminRoute::Health => {
            responder.respond("200 OK", "application/json", &cached.health_json, keep_alive);
        }
    }
}

/// Pre-rendered read-only Admin HTTP responses published by Core 0 so every
/// RSS AP core (`1..Q-1`) can serve `:9644/_glommio/*` locally with zero
/// cross-core round trips.
#[derive(Clone, Debug, Default)]
pub(crate) struct AdminResponses {
    pub(crate) cluster_json: Vec<u8>,
    pub(crate) metrics_text: Vec<u8>,
    pub(crate) health_json: Vec<u8>,
}

/// Tiny spin-protected `Arc<AdminResponses>` slot whose critical section only
/// clones or swaps an `Arc` pointer (never allocating or dropping inside the
/// lock).
pub(crate) struct SharedAdminCache {
    lock: AtomicBool,
    slot: UnsafeCell<Arc<AdminResponses>>,
}

// SAFETY: Access to `slot` is serialized strictly by the `Acquire`/`Release`
// spinlock `lock`, and `Arc<AdminResponses>` is `Send + Sync`.
unsafe impl Sync for SharedAdminCache {}
// SAFETY: `Arc<AdminResponses>` is `Send`.
unsafe impl Send for SharedAdminCache {}

impl SharedAdminCache {
    pub(crate) fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            slot: UnsafeCell::new(Arc::new(AdminResponses::default())),
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    pub(crate) fn load(&self) -> Arc<AdminResponses> {
        self.acquire();
        // SAFETY: Exclusive access held via `self.lock`.
        let out = Arc::clone(unsafe { &*self.slot.get() });
        self.lock.store(false, Ordering::Release);
        out
    }

    #[inline]
    pub(crate) fn store(&self, next: Arc<AdminResponses>) {
        self.acquire();
        // SAFETY: Exclusive access held via `self.lock`.
        let prev = core::mem::replace(unsafe { &mut *self.slot.get() }, next);
        self.lock.store(false, Ordering::Release);
        drop(prev);
    }
}

/// Per-core atomic RSS and NVMe WAL counters published by every shard (`0..Q`)
/// and aggregated by Core 0 into `NodeRuntimeInfo` and serial diagnostics.
#[derive(Debug, Default)]
pub(crate) struct RssCoreStats {
    pub(crate) rx_packets: AtomicU64,
    pub(crate) tx_packets: AtomicU64,
    pub(crate) tx_drops: AtomicU64,
    pub(crate) app_requests: AtomicU64,
    pub(crate) forwarded_local: AtomicU64,
    pub(crate) forwarded_remote: AtomicU64,
    pub(crate) wal_frames: AtomicU64,
    pub(crate) wal_bytes: AtomicU64,
    pub(crate) last_fua_us: AtomicU64,
    pub(crate) max_fua_us: AtomicU64,
}

impl RssCoreStats {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish(
        &self,
        rx_packets: u64,
        tx_packets: u64,
        tx_drops: u64,
        app_requests: u64,
        forwarded_local: u64,
        forwarded_remote: u64,
        wal_frames: u64,
        wal_bytes: u64,
        last_fua_us: u64,
        max_fua_us: u64,
    ) {
        self.rx_packets.store(rx_packets, Ordering::Relaxed);
        self.tx_packets.store(tx_packets, Ordering::Relaxed);
        self.tx_drops.store(tx_drops, Ordering::Relaxed);
        self.app_requests.store(app_requests, Ordering::Relaxed);
        self.forwarded_local.store(forwarded_local, Ordering::Relaxed);
        self.forwarded_remote
            .store(forwarded_remote, Ordering::Relaxed);
        self.wal_frames.store(wal_frames, Ordering::Relaxed);
        self.wal_bytes.store(wal_bytes, Ordering::Relaxed);
        self.last_fua_us.store(last_fua_us, Ordering::Relaxed);
        self.max_fua_us.store(max_fua_us, Ordering::Relaxed);
    }
}

/// Optional shared TLS 1.3 server config and listening port for encrypted VPC forwarding.
pub(crate) type AppTlsServerCfg = Option<(Arc<glommio_metal_net::rustls::ServerConfig>, u16)>;

/// Control and intra-node data-plane message delivered to any RSS shard
/// (`0..Q-1`) over its lock-free `MetalSender<ShardMsg>` channel.
pub(crate) enum ShardMsg {
    /// Initial cluster configuration and topology sent once from Core 0 to AP
    /// cores (`1..Q-1`) immediately after DHCPv4 + IMDSv2 complete.
    Init {
        cfg: Box<ClusterBootConfig>,
        initial_topo: Arc<ShardTopologySnapshot>,
        app_tls: AppTlsServerCfg,
        recovered_wal: Vec<TabletWalRecord>,
    },
    /// Newer Raft-committed topology, leadership, or hydration snapshot.
    UpdateTopology(Arc<ShardTopologySnapshot>),
    /// Intra-node HTTP request handed off from sibling core `reply_core` to
    /// the core owning this key's virtual tablet.
    HttpForward {
        reply_core: usize,
        token: HttpDeferredToken,
        method: String,
        path: String,
        raw_path: String,
        body: Vec<u8>,
        forwarded: bool,
        no_forward: bool,
    },
    /// Request a CRC32C tablet snapshot for periodic S3 checkpointing or Phase 1 drain.
    RequestSnapshot {
        tablet_id: u32,
        epoch: u64,
        for_drain_epoch: Option<u64>,
    },
    /// Install an S3-hydrated snapshot (or mark active if none existed in S3).
    InstallSnapshot {
        tablet_id: u32,
        raw_snapshot: Option<Vec<u8>>,
        s3_key: Option<String>,
        s3_etag: Option<String>,
    },
    /// Mark `tablet_id` checkpointed through `lsn`.
    MarkCheckpointed {
        tablet_id: u32,
        lsn: u64,
        s3_key: Option<String>,
        s3_etag: Option<String>,
    },
    /// Drop local state for `tablet_id` after migration commits off-node.
    DropTablet {
        tablet_id: u32,
    },
    /// Completion of a Core-0 fallback WAL write requested by an AP core
    /// running over a single-queue block device.
    FallbackWalComplete {
        reply_core: usize,
        token: HttpDeferredToken,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        ok: bool,
        response: AppResponse,
    },
    /// Completion of a synchronous `?durable=s3` write-through PUT executed by
    /// Core 0's S3 worker for a tablet owned by this AP core.
    DurableS3Complete {
        durable_write_id: u64,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        key: String,
        etag: Option<String>,
        ok: bool,
        error: Option<String>,
        fallback_wal_ok: Option<bool>,
    },
    /// Completion of an off-control-loop [`cluster_core::AppOutcome::DeferAsync`]
    /// task executed by Core 0's async app worker, delivered back to the core
    /// owning `task.tablet_id` so `dispatch_async_complete` runs on its owner.
    AsyncAppComplete {
        reply_core: usize,
        token: HttpDeferredToken,
        task: DeferredAppTask,
        result: Result<Vec<u8>, String>,
    },
    /// Graceful shutdown signal from Core 0.
    Stop,
}

/// Command sent from AP RSS workers (`1..Q-1`) back to Core 0's control plane.
pub(crate) enum Core0Cmd {
    /// Coalesced tablet durability & key-count metadata update.
    TabletMeta {
        tablet_id: u32,
        lsn: u64,
        dirty: bool,
        item_count: u64,
    },
    /// Completed CRC32C tablet snapshot ready for Core 0's S3 PUT worker.
    SnapshotReady {
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        bytes: Vec<u8>,
        for_drain_epoch: Option<u64>,
    },
    /// Request immediate S3 checkpoint of all dirty tablets across all cores.
    TriggerCheckpoints,
    /// Cross-node VPC HTTP forward requested by an AP core (executed safely on
    /// Core 0's `forward_worker_task` where outbound replies are RSS-steered).
    RemoteForward {
        reply_core: usize,
        token: HttpDeferredToken,
        owner_addr: SocketAddr,
        method: String,
        raw_path: String,
        body: Vec<u8>,
    },
    /// Durable tablet WAL write forwarded to Core 0 when the VM exposes only a
    /// single-queue block device (e.g. VirtIO-Blk instead of multi-queue NVMe),
    /// returning `ShardMsg::FallbackWalComplete` BEFORE the HTTP reply is sent.
    FallbackWalWrite {
        reply_core: usize,
        owner_core: usize,
        token: HttpDeferredToken,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: Vec<u8>,
        response: AppResponse,
    },
    /// Synchronous `?durable=s3` write-through snapshot PUT requested by an AP core.
    DurableS3Put {
        owner_core: usize,
        durable_write_id: u64,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        key: String,
        bytes: Vec<u8>,
        wal_payload: Vec<u8>,
        needs_fallback_wal: bool,
    },
    /// Off-control-loop [`cluster_core::AppOutcome::DeferAsync`] execution requested
    /// by an AP core, delivering `ShardMsg::AsyncAppComplete` back to `owner_core`.
    RunAsyncApp {
        owner_core: usize,
        reply_core: usize,
        token: HttpDeferredToken,
        task: DeferredAppTask,
    },
    /// AP core served `GET /shutdown` (`qemu-exit` feature).
    #[cfg(feature = "qemu-exit")]
    ShutdownRequested,
}

/// Outbound cross-node VPC HTTP forwarding job executed on Core 0.
pub(crate) enum ForwardJob {
    Proxy {
        reply_core: usize,
        token: HttpDeferredToken,
        owner_addr: SocketAddr,
        method: String,
        raw_path: String,
        body: Vec<u8>,
    },
    Stop,
}

/// Completed deferred HTTP response delivered back to the originating core's
/// `MetalHttpWsServer::complete_deferred_response` queue (for both intra-node
/// and cross-node forwards and off-control-loop async completions).
pub(crate) struct ForwardDone {
    pub(crate) token: HttpDeferredToken,
    pub(crate) resp: AppResponse,
}

impl ForwardDone {
    #[inline]
    pub(crate) const fn new(token: HttpDeferredToken, resp: AppResponse) -> Self {
        Self { token, resp }
    }
}

/// Cancel-safe, zero-loss idle park racing a core's [`MetalNetStack::wait_for_activity`]
/// against up to three cross-core [`MetalReceiver`] channels.
///
/// Any message popped from a channel is saved directly into its `staged_*`
/// slot so cancellation or concurrent NIC IRQ readiness never drops a message.
pub(crate) async fn wait_net_or_channels<A, B, C>(
    net: &mut MetalNetStack<'static>,
    budget: Duration,
    rx_a: &mut MetalReceiver<A>,
    staged_a: &mut Option<A>,
    rx_b: &mut MetalReceiver<B>,
    staged_b: &mut Option<B>,
    mut rx_c: Option<(&mut MetalReceiver<C>, &mut Option<C>)>,
) {
    if staged_a.is_some()
        || staged_b.is_some()
        || rx_c.as_ref().is_some_and(|(_, s)| s.is_some())
    {
        return;
    }

    let mut net_fut = core::pin::pin!(net.wait_for_activity(budget));
    let mut a_open = true;
    let mut b_open = true;
    let mut c_open = rx_c.is_some();

    core::future::poll_fn(|cx| {
        if a_open {
            match Pin::new(&mut rx_a.recv()).poll(cx) {
                Poll::Ready(Some(msg)) => {
                    *staged_a = Some(msg);
                    return Poll::Ready(());
                }
                Poll::Ready(None) => a_open = false,
                Poll::Pending => {}
            }
        }
        if b_open {
            match Pin::new(&mut rx_b.recv()).poll(cx) {
                Poll::Ready(Some(msg)) => {
                    *staged_b = Some(msg);
                    return Poll::Ready(());
                }
                Poll::Ready(None) => b_open = false,
                Poll::Pending => {}
            }
        }
        if c_open && let Some((rx, staged)) = rx_c.as_mut() {
            match Pin::new(&mut rx.recv()).poll(cx) {
                Poll::Ready(Some(msg)) => {
                    **staged = Some(msg);
                    return Poll::Ready(());
                }
                Poll::Ready(None) => c_open = false,
                Poll::Pending => {}
            }
        }
        if net_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

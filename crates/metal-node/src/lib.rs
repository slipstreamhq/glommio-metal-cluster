//! Reusable Layer 4 bare-metal UEFI node SDK & cluster runner
//! (`glommio-metal-node`).
//!
//! Encapsulates 100% of bare-metal UEFI bootstrap, `ShardAlloc`, W^X SMP,
//! PCIe ECAM / legacy Type-1 fallback, AWS ENA / VirtIO-Net multi-queue RSS
//! (`IoTopologyPolicy::Auto`), per-core NVMe CRC32C WAL slices, hardware
//! watchdog, ACPI S5 / PSCI graceful shutdown, DHCPv4, EC2 IMDSv2, WebPKI
//! TLS 1.3 S3 checkpoint/hydration workers, `MetalUdpArpGuard`, SWIM, Raft,
//! lock-free intra-node + cross-node HTTP forwarding, and isolated Admin HTTP
//! (`:9644/_glommio/*`).
//!
//! Application crates stay 100% safe (`#![forbid(unsafe_code)]`), make zero
//! assumptions about any actor framework, and boot unchanged on 1 standalone
//! node or a 3-AZ AWS Nitro cluster via a single macro invocation:
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//!
//! glommio_metal_node::metal_node_main!(MyMetalApp);
//! ```

#![no_std]

extern crate alloc;

#[cfg(feature = "actor")]
pub mod actor_host;
mod boot_platform;
pub mod direct;
pub mod pg;
mod rss;
pub mod service;
pub mod transport;
mod wal;

pub use crate::service::{
    MetalAsyncService, MetalS3Client, OwnedServiceRequest, ServiceBootContext, ServiceResponse,
    run_uefi_service,
};
pub use crate::transport::{
    DEFAULT_METAL_MUX_ALPN, MetalControlTransport, MetalQuicPeerConfig, MetalTransportKind,
};
pub use glommio_cluster_inspect::{
    ActorInspectState, AdminConfig, AdminMode, AdminRoute, ClusterInspectSnapshot, HealthInspect,
};
pub use glommio_metal_net::{MetalDnsResolver, rustls::ClientConfig};
pub use glommio_metal_runtime::{boot::MetalSerial, glommio_core::sync::Semaphore};
pub use http1_core;

use alloc::{boxed::Box, collections::BTreeMap, format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    fmt::Write as _,
    future::Future,
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr},
    panic::PanicInfo,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use glommio_cluster_inspect::NvmeInspect;
pub use cluster_core::{
    AppContext, AppOutcome, AppRequest, AppResponse, BootTransportMode, BootstrapStepOutcome,
    ClusterAction, ClusterBootConfig, ClusterEngine, ClusterPolicy, ClusterProfile, ControlChannel,
    ControlEnvelope, DeferredAppTask, DiscoveryObject, DiscoveryObjectStore, DiscoveryStoreError,
    DurableS3Completion, KeyRoute, KvApp, KvPartition, LocalShardEngine, MembershipManifestEntry,
    MetalApp, NodeRuntimeInfo, PartitionHandle, PartitionState, PartitionedApp, S3DiscoveryConfig,
    S3DiscoveryOrchestrator, SeedPeer, ShardEffect, ShardTopologySnapshot, SimAppCluster,
    TabletWalRecord, decode_bootstrap_record, decode_membership_entry, encode_bootstrap_record,
    encode_membership_entry, filter_live_seed_peers, gc_obsolete_snapshots,
    hydrate_latest_snapshot, membership_object_key, select_bootstrap_voters,
};
pub use glommio_metal_drivers::IoTopologyPolicy;
use glommio_metal_drivers::{
    DEFAULT_NVME_DMA_PAGES, MetalBlockDevice, read_crash_sector, update_crash_uptime_ms,
};
pub use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
use glommio_metal_net::{
    HttpDeferredToken, MetalAwsTokenRefresher, MetalHttpClient, MetalHttpClientConfig,
    MetalHttpRequest, MetalNetStack, MetalNetWorkerSpec, MetalWallClock, RssSteerConfig,
    aws_credentials_to_s3_provider,
    cloud_auth_core::{AwsAuthConfig, AwsCredentials, AwsCredentialsBackend, AwsCredentialsClient},
    s3_core::{ObjectStore, ObjectStoreError, PutCondition, S3Client, S3CoreConfig},
};
pub use glommio_metal_runtime::glommio_metal_shardheap::shardheap::ShardAlloc;
use glommio_metal_runtime::{
    MetalReceiver, MetalSender, MetalTakeCell,
    boot::{ShardContext, power_button_pressed},
    metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};
use http1_core::HttpResponse;

use crate::{
    boot_platform::{
        MetalPlatformBoot, acquire_dhcpv4_lease, build_core0_http_clients, fetch_imds_boot_meta,
        finalize_power_off,
    },
    rss::{
        AdminResponses, AppTlsServerCfg, Core0Cmd, ForwardDone, ForwardJob, RssCoreStats, ShardMsg,
        SharedAdminCache, respond_cached_admin, wait_net_or_channels,
    },
    wal::ClusterWalStore,
};

/// Initial fallback UTC Unix timestamp before IMDSv2 HTTP `Date` calibration.
const FALLBACK_UNIX_SECS: u64 = 1_766_000_000;

/// Maximum concurrent off-control-loop [`AppOutcome::DeferAsync`] tasks on bare metal.
const MAX_CONCURRENT_ASYNC_APP_TASKS: usize = 32;

/// Resources supplied to [`MetalAsyncApp::run_async_task`] when executing an
/// [`AppOutcome::DeferAsync`] task off the Raft/SWIM control loop on bare metal.
pub struct MetalAsyncTaskContext {
    /// Zero-based core index running the async executor (`0`).
    pub core_id: usize,
    /// Core-local DNS resolver & ephemeral port allocator.
    pub dns: MetalDnsResolver,
    /// Reusable outbound HTTP/1.1 + WebPKI TLS 1.3 client.
    pub http_client: MetalHttpClient,
    /// Optional WebPKI TLS 1.3 client config for outbound TLS / STARTTLS.
    pub tls_config: Option<Arc<ClientConfig>>,
    /// IMDSv2-calibrated UTC wall clock.
    pub clock: MetalWallClock,
    /// Authoritative DHCPv4 IPv4 address of this node.
    pub local_ip: Ipv4Addr,
    /// Optional S3 client when S3 is configured in `user_data`.
    pub s3_client: Option<MetalS3Client>,
}

/// Optional extension of [`MetalApp`] for clustered bare-metal apps that emit
/// [`AppOutcome::DeferAsync`] to run off-control-loop async I/O (PostgreSQL,
/// S3, outbound HTTP/HTTPS) without stalling Raft/SWIM heartbeats.
pub trait MetalAsyncApp: MetalApp {
    /// Executes one deferred async task off the Raft/SWIM loop, returning
    /// `Ok(bytes)` or `Err(msg)` delivered back to [`PartitionedApp::on_async_complete`].
    fn run_async_task(
        task: DeferredAppTask,
        ctx: Rc<MetalAsyncTaskContext>,
    ) -> impl Future<Output = Result<Vec<u8>, String>>;
}

trait MetalAsyncTaskRunner: 'static {
    const ENABLED: bool;

    fn run(
        task: DeferredAppTask,
        ctx: Rc<MetalAsyncTaskContext>,
    ) -> impl Future<Output = Result<Vec<u8>, String>>;
}

struct NoopAsyncTaskRunner;

impl MetalAsyncTaskRunner for NoopAsyncTaskRunner {
    const ENABLED: bool = false;

    async fn run(
        _task: DeferredAppTask,
        _ctx: Rc<MetalAsyncTaskContext>,
    ) -> Result<Vec<u8>, String> {
        Err(String::from("async_io_handler_not_configured"))
    }
}

struct AppAsyncTaskRunner<A: MetalAsyncApp>(PhantomData<fn() -> A>);

impl<A: MetalAsyncApp> MetalAsyncTaskRunner for AppAsyncTaskRunner<A> {
    const ENABLED: bool = true;

    async fn run(
        task: DeferredAppTask,
        ctx: Rc<MetalAsyncTaskContext>,
    ) -> Result<Vec<u8>, String> {
        A::run_async_task(task, ctx).await
    }
}

enum AsyncAppJob {
    Run {
        owner_core: usize,
        reply_core: usize,
        token: HttpDeferredToken,
        task: DeferredAppTask,
    },
    Stop,
}

/// Configuration knobs for [`run_uefi_app`].
#[derive(Clone, Copy, Debug)]
pub struct MetalNodeConfig {
    /// Serial log prefix tag (defaults to `"metal-cluster"`).
    pub log_tag: &'static str,
    /// Intel `i6300esb` hardware watchdog heartbeat timeout in seconds (default `20`).
    pub watchdog_secs: u32,
    /// Number of IMDSv2 token acquisition retries on boot (default `4`).
    pub imds_retries: u32,
    /// Hardware NIC/NVMe I/O topology policy (defaults to [`IoTopologyPolicy::Auto`],
    /// selecting 1-to-1 per-core RSS queues when hardware exposes `>= 2` NIC queues
    /// and falling back cleanly to `sq-shared-bsp` on single-queue NICs).
    pub io_policy: IoTopologyPolicy,
}

impl Default for MetalNodeConfig {
    fn default() -> Self {
        Self {
            log_tag: "metal-cluster",
            watchdog_secs: 20,
            imds_retries: 4,
            io_policy: IoTopologyPolicy::Auto,
        }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __metal_efi_main {
    ($tag:expr, |$image_handle:ident, $system_table:ident| $body:expr) => {
        #[global_allocator]
        static GLOBAL_ALLOC: $crate::ShardAlloc = $crate::ShardAlloc::new();

        #[cfg(not(test))]
        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
            // SAFETY: Privileged bare-metal execution after UEFI entry.
            unsafe { $crate::handle_panic(info, $tag) }
        }

        /// UEFI firmware entry point generated by `glommio_metal_node`.
        ///
        /// # Safety
        /// Must only be invoked by UEFI firmware with valid `image_handle` and `system_table`.
        #[unsafe(no_mangle)]
        pub unsafe extern "efiapi" fn efi_main(
            $image_handle: $crate::Handle,
            $system_table: *const $crate::SystemTable,
        ) -> $crate::Status {
            // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
            unsafe { $body }
        }
    };
}

/// Defines `#[global_allocator]`, `#[panic_handler]`, and the UEFI `efi_main`
/// entry point for any [`MetalApp`] in one line.
#[macro_export]
macro_rules! metal_node_main {
    ($app:ty) => {
        $crate::metal_node_main!($app, $crate::MetalNodeConfig::default());
    };
    ($app:ty, $cfg:expr) => {
        $crate::__metal_efi_main!(($cfg).log_tag, |image_handle, system_table| {
            $crate::run_uefi_app::<$app>(image_handle, system_table, $cfg)
        });
    };
}

/// Defines `#[global_allocator]`, `#[panic_handler]`, and the UEFI `efi_main`
/// entry point for a [`MetalAsyncApp`] supporting [`AppOutcome::DeferAsync`].
#[macro_export]
macro_rules! metal_async_node_main {
    ($app:ty) => {
        $crate::metal_async_node_main!($app, $crate::MetalNodeConfig::default());
    };
    ($app:ty, $cfg:expr) => {
        $crate::__metal_efi_main!(($cfg).log_tag, |image_handle, system_table| {
            $crate::run_uefi_app_async::<$app>(image_handle, system_table, $cfg)
        });
    };
}

/// Defines `#[global_allocator]`, `#[panic_handler]`, and the UEFI `efi_main`
/// entry point for any lock-free per-core [`direct::MetalDirectNode`] in one line.
#[macro_export]
macro_rules! metal_direct_main {
    ($node:expr, $tag:literal) => {
        $crate::__metal_efi_main!($tag, |image_handle, system_table| {
            $crate::direct::run_uefi_direct(image_handle, system_table, $node)
        });
    };
}

#[cfg(feature = "qemu-exit")]
fn qemu_exception_exit(code: u32) -> ! {
    // SAFETY: CPL 0 QEMU execution with `isa-debug-exit`.
    unsafe { glommio_metal_runtime::boot::qemu_exit(code) }
}

/// Shared bare-metal panic handler helper invoked by [`metal_node_main!`].
///
/// # Safety
/// Must only be called in privileged bare-metal context with serial console mapped.
pub unsafe fn handle_panic(info: &PanicInfo<'_>, tag: &str) -> ! {
    #[cfg(feature = "qemu-exit")]
    // SAFETY: Privileged QEMU execution (`isa-debug-exit` on x86_64, PSCI on aarch64).
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_exit(info, tag, 0x11)
    }
    #[cfg(not(feature = "qemu-exit"))]
    // SAFETY: Privileged bare-metal execution with serial console accessible.
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_halt(info, tag)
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
    DiscoveryRefresh {
        orch: S3DiscoveryOrchestrator,
        now_unix_secs: u64,
    },
    Stop {
        deregister: Option<S3DiscoveryOrchestrator>,
    },
}

enum S3Done {
    Put {
        tablet_id: u32,
        key: String,
        etag: Option<String>,
        bytes: u64,
        latency_ms: u64,
        for_drain_epoch: Option<u64>,
        ok: bool,
        error: Option<String>,
    },
    Hydrate {
        tablet_id: u32,
        key: Option<String>,
        etag: Option<String>,
        snapshot_bytes: Option<Vec<u8>>,
        latency_ms: u64,
        ok: bool,
        error: Option<String>,
    },
    GcDone,
    DiscoveredSeeds(Vec<SeedPeer>),
}

struct PendingMetalDurableS3 {
    reply_core: usize,
    token: glommio_metal_net::HttpDeferredToken,
    response: AppResponse,
}

struct ClusterShared {
    log_tag: &'static str,
    local_shards: usize,
    total_wal_slices: usize,
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_wal_devs: Vec<MetalTakeCell<MetalBlockDevice>>,
    ap_shard_rxs: Vec<MetalTakeCell<MetalReceiver<ShardMsg>>>,
    ap_done_rxs: Vec<MetalTakeCell<MetalReceiver<ForwardDone>>>,
    ap_idle_stop_rxs: Vec<MetalTakeCell<MetalReceiver<()>>>,
    shard_txs: Vec<MetalSender<ShardMsg>>,
    reply_txs: Vec<MetalSender<ForwardDone>>,
    core0_cmd_tx: MetalSender<Core0Cmd>,
    core_stats: Vec<RssCoreStats>,
    admin_cache: SharedAdminCache,
    shutdown_requested: AtomicBool,
}

async fn ap_entry_main<A: MetalApp>(ctx: ShardContext, shared: Arc<ClusterShared>) {
    let shard_id = ctx.shard_index();
    let ap_slot = shard_id.saturating_sub(1);

    let Some(net_spec) = shared.ap_net_workers.get(ap_slot).and_then(|c| c.take()) else {
        // Single-queue NIC or core index >= net_queue_count: stay parked until shutdown.
        if let Some(mut stop_rx) = shared.ap_idle_stop_rxs.get(ap_slot).and_then(|c| c.take()) {
            let _ = stop_rx.recv().await;
        }
        return;
    };

    let mut shard_rx = shared.ap_shard_rxs[ap_slot]
        .take()
        .expect("exclusive AP shard_rx");
    let mut done_rx = shared.ap_done_rxs[ap_slot]
        .take()
        .expect("exclusive AP done_rx");
    let wal_dev = shared.ap_wal_devs.get(ap_slot).and_then(|c| c.take());
    let (mut wal, mut ap_slice_wal_records) =
        ClusterWalStore::open_worker_slice(wal_dev, shard_id, shared.total_wal_slices);
    let mut stack = net_spec.into_stack();

    let mut staged_msg: Option<ShardMsg> = None;
    let mut staged_done: Option<ForwardDone> = None;

    // Phase A: Immediately poll this core's hardware RSS NIC queue so any DHCPv4,
    // IMDSv2, S3, or SWIM/Raft frames hashed onto this queue are steered to Core 0
    // while Core 0 completes DHCPv4 + IMDSv2 bootstrap.
    let (cfg, initial_topo, app_tls, core0_forwarded_wal) = loop {
        let polled = stack.poll_ingress();
        let (_, flush_changed) = stack.flush_egress();
        type ApInitQuad = (
            Box<ClusterBootConfig>,
            Arc<ShardTopologySnapshot>,
            AppTlsServerCfg,
            Vec<TabletWalRecord>,
        );
        let mut init_payload: Option<ApInitQuad> = None;
        let mut stop = false;
        while let Some(msg) = staged_msg.take().or_else(|| shard_rx.try_recv().ok()) {
            match msg {
                ShardMsg::Init {
                    cfg,
                    initial_topo,
                    app_tls,
                    recovered_wal,
                } => {
                    init_payload = Some((cfg, initial_topo, app_tls, recovered_wal));
                    break;
                }
                ShardMsg::Stop => {
                    stop = true;
                    break;
                }
                _ => {}
            }
        }
        if stop {
            publish_core_stats(&shared, shard_id, &stack, &wal, 0, 0, 0);
            return;
        }
        if let Some(quad) = init_payload {
            break quad;
        }
        if stack.has_rx_pending() || polled.socket_changed || flush_changed || !shard_rx.is_empty()
        {
            yield_now().await;
        } else {
            wait_net_or_channels::<ShardMsg, ForwardDone, ()>(
                &mut stack,
                Duration::from_millis(5),
                &mut shard_rx,
                &mut staged_msg,
                &mut done_rx,
                &mut staged_done,
                None,
            )
            .await;
        }
    };

    // Phase B: Materialize per-core LocalShardEngine<A::Partition>, A::default(),
    // replay recovered NVMe WAL records, and bind App/Admin HTTP listeners.
    let mut app = A::default();
    let mut shard: LocalShardEngine<A::Partition> =
        LocalShardEngine::new(shard_id, shared.local_shards, (*initial_topo).clone());
    ap_slice_wal_records.extend(core0_forwarded_wal);
    if !ap_slice_wal_records.is_empty() {
        let replayed = shard.load_recovered_tablet_wal(ap_slice_wal_records);
        if replayed > 0 {
            for (tid, data) in shard.store().iter() {
                if data.dirty {
                    let _ = shared.core0_cmd_tx.try_send(Core0Cmd::TabletMeta {
                        tablet_id: tid,
                        lsn: data.lsn,
                        dirty: true,
                        item_count: data.state.item_count(),
                    });
                }
            }
        }
    }
    let (mut app_server, mut admin_server) = rss::build_http_and_admin_servers(
        stack.sockets_mut(),
        cfg.app_port,
        16_384,
        app_tls,
        &cfg.admin,
    );

    let mut app_requests: u64 = 0;
    let mut forwarded_local: u64 = 0;
    let mut forwarded_remote: u64 = 0;
    let mut logged_first_req = false;
    let mut last_tick_ms: u64 = 0;
    let mut last_stats_ms: u64 = 0;
    let mut pending_effects: Vec<ShardEffect> = Vec::with_capacity(32);
    let mut meta_coalesce: BTreeMap<u32, (u64, bool, u64)> = BTreeMap::new();
    let mut ap_pending_durable: BTreeMap<u64, PendingMetalDurableS3> = BTreeMap::new();

    loop {
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        let uptime_ms = polled.uptime_ms;
        let now_ns = now().as_nanos();

        // 1. Complete deferred HTTP responses returned from sibling cores or Core 0's VPC forwarder.
        let mut had_work = false;
        while let Some(done) = staged_done.take().or_else(|| done_rx.try_recv().ok()) {
            had_work = true;
            let _ = app_server.complete_deferred_response(done.token, &done.resp);
        }

        // 2. Drain cross-core shard messages (topology updates, snapshots, intra-node forwards, stop).
        let mut stop = false;
        pending_effects.clear();
        while let Some(msg) = staged_msg.take().or_else(|| shard_rx.try_recv().ok()) {
            had_work = true;
            match msg {
                ShardMsg::Init { initial_topo, .. } => {
                    shard.update_topology((*initial_topo).clone());
                }
                ShardMsg::UpdateTopology(topo) => {
                    shard.update_topology((*topo).clone());
                }
                ShardMsg::HttpForward {
                    reply_core,
                    token,
                    method,
                    path,
                    raw_path,
                    body,
                    forwarded,
                    no_forward,
                } => {
                    let app_req = AppRequest {
                        method: &method,
                        path: &path,
                        raw_path: &raw_path,
                        body: &body,
                        forwarded,
                        no_forward,
                    };
                    let (outcome, effs) = shard.dispatch_http(&mut app, &app_req, now().as_nanos());
                    match outcome {
                        AppOutcome::Respond(resp) => {
                            pending_effects.extend(effs);
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone::new(token, resp));
                            }
                        }
                        AppOutcome::PersistThenRespond {
                            tablet_id,
                            epoch,
                            lsn,
                            response,
                        } => {
                            let mut wal_payload = None;
                            for eff in effs {
                                match eff {
                                    ShardEffect::PersistTabletWal { payload, .. } => {
                                        wal_payload = Some(payload);
                                    }
                                    other => pending_effects.push(other),
                                }
                            }
                            if wal.has_local_disk() {
                                let ok = wal_payload.as_deref().is_none_or(|p| {
                                    wal.persist_tablet_wal(tablet_id, epoch, lsn, p, now().as_nanos())
                                });
                                let resp = if !ok {
                                    shard.abort_staged_write(tablet_id, lsn, false);
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "wal_persist_failed",
                                    )
                                } else {
                                    match shard.commit_staged_write(
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        now().as_nanos(),
                                    ) {
                                        Ok(items) => {
                                            pending_effects.push(ShardEffect::ReportTabletMeta {
                                                tablet_id,
                                                lsn,
                                                dirty: true,
                                                item_count: items,
                                            });
                                            response
                                        }
                                        Err(err) => AppResponse::error_json(
                                            "503 Service Unavailable",
                                            err,
                                        ),
                                    }
                                };
                                if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone::new(token, resp));
                                }
                            } else if shared
                                .core0_cmd_tx
                                .try_send(Core0Cmd::FallbackWalWrite {
                                    reply_core,
                                    owner_core: shard_id,
                                    token,
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    payload: wal_payload.unwrap_or_default(),
                                    response,
                                })
                                .is_err()
                            {
                                shard.abort_staged_write(tablet_id, lsn, false);
                                if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone::new(
                                        token,
                                        AppResponse::error_json(
                                            "503 Service Unavailable",
                                            "wal_queue_full",
                                        ),
                                    ));
                                }
                            }
                        }
                        AppOutcome::DeferDurableS3 {
                            durable_write_id,
                            response,
                            ..
                        } => {
                            ap_pending_durable.insert(
                                durable_write_id,
                                PendingMetalDurableS3 {
                                    reply_core,
                                    token,
                                    response,
                                },
                            );
                            pending_effects.extend(effs);
                        }
                        AppOutcome::DeferAsync(task) => {
                            pending_effects.extend(effs);
                            if shared
                                .core0_cmd_tx
                                .try_send(Core0Cmd::RunAsyncApp {
                                    owner_core: shard_id,
                                    reply_core,
                                    token,
                                    task,
                                })
                                .is_err()
                                && let Some(rtx) = shared.reply_txs.get(reply_core)
                            {
                                let _ = rtx.try_send(ForwardDone::new(
                                    token,
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "async_queue_full",
                                    ),
                                ));
                            }
                        }
                        AppOutcome::Forward { owner_http_addr, .. } => {
                            pending_effects.extend(effs);
                            forwarded_remote = forwarded_remote.saturating_add(1);
                            let _ = shared.core0_cmd_tx.try_send(Core0Cmd::RemoteForward {
                                reply_core,
                                token,
                                owner_addr: owner_http_addr,
                                method,
                                raw_path,
                                body,
                            });
                        }
                        AppOutcome::ForwardLocalCore { .. } => {
                            pending_effects.extend(effs);
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone::new(
                                    token,
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "shard_routing_changed",
                                    ),
                                ));
                            }
                        }
                    }
                }
                ShardMsg::AsyncAppComplete {
                    reply_core,
                    token,
                    task,
                    result,
                } => {
                    let (outcome, effs) =
                        shard.dispatch_async_complete(&mut app, &task, result, now().as_nanos());
                    match outcome {
                        AppOutcome::Respond(resp) => {
                            pending_effects.extend(effs);
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone::new(token, resp));
                            }
                        }
                        AppOutcome::PersistThenRespond {
                            tablet_id,
                            epoch,
                            lsn,
                            response,
                        } => {
                            let mut wal_payload = None;
                            for eff in effs {
                                match eff {
                                    ShardEffect::PersistTabletWal { payload, .. } => {
                                        wal_payload = Some(payload);
                                    }
                                    other => pending_effects.push(other),
                                }
                            }
                            if wal.has_local_disk() {
                                let ok = wal_payload.as_deref().is_none_or(|p| {
                                    wal.persist_tablet_wal(tablet_id, epoch, lsn, p, now().as_nanos())
                                });
                                let resp = if !ok {
                                    shard.abort_staged_write(tablet_id, lsn, false);
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "wal_persist_failed",
                                    )
                                } else {
                                    match shard.commit_staged_write(
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        now().as_nanos(),
                                    ) {
                                        Ok(items) => {
                                            pending_effects.push(ShardEffect::ReportTabletMeta {
                                                tablet_id,
                                                lsn,
                                                dirty: true,
                                                item_count: items,
                                            });
                                            response
                                        }
                                        Err(err) => AppResponse::error_json(
                                            "503 Service Unavailable",
                                            err,
                                        ),
                                    }
                                };
                                if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone::new(token, resp));
                                }
                            } else if shared
                                .core0_cmd_tx
                                .try_send(Core0Cmd::FallbackWalWrite {
                                    reply_core,
                                    owner_core: shard_id,
                                    token,
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    payload: wal_payload.unwrap_or_default(),
                                    response,
                                })
                                .is_err()
                            {
                                shard.abort_staged_write(tablet_id, lsn, false);
                                if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone::new(
                                        token,
                                        AppResponse::error_json(
                                            "503 Service Unavailable",
                                            "wal_queue_full",
                                        ),
                                    ));
                                }
                            }
                        }
                        AppOutcome::DeferDurableS3 {
                            durable_write_id,
                            response,
                            ..
                        } => {
                            ap_pending_durable.insert(
                                durable_write_id,
                                PendingMetalDurableS3 {
                                    reply_core,
                                    token,
                                    response,
                                },
                            );
                            pending_effects.extend(effs);
                        }
                        AppOutcome::DeferAsync(_) => {
                            pending_effects.extend(effs);
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone::new(
                                    token,
                                    AppResponse::error_json(
                                        "500 Internal Server Error",
                                        "nested_defer_async_not_supported",
                                    ),
                                ));
                            }
                        }
                        AppOutcome::Forward { .. } | AppOutcome::ForwardLocalCore { .. } => {
                            pending_effects.extend(effs);
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone::new(
                                    token,
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "ownership_changed_after_async",
                                    ),
                                ));
                            }
                        }
                    }
                }
                ShardMsg::FallbackWalComplete {
                    reply_core,
                    token,
                    tablet_id,
                    epoch,
                    lsn,
                    ok,
                    response,
                } => {
                    let resp = if !ok {
                        shard.abort_staged_write(tablet_id, lsn, false);
                        AppResponse::error_json("503 Service Unavailable", "wal_persist_failed")
                    } else {
                        match shard.commit_staged_write(tablet_id, epoch, lsn, now().as_nanos()) {
                            Ok(items) => {
                                pending_effects.push(ShardEffect::ReportTabletMeta {
                                    tablet_id,
                                    lsn,
                                    dirty: true,
                                    item_count: items,
                                });
                                response
                            }
                            Err(err) => AppResponse::error_json("503 Service Unavailable", err),
                        }
                    };
                    if let Some(rtx) = shared.reply_txs.get(reply_core) {
                        let _ = rtx.try_send(ForwardDone::new(token, resp));
                    }
                }
                ShardMsg::DurableS3Complete {
                    durable_write_id,
                    tablet_id,
                    epoch,
                    lsn,
                    key,
                    etag,
                    ok,
                    error,
                    fallback_wal_ok,
                } => {
                    let pending = ap_pending_durable.remove(&durable_write_id);
                    let resp = if !ok {
                        shard.abort_staged_write(tablet_id, lsn, false);
                        let msg = error.as_deref().unwrap_or("s3_durable_write_failed");
                        AppResponse::error_json("503 Service Unavailable", msg)
                    } else {
                        let wal_ok = if let Some(fb) = fallback_wal_ok {
                            fb
                        } else if wal.has_local_disk() {
                            shard
                                .staged_wal_payload(tablet_id, epoch, lsn)
                                .is_none_or(|p| {
                                    wal.persist_tablet_wal(
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        &p,
                                        now().as_nanos(),
                                    )
                                })
                        } else {
                            true
                        };
                        if !wal_ok {
                            shard.abort_staged_write(tablet_id, lsn, false);
                            AppResponse::error_json("503 Service Unavailable", "wal_persist_failed")
                        } else {
                            match shard.commit_staged_durable_s3(
                                tablet_id,
                                epoch,
                                lsn,
                                key,
                                etag,
                                now().as_nanos(),
                            ) {
                                Ok(items) => {
                                    pending_effects.push(ShardEffect::ReportTabletMeta {
                                        tablet_id,
                                        lsn,
                                        dirty: false,
                                        item_count: items,
                                    });
                                    pending.as_ref().map_or_else(
                                        || AppResponse::ok_json(b"{\"ok\":true}".to_vec()),
                                        |p| p.response.clone(),
                                    )
                                }
                                Err(err) => {
                                    AppResponse::error_json("503 Service Unavailable", err)
                                }
                            }
                        }
                    };
                    if let Some(p) = pending
                        && let Some(rtx) = shared.reply_txs.get(p.reply_core)
                    {
                        let _ = rtx.try_send(ForwardDone::new(p.token, resp));
                    }
                }
                ShardMsg::RequestSnapshot {
                    tablet_id,
                    epoch,
                    for_drain_epoch,
                } => {
                    if for_drain_epoch.is_some() {
                        shard.mark_tablet_draining(tablet_id);
                    }
                    let (lsn, bytes) = shard.encode_tablet_snapshot(tablet_id);
                    let _ = shared.core0_cmd_tx.try_send(Core0Cmd::SnapshotReady {
                        tablet_id,
                        epoch,
                        lsn,
                        bytes,
                        for_drain_epoch,
                    });
                }
                ShardMsg::InstallSnapshot {
                    tablet_id,
                    raw_snapshot,
                    s3_key,
                    s3_etag,
                } => {
                    if let Ok((lsn, items)) = shard.install_tablet_snapshot(
                        tablet_id,
                        raw_snapshot.as_deref(),
                        s3_key,
                        s3_etag,
                        now_ns,
                    ) {
                        let _ = shared.core0_cmd_tx.try_send(Core0Cmd::TabletMeta {
                            tablet_id,
                            lsn,
                            dirty: shard.is_tablet_dirty(tablet_id),
                            item_count: items,
                        });
                    }
                }
                ShardMsg::MarkCheckpointed {
                    tablet_id,
                    lsn,
                    s3_key,
                    s3_etag,
                } => {
                    shard.mark_checkpointed(tablet_id, lsn, s3_key, s3_etag, now_ns);
                }
                ShardMsg::DropTablet { tablet_id } => {
                    if let Some(id) = shard.staged_durable_write_id(tablet_id)
                        && let Some(p) = ap_pending_durable.remove(&id)
                        && let Some(rtx) = shared.reply_txs.get(p.reply_core)
                    {
                        let resp = AppResponse::error_json("503 Service Unavailable", "tablet_dropped");
                        let _ = rtx.try_send(ForwardDone::new(p.token, resp));
                    }
                    shard.drop_tablet(tablet_id);
                }
                ShardMsg::Stop => {
                    stop = true;
                    break;
                }
            }
        }
        if stop {
            break;
        }

        // 3. Periodic MetalApp::on_tick (~50 Hz) over tablets owned by this core.
        if uptime_ms.saturating_sub(last_tick_ms) >= 20 {
            last_tick_ms = uptime_ms;
            pending_effects.extend(shard.dispatch_app_tick(&mut app, uptime_ms, now().as_nanos()));
        }

        // 4. Poll local App HTTP (:8080) and cached Admin HTTP (:9644) on this core's NIC queue.
        let scan_listeners = rx_delta > 0;
        let admin_cache = &shared.admin_cache;
        let app_outcome = app_server.poll(
            stack.sockets_mut(),
            uptime_ms,
            scan_listeners,
            |req, responder| {
                app_requests = app_requests.saturating_add(1);
                if !logged_first_req {
                    logged_first_req = true;
                    let mut s = MetalSerial::new();
                    let _ = writeln!(
                        s,
                        "[{}] RSS core-{shard_id} serving live HTTP ({} {}, wal={})",
                        shared.log_tag, req.method, req.path, wal.label
                    );
                }
                #[cfg(feature = "qemu-exit")]
                if req.path == "/shutdown" {
                    shared.shutdown_requested.store(true, Ordering::Release);
                    let _ = shared.core0_cmd_tx.try_send(Core0Cmd::ShutdownRequested);
                    responder.respond(
                        "200 OK",
                        "application/json",
                        b"{\"shutting_down\":true}\n",
                        false,
                    );
                    return;
                }
                if matches!(cfg.admin.mode, AdminMode::SharedPort)
                    && let Some(route) = cfg.admin.match_route(req.path)
                {
                    let cached = admin_cache.load();
                    respond_cached_admin(route, &cached, responder, req.keep_alive);
                    return;
                }
                let app_req = AppRequest::from_http_parts(
                    req.method,
                    req.path,
                    req.raw_path,
                    req.headers_raw,
                    req.body,
                );
                let (outcome, effs) = shard.dispatch_http(&mut app, &app_req, now().as_nanos());
                match outcome {
                    AppOutcome::Respond(resp) => {
                        pending_effects.extend(effs);
                        responder.respond_http(&resp, req.keep_alive);
                    }
                    AppOutcome::PersistThenRespond {
                        tablet_id,
                        epoch,
                        lsn,
                        response,
                    } => {
                        let mut wal_payload = None;
                        for eff in effs {
                            match eff {
                                ShardEffect::PersistTabletWal { payload, .. } => {
                                    wal_payload = Some(payload);
                                }
                                other => pending_effects.push(other),
                            }
                        }
                        if wal.has_local_disk() {
                            let ok = wal_payload.as_deref().is_none_or(|p| {
                                wal.persist_tablet_wal(tablet_id, epoch, lsn, p, now().as_nanos())
                            });
                            let resp = if !ok {
                                shard.abort_staged_write(tablet_id, lsn, false);
                                AppResponse::error_json(
                                    "503 Service Unavailable",
                                    "wal_persist_failed",
                                )
                            } else {
                                match shard.commit_staged_write(
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    now().as_nanos(),
                                ) {
                                    Ok(items) => {
                                        pending_effects.push(ShardEffect::ReportTabletMeta {
                                            tablet_id,
                                            lsn,
                                            dirty: true,
                                            item_count: items,
                                        });
                                        response
                                    }
                                    Err(err) => {
                                        AppResponse::error_json("503 Service Unavailable", err)
                                    }
                                }
                            };
                            responder.respond_http(&resp, req.keep_alive);
                        } else {
                            let token = responder.defer(req.keep_alive);
                            if shared
                                .core0_cmd_tx
                                .try_send(Core0Cmd::FallbackWalWrite {
                                    reply_core: shard_id,
                                    owner_core: shard_id,
                                    token,
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    payload: wal_payload.unwrap_or_default(),
                                    response,
                                })
                                .is_err()
                            {
                                shard.abort_staged_write(tablet_id, lsn, false);
                                if let Some(rtx) = shared.reply_txs.get(shard_id) {
                                    let _ = rtx.try_send(ForwardDone::new(
                                        token,
                                        AppResponse::error_json(
                                            "503 Service Unavailable",
                                            "wal_queue_full",
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                    AppOutcome::DeferDurableS3 {
                        durable_write_id,
                        response,
                        ..
                    } => {
                        let token = responder.defer(req.keep_alive);
                        ap_pending_durable.insert(
                            durable_write_id,
                            PendingMetalDurableS3 {
                                reply_core: shard_id,
                                token,
                                response,
                            },
                        );
                        pending_effects.extend(effs);
                    }
                    AppOutcome::DeferAsync(task) => {
                        pending_effects.extend(effs);
                        let token = responder.defer(req.keep_alive);
                        if shared
                            .core0_cmd_tx
                            .try_send(Core0Cmd::RunAsyncApp {
                                owner_core: shard_id,
                                reply_core: shard_id,
                                token,
                                task,
                            })
                            .is_err()
                            && let Some(rtx) = shared.reply_txs.get(shard_id)
                        {
                            let _ = rtx.try_send(ForwardDone::new(
                                token,
                                AppResponse::error_json(
                                    "503 Service Unavailable",
                                    "async_queue_full",
                                ),
                            ));
                        }
                    }
                    AppOutcome::ForwardLocalCore { target_core, .. } => {
                        pending_effects.extend(effs);
                        forwarded_local = forwarded_local.saturating_add(1);
                        let token = responder.defer(req.keep_alive);
                        if let Some(tx) = shared.shard_txs.get(target_core) {
                            let _ = tx.try_send(ShardMsg::HttpForward {
                                reply_core: shard_id,
                                token,
                                method: String::from(req.method),
                                path: String::from(req.path),
                                raw_path: String::from(req.raw_path),
                                body: req.body.to_vec(),
                                forwarded: app_req.forwarded,
                                no_forward: app_req.no_forward,
                            });
                        }
                    }
                    AppOutcome::Forward { owner_http_addr, .. } => {
                        pending_effects.extend(effs);
                        forwarded_remote = forwarded_remote.saturating_add(1);
                        let token = responder.defer(req.keep_alive);
                        let _ = shared.core0_cmd_tx.try_send(Core0Cmd::RemoteForward {
                            reply_core: shard_id,
                            token,
                            owner_addr: owner_http_addr,
                            method: String::from(req.method),
                            raw_path: String::from(req.raw_path),
                            body: req.body.to_vec(),
                        });
                    }
                }
            },
            |_msg, _reply| {},
        );

        let admin_outcome = if let Some(ref mut srv) = admin_server {
            srv.poll(
                stack.sockets_mut(),
                uptime_ms,
                scan_listeners,
                |req, responder| {
                    if let Some(route) = cfg.admin.match_route(req.path) {
                        let cached = admin_cache.load();
                        respond_cached_admin(route, &cached, responder, req.keep_alive);
                    } else {
                        responder.respond(
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"admin_route_not_found\"}\n",
                            req.keep_alive,
                        );
                    }
                },
                |_msg, _reply| {},
            )
        } else {
            Default::default()
        };

        // 5. Execute local ShardEffects (lock-free NVMe FUA WAL writes + coalesced meta reports).
        if !pending_effects.is_empty() {
            had_work = true;
            meta_coalesce.clear();
            let eff_ns = now().as_nanos();
            for eff in pending_effects.drain(..) {
                match eff {
                    ShardEffect::PersistTabletWal {
                        tablet_id,
                        epoch,
                        lsn,
                        payload,
                    } => {
                        if wal.has_local_disk() {
                            wal.persist_tablet_wal(tablet_id, epoch, lsn, &payload, eff_ns);
                        }
                    }
                    ShardEffect::DurableS3Put {
                        durable_write_id,
                        tablet_id,
                        epoch,
                        lsn,
                        key,
                        bytes,
                        wal_payload,
                    } => {
                        if shared
                            .core0_cmd_tx
                            .try_send(Core0Cmd::DurableS3Put {
                                owner_core: shard_id,
                                durable_write_id,
                                tablet_id,
                                epoch,
                                lsn,
                                key,
                                bytes,
                                wal_payload,
                                needs_fallback_wal: !wal.has_local_disk(),
                            })
                            .is_err()
                        {
                            shard.abort_staged_write(tablet_id, lsn, false);
                            if let Some(pending) = ap_pending_durable.remove(&durable_write_id)
                                && let Some(rtx) = shared.reply_txs.get(pending.reply_core)
                            {
                                let _ = rtx.try_send(ForwardDone::new(
                                    pending.token,
                                    AppResponse::error_json(
                                        "503 Service Unavailable",
                                        "s3_queue_full",
                                    ),
                                ));
                            }
                        }
                    }
                    ShardEffect::ReportTabletMeta {
                        tablet_id,
                        lsn,
                        dirty,
                        item_count,
                    } => {
                        meta_coalesce.insert(tablet_id, (lsn, dirty, item_count));
                    }
                    ShardEffect::TriggerAllCheckpoints => {
                        let _ = shared.core0_cmd_tx.try_send(Core0Cmd::TriggerCheckpoints);
                    }
                }
            }
            for (tablet_id, (lsn, dirty, item_count)) in meta_coalesce.iter() {
                let _ = shared.core0_cmd_tx.try_send(Core0Cmd::TabletMeta {
                    tablet_id: *tablet_id,
                    lsn: *lsn,
                    dirty: *dirty,
                    item_count: *item_count,
                });
            }
        }

        let (flush_ms, flush_changed) = stack.flush_egress();
        if flush_ms.saturating_sub(last_stats_ms) >= 40 || had_work {
            last_stats_ms = flush_ms;
            publish_core_stats(
                &shared,
                shard_id,
                &stack,
                &wal,
                app_requests,
                forwarded_local,
                forwarded_remote,
            );
        }

        let busy = stack.has_rx_pending()
            || polled.socket_changed
            || flush_changed
            || had_work
            || app_outcome.has_pending_work
            || admin_outcome.has_pending_work
            || !shard_rx.is_empty()
            || !done_rx.is_empty();

        if busy {
            yield_now().await;
        } else {
            let next_tick_ms = 20u64.saturating_sub(flush_ms.saturating_sub(last_tick_ms));
            let budget = Duration::from_millis(next_tick_ms.clamp(1, 20));
            wait_net_or_channels::<ShardMsg, ForwardDone, ()>(
                &mut stack,
                budget,
                &mut shard_rx,
                &mut staged_msg,
                &mut done_rx,
                &mut staged_done,
                None,
            )
            .await;
        }
    }

    publish_core_stats(
        &shared,
        shard_id,
        &stack,
        &wal,
        app_requests,
        forwarded_local,
        forwarded_remote,
    );
}

#[allow(clippy::too_many_arguments)]
fn publish_core_stats(
    shared: &ClusterShared,
    shard_id: usize,
    stack: &MetalNetStack<'_>,
    wal: &ClusterWalStore,
    app_requests: u64,
    forwarded_local: u64,
    forwarded_remote: u64,
) {
    if let Some(st) = shared.core_stats.get(shard_id) {
        let nv = wal.inspect();
        st.publish(
            stack.rx_packets(),
            stack.tx_packets(),
            stack.tx_drops(),
            app_requests,
            forwarded_local,
            forwarded_remote,
            nv.wal_frames,
            nv.wal_bytes,
            nv.last_fua_us,
            nv.max_fua_us,
        );
    }
}

async fn fetch_imds_boot_config(
    http: &MetalHttpClient,
    clock: &MetalWallClock,
    watchdog: &mut Option<glommio_metal_drivers::I6300esbWatchdog>,
    retries: u32,
    tag: &str,
) -> (ClusterBootConfig, bool) {
    let meta = fetch_imds_boot_meta(http, clock, watchdog, retries, true, tag).await;
    if !meta.imds_ok {
        return (ClusterBootConfig::default(), false);
    }
    let mut cfg = ClusterBootConfig::parse_user_data(&meta.user_data);
    if let Some(az) = meta.az
        && cfg.az == "local"
    {
        cfg.az = az;
    }
    (cfg, true)
}

async fn build_s3_client(
    cfg: &ClusterBootConfig,
    http: MetalHttpClient,
    clock: MetalWallClock,
    tag: &str,
) -> Option<
    S3Client<
        MetalHttpClient,
        MetalWallClock,
        MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
    >,
> {
    if !cfg.s3_enabled() {
        return None;
    }
    let mut imds_res = Err(String::from("not attempted"));
    for attempt in 0..3u32 {
        match AwsCredentialsClient::connect_with_clock(
            AwsAuthConfig::imds_v2(),
            http.clone(),
            clock.clone(),
        )
        .await
        {
            Ok(c) => {
                imds_res = Ok(c);
                break;
            }
            Err(err) => {
                imds_res = Err(format!("{err}"));
                if attempt < 2 {
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }
    let aws_creds = match imds_res {
        Ok(c) => {
            let mut s = MetalSerial::new();
            let _ = writeln!(s, "[{tag}] S3 credentials acquired via IMDSv2");
            c
        }
        Err(imds_err) => {
            if let (Some(ak), Some(sk)) = (
                cfg.s3_static_access_key.as_ref(),
                cfg.s3_static_secret_key.as_ref(),
            ) {
                let auth_cfg = AwsAuthConfig::new(AwsCredentialsBackend::Static(
                    AwsCredentials::new(ak.clone(), sk.clone()),
                ));
                match AwsCredentialsClient::connect_with_clock(
                    auth_cfg,
                    http.clone(),
                    clock.clone(),
                )
                .await
                {
                    Ok(c) => {
                        let mut s = MetalSerial::new();
                        let _ = writeln!(
                            s,
                            "[{tag}] S3 credentials initialized from static user-data fallback"
                        );
                        c
                    }
                    Err(err) => {
                        let mut s = MetalSerial::new();
                        let _ = writeln!(s, "[{tag}] S3 static creds failed: {err}");
                        return None;
                    }
                }
            } else {
                let mut s = MetalSerial::new();
                let _ = writeln!(s, "[{tag}] S3 disabled (IMDSv2 creds unavailable: {imds_err})");
                return None;
            }
        }
    };

    let s3_cfg = S3CoreConfig::new(&cfg.s3_endpoint, &cfg.s3_bucket, "", "")
        .with_region(&cfg.s3_region)
        .with_virtual_host_style(!cfg.s3_path_style)
        .with_credentials_provider(aws_credentials_to_s3_provider(&aws_creds));
    let refresher = MetalAwsTokenRefresher::new(aws_creds);
    match S3Client::with_refresher(s3_cfg, http, clock, refresher) {
        Ok(client) => Some(client),
        Err(err) => {
            let mut s = MetalSerial::new();
            let _ = writeln!(s, "[{tag}] S3Client config error: {err}");
            None
        }
    }
}

struct MetalS3StoreAdapter<'a, S>(&'a S);

impl<S: ObjectStore> DiscoveryObjectStore for MetalS3StoreAdapter<'_, S> {
    async fn put_overwrite(&self, key: &str, bytes: Vec<u8>) -> Result<(), DiscoveryStoreError> {
        self.0
            .put(key, bytes, PutCondition::Overwrite)
            .await
            .map(|_| ())
            .map_err(map_metal_store_err)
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
            .map_err(map_metal_store_err)
    }

    async fn get_object(&self, key: &str) -> Result<DiscoveryObject, DiscoveryStoreError> {
        let got = self.0.get(key).await.map_err(map_metal_store_err)?;
        Ok(DiscoveryObject {
            etag: got.etag,
            bytes: got.bytes,
        })
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, DiscoveryStoreError> {
        let objs = self.0.list_prefix(prefix).await.map_err(map_metal_store_err)?;
        Ok(objs.into_iter().map(|o| o.key).collect())
    }

    async fn delete_object(&self, key: &str) -> Result<(), DiscoveryStoreError> {
        self.0.delete(key).await.map_err(map_metal_store_err)
    }
}

fn map_metal_store_err(err: ObjectStoreError) -> DiscoveryStoreError {
    match &err {
        ObjectStoreError::NotFound(m) => DiscoveryStoreError::NotFound(m.clone()),
        ObjectStoreError::PreconditionFailed { .. } => {
            DiscoveryStoreError::PreconditionFailed(format!("{err}"))
        }
        _ => DiscoveryStoreError::Other(format!("{err}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn metal_s3_bootstrap_discovery(
    s3: &S3Client<
        MetalHttpClient,
        MetalWallClock,
        MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
    >,
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    clock: &MetalWallClock,
    watchdog: &mut Option<glommio_metal_drivers::I6300esbWatchdog>,
    cfg: &mut ClusterBootConfig,
    orch: &S3DiscoveryOrchestrator,
    tag: &'static str,
) {
    let store = MetalS3StoreAdapter(s3);
    let expect = orch.config().bootstrap_expect;
    let deadline_ns = now().as_nanos().saturating_add(30_000_000_000);

    loop {
        if let Some(wdt) = watchdog.as_mut() {
            wdt.pet();
        }
        match orch.bootstrap_step(&store, clock.unix_now_secs()).await {
            BootstrapStepOutcome::JoinedExisting { voters, seeds } => {
                S3DiscoveryOrchestrator::merge_bootstrap_into_config(cfg, voters, seeds);
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] S3 discovery joined existing bootstrap.lock voters={:?} seeds={}",
                    cfg.initial_voters,
                    cfg.seeds.len()
                );
                return;
            }
            BootstrapStepOutcome::WonLock { voters, seeds } => {
                S3DiscoveryOrchestrator::merge_bootstrap_into_config(cfg, voters, seeds);
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] S3 discovery won bootstrap.lock voters={:?} seeds={}",
                    cfg.initial_voters,
                    cfg.seeds.len()
                );
                return;
            }
            BootstrapStepOutcome::RetryImmediate => continue,
            BootstrapStepOutcome::Pending { live_seeds } => {
                if now().as_nanos() >= deadline_ns {
                    let mut s = MetalSerial::new();
                    let _ = writeln!(
                        s,
                        "[{tag}] S3 discovery bootstrap timed out after 30s (expect={expect}); continuing with {} seeds",
                        live_seeds.len()
                    );
                    S3DiscoveryOrchestrator::merge_seeds_into_config(cfg, live_seeds);
                    return;
                }
            }
        }
        {
            net.borrow_mut().poll();
        }
        sleep(Duration::from_millis(200)).await;
    }
}

async fn s3_worker_task(
    s3: S3Client<
        MetalHttpClient,
        MetalWallClock,
        MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
    >,
    mut rx: MetalReceiver<S3Job>,
    done_tx: MetalSender<S3Done>,
) {
    let store = MetalS3StoreAdapter(&s3);
    while let Some(job) = rx.recv().await {
        match job {
            S3Job::Stop { deregister } => {
                if let Some(orch) = deregister {
                    orch.deregister_self(&store).await;
                }
                break;
            }
            S3Job::DiscoveryRefresh {
                orch,
                now_unix_secs,
            } => {
                let seeds = orch.refresh_seeds(&store, now_unix_secs).await;
                let _ = done_tx.try_send(S3Done::DiscoveredSeeds(seeds));
            }
            S3Job::Put {
                tablet_id,
                key,
                bytes,
                for_drain_epoch,
            } => {
                let byte_len = bytes.len() as u64;
                let t0_ns = now().as_nanos();
                let res = s3.put(&key, bytes, PutCondition::Overwrite).await;
                let latency_ms = now().as_nanos().saturating_sub(t0_ns) / 1_000_000;
                let done = match res {
                    Ok(meta) => S3Done::Put {
                        tablet_id,
                        key,
                        etag: Some(meta.etag),
                        bytes: byte_len,
                        latency_ms,
                        for_drain_epoch,
                        ok: true,
                        error: None,
                    },
                    Err(err) => S3Done::Put {
                        tablet_id,
                        key,
                        etag: None,
                        bytes: byte_len,
                        latency_ms,
                        for_drain_epoch,
                        ok: false,
                        error: Some(format!("{err}")),
                    },
                };
                let _ = done_tx.try_send(done);
            }
            S3Job::GcSnapshots {
                prefix,
                confirmed_key,
                retain_count,
            } => {
                let _ = gc_obsolete_snapshots(&store, &prefix, &confirmed_key, retain_count).await;
                let _ = done_tx.try_send(S3Done::GcDone);
            }
            S3Job::Hydrate { tablet_id, prefix } => {
                let t0_ns = now().as_nanos();
                let res = hydrate_latest_snapshot(&store, &prefix).await;
                let latency_ms = now().as_nanos().saturating_sub(t0_ns) / 1_000_000;
                let done = match res {
                    Ok(Some((key, etag, bytes))) => S3Done::Hydrate {
                        tablet_id,
                        key: Some(key),
                        etag: Some(etag),
                        snapshot_bytes: Some(bytes),
                        latency_ms,
                        ok: true,
                        error: None,
                    },
                    Ok(None) => S3Done::Hydrate {
                        tablet_id,
                        key: None,
                        etag: None,
                        snapshot_bytes: None,
                        latency_ms,
                        ok: true,
                        error: None,
                    },
                    Err(err) => S3Done::Hydrate {
                        tablet_id,
                        key: None,
                        etag: None,
                        snapshot_bytes: None,
                        latency_ms,
                        ok: false,
                        error: Some(format!("{err}")),
                    },
                };
                let _ = done_tx.try_send(done);
            }
        }
    }
}

fn map_content_type(headers: &BTreeMap<String, String>) -> &'static str {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            if v.contains("application/json") {
                return "application/json";
            }
            if v.contains("text/html") {
                return "text/html; charset=utf-8";
            }
            if v.contains("text/plain") {
                return "text/plain";
            }
        }
    }
    "application/octet-stream"
}

async fn forward_worker_task(
    http: MetalHttpClient,
    fwd_tls_port: Option<u16>,
    mut rx: MetalReceiver<ForwardJob>,
    reply_txs: Vec<MetalSender<ForwardDone>>,
    fwd_inflight: Rc<Cell<usize>>,
) {
    while let Some(job) = rx.recv().await {
        match job {
            ForwardJob::Stop => break,
            ForwardJob::Proxy {
                reply_core,
                token,
                owner_addr,
                method,
                raw_path,
                body,
            } => {
                let url = if let Some(tls_port) = fwd_tls_port {
                    format!("https://{}:{tls_port}{raw_path}", owner_addr.ip())
                } else {
                    format!("http://{owner_addr}{raw_path}")
                };
                let req = MetalHttpRequest {
                    method,
                    url,
                    headers: vec![(String::from("x-glommio-forwarded"), String::from("1"))],
                    body,
                    timeout: Duration::from_secs(2),
                    max_response_bytes: 64 * 1024,
                };
                let done = match http.send(req).await {
                    Ok(resp) => ForwardDone::new(
                        token,
                        HttpResponse::new(
                            cluster_core::http_status_line(resp.status),
                            map_content_type(&resp.headers),
                            resp.body,
                        ),
                    ),
                    Err(err) => ForwardDone::new(
                        token,
                        HttpResponse::error_json(
                            "502 Bad Gateway",
                            &format!("forward_failed: {err}"),
                        ),
                    ),
                };
                fwd_inflight.set(fwd_inflight.get().saturating_sub(1));
                if let Some(tx) = reply_txs.get(reply_core) {
                    let _ = tx.try_send(done);
                }
            }
        }
    }
}

async fn async_app_worker_task<R: MetalAsyncTaskRunner>(
    ctx: Rc<MetalAsyncTaskContext>,
    mut rx: MetalReceiver<AsyncAppJob>,
    shard_txs: Vec<MetalSender<ShardMsg>>,
    reply_txs: Vec<MetalSender<ForwardDone>>,
    async_inflight: Rc<Cell<usize>>,
) {
    let concurrency = Rc::new(Semaphore::new(MAX_CONCURRENT_ASYNC_APP_TASKS as u64));
    while let Some(job) = rx.recv().await {
        match job {
            AsyncAppJob::Stop => {
                let _all_drained = concurrency
                    .acquire_permit(MAX_CONCURRENT_ASYNC_APP_TASKS as u64)
                    .await;
                break;
            }
            AsyncAppJob::Run {
                owner_core,
                reply_core,
                token,
                task,
            } => {
                if !R::ENABLED {
                    if let Some(stx) = shard_txs.get(owner_core) {
                        let _ = stx.try_send(ShardMsg::AsyncAppComplete {
                            reply_core,
                            token,
                            task,
                            result: Err(String::from("async_io_handler_not_configured")),
                        });
                    }
                    continue;
                }
                if async_inflight.get() >= MAX_CONCURRENT_ASYNC_APP_TASKS {
                    if let Some(rtx) = reply_txs.get(reply_core) {
                        let _ = rtx.try_send(ForwardDone::new(
                            token,
                            AppResponse::error_json(
                                "429 Too Many Requests",
                                "async_io_concurrency_limit",
                            ),
                        ));
                    }
                    continue;
                }
                let Ok(permit) = concurrency.acquire_static_permit(1).await else {
                    continue;
                };
                async_inflight.set(async_inflight.get().saturating_add(1));
                let ctx_clone = Rc::clone(&ctx);
                let owner_tx = shard_txs.get(owner_core).cloned();
                let inflight_ref = Rc::clone(&async_inflight);
                spawn_local(async move {
                    let _permit = permit;
                    let result = R::run(task.clone(), ctx_clone).await;
                    inflight_ref.set(inflight_ref.get().saturating_sub(1));
                    if let Some(stx) = owner_tx {
                        let _ = stx.try_send(ShardMsg::AsyncAppComplete {
                            reply_core,
                            token,
                            task,
                            result,
                        });
                    }
                })
                .detach();
            }
        }
    }
}

/// Parks Core 0 via `wait_net_or_channels` strictly when no sibling Core-0
/// async worker (`s3_inflight == 0 && fwd_inflight == 0 && async_inflight == 0`)
/// can borrow `net`.
#[allow(clippy::await_holding_refcell_ref, clippy::too_many_arguments)]
async fn wait_core0_idle(
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    budget: Duration,
    shard_rx: &mut MetalReceiver<ShardMsg>,
    staged_shard: &mut Option<ShardMsg>,
    done_rx: &mut MetalReceiver<ForwardDone>,
    staged_done: &mut Option<ForwardDone>,
    cmd_rx: &mut MetalReceiver<Core0Cmd>,
    staged_cmd: &mut Option<Core0Cmd>,
) {
    let mut st = net.borrow_mut();
    wait_net_or_channels(
        &mut st,
        budget,
        shard_rx,
        staged_shard,
        done_rx,
        staged_done,
        Some((cmd_rx, staged_cmd)),
    )
    .await;
}

/// Boots the bare-metal UEFI kernel, probes hardware (`IoTopologyPolicy::Auto`),
/// initializes clustering (standalone 1-node or multi-AZ cluster via IMDSv2
/// `user_data`), scales across all hardware RSS NIC + NVMe queues, and runs `A`
/// until graceful shutdown (ACPI power button / PSCI / `/shutdown`).
///
/// # Safety
/// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
pub unsafe fn run_uefi_app<A: MetalApp>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node_cfg: MetalNodeConfig,
) -> Status {
    // SAFETY: Caller upholds valid UEFI handoff invariants.
    unsafe { run_uefi_app_inner::<A, NoopAsyncTaskRunner>(image_handle, system_table, node_cfg) }
}

/// Boots the bare-metal UEFI kernel for a [`MetalAsyncApp`] supporting
/// off-control-loop [`AppOutcome::DeferAsync`] I/O (PostgreSQL, S3, outbound
/// HTTP/HTTPS) without stalling Raft/SWIM heartbeats.
///
/// # Safety
/// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
pub unsafe fn run_uefi_app_async<A: MetalAsyncApp>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node_cfg: MetalNodeConfig,
) -> Status {
    // SAFETY: Caller upholds valid UEFI handoff invariants.
    unsafe {
        run_uefi_app_inner::<A, AppAsyncTaskRunner<A>>(image_handle, system_table, node_cfg)
    }
}

unsafe fn run_uefi_app_inner<A: MetalApp, R: MetalAsyncTaskRunner>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node_cfg: MetalNodeConfig,
) -> Status {
    let tag = node_cfg.log_tag;
    let steer_cfg = RssSteerConfig::default_client_steering().with_extra_udp_ports([
        cluster_core::DEFAULT_SWIM_PORT,
        cluster_core::DEFAULT_RAFT_PORT,
        0,
        0,
    ]);
    // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
    let platform = unsafe {
        MetalPlatformBoot::boot_uefi(
            image_handle,
            system_table,
            node_cfg,
            false,
            Some(steer_cfg),
            "",
        )
    };
    let kernel = platform.kernel;
    let pci = platform.pci;
    let mut watchdog = platform.watchdog;
    let pool = platform.pool;
    let nic_driver = platform.nic_driver;
    let io_mode = platform.io_mode;
    let online_cores = platform.online_cores;
    let aps_online = platform.aps_online;
    let local_shards = platform.local_shards;
    let arch_label = platform.arch_label;
    let rss_workers_count = local_shards.saturating_sub(1);
    let mut serial = MetalSerial::new();

    // Materialize dedicated per-core NVMe block queues for AP RSS shards (`1..local_shards`).
    let mut ap_wal_devs: Vec<MetalTakeCell<MetalBlockDevice>> = Vec::new();
    let mut extra_nvme_queues = platform.extra_nvme_queues;
    if rss_workers_count > 0 && platform.block.is_some() && !extra_nvme_queues.is_empty() {
        kernel.with_frame_provider(|pages| {
            for (idx, q) in extra_nvme_queues.drain(..).take(rss_workers_count).enumerate() {
                let lbl = format!("PCIe NVMe (AP-RSS-{})", idx + 1);
                if let Some(dev) =
                    MetalBlockDevice::from_nvme_queue(q, pages, DEFAULT_NVME_DMA_PAGES, lbl)
                {
                    ap_wal_devs.push(MetalTakeCell::new(dev));
                }
            }
        });
    }
    let total_wal_slices = if platform.block.is_some() {
        1 + ap_wal_devs.len()
    } else {
        1
    };

    // Recover prior crash record (if any) + Core 0's Raft & disjoint tablet NVMe WAL slice.
    let mut block_dev = platform.block;
    if let Some(rec) = block_dev.as_mut().and_then(read_crash_sector) {
        let _ = writeln!(
            serial,
            "[{tag}] RECOVERED PRIOR CRASH: kind={} msg=\"{}\"",
            rec.kind.as_str(),
            rec.message()
        );
    }
    let (mut wal, recovered_raft, recovered_tablet_records) =
        ClusterWalStore::open_primary_and_recover(block_dev, total_wal_slices);
    let _ = writeln!(
        serial,
        "[{tag}] WAL={} slices={total_wal_slices} recovered_frames={} recovered_raft={} recovered_tablet_wal={}",
        wal.label,
        wal.recovered_frames,
        recovered_raft.is_some(),
        recovered_tablet_records.len()
    );

    // Wire cross-core channels for Core 0 + AP RSS workers + any extra idle APs.
    let (core0_shard_tx, mut core0_shard_rx) = metal_unbounded_channel::<ShardMsg>();
    let (core0_done_tx, mut core0_done_rx) = metal_unbounded_channel::<ForwardDone>();
    let (core0_cmd_tx, mut core0_cmd_rx) = metal_unbounded_channel::<Core0Cmd>();

    let mut shard_txs = Vec::with_capacity(local_shards);
    shard_txs.push(core0_shard_tx);
    let mut reply_txs = Vec::with_capacity(local_shards);
    reply_txs.push(core0_done_tx);

    let mut ap_shard_rxs = Vec::with_capacity(rss_workers_count);
    let mut ap_done_rxs = Vec::with_capacity(rss_workers_count);
    for _ in 0..rss_workers_count {
        let (stx, srx) = metal_unbounded_channel::<ShardMsg>();
        let (dtx, drx) = metal_unbounded_channel::<ForwardDone>();
        shard_txs.push(stx);
        reply_txs.push(dtx);
        ap_shard_rxs.push(MetalTakeCell::new(srx));
        ap_done_rxs.push(MetalTakeCell::new(drx));
    }

    let mut ap_idle_stop_txs = Vec::with_capacity(aps_online);
    let mut ap_idle_stop_rxs = Vec::with_capacity(aps_online);
    for _ in 0..aps_online {
        let (tx, rx) = metal_unbounded_channel::<()>();
        ap_idle_stop_txs.push(tx);
        ap_idle_stop_rxs.push(MetalTakeCell::new(rx));
    }

    let ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>> = pool
        .workers
        .into_iter()
        .take(rss_workers_count)
        .map(MetalTakeCell::new)
        .collect();
    let core_stats: Vec<RssCoreStats> = (0..local_shards).map(|_| RssCoreStats::new()).collect();
    let shared_rss_steer = pool.shared_rss_steer;

    let shared = Arc::new(ClusterShared {
        log_tag: tag,
        local_shards,
        total_wal_slices,
        ap_net_workers,
        ap_wal_devs,
        ap_shard_rxs,
        ap_done_rxs,
        ap_idle_stop_rxs,
        shard_txs,
        reply_txs,
        core0_cmd_tx,
        core_stats,
        admin_cache: SharedAdminCache::new(),
        shutdown_requested: AtomicBool::new(false),
    });

    let acpi_powered_off = kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_entry_main::<A>,
        move |_ctx, bsp_shared| async move {
            let net: Rc<RefCell<MetalNetStack<'static>>> = Rc::new(RefCell::new(pool.primary));

            // Phase 1: Acquire authoritative DHCPv4 lease (AP RSS workers are already
            // polling secondary queues and steering any DHCPv4 replies to Core 0).
            let local_ip = acquire_dhcpv4_lease(&net, &mut watchdog, tag).await;

            // Phase 2: Calibrated wall clock + WebPKI TLS 1.3 outbound HTTP client.
            let clients = build_core0_http_clients(&net);
            let clock = clients.clock;
            let http_client = clients.http_client;
            let async_dns = clients.dns;
            let async_tls_config = clients.tls_config;

            // Phase 3: Fetch EC2 IMDSv2 user-data, AZ, and UTC clock calibration.
            let (mut cfg, imds_ok) = fetch_imds_boot_config(
                &http_client,
                &clock,
                &mut watchdog,
                node_cfg.imds_retries,
                tag,
            )
            .await;
            if cfg.num_shards <= 1 && local_shards > 1 {
                cfg.num_shards = local_shards as u16;
            }
            if !matches!(cfg.transport_mode, BootTransportMode::Udp) && cfg.mux_port.is_none() {
                cfg.mux_port = Some(cfg.swim_port);
            }

            // Fail-closed transport + policy validation BEFORE joining or serving traffic.
            let (transport, parsed_tls) = match MetalTransportKind::from_boot_config(&cfg, &clock)
                .and_then(|(kind, tls_opt)| {
                    MetalControlTransport::bind(
                        Rc::clone(&net),
                        local_ip,
                        cfg.swim_port,
                        cfg.raft_port,
                        cfg.mux_port,
                        kind,
                        cfg.policy.clone(),
                    )
                    .map(|tr| (tr, tls_opt))
                }) {
                Ok(pair) => pair,
                Err(err) => {
                    let mut s = MetalSerial::new();
                    let _ = writeln!(
                        s,
                        "[{tag}] FATAL fail-closed transport/policy validation error: {err}"
                    );
                    if let Some(ref mut wdt) = watchdog {
                        wdt.disable(&pci);
                    }
                    for q in 1..local_shards {
                        if let Some(tx) = bsp_shared.shard_txs.get(q) {
                            let _ = tx.try_send(ShardMsg::Stop);
                        }
                    }
                    for tx in &ap_idle_stop_txs {
                        let _ = tx.try_send(());
                    }
                    return false;
                }
            };

            if let Some(ref steer) = shared_rss_steer {
                let mux_udp = transport.mux_udp_port().unwrap_or(0);
                steer.set_extra_udp_ports([cfg.swim_port, cfg.raft_port, mux_udp, 0]);
                if matches!(
                    cfg.transport_mode,
                    BootTransportMode::TcpMux | BootTransportMode::MtlsMux
                ) && let Some(mp) = cfg.mux_port
                {
                    steer.set_extra_tcp_ports([mp, 0, 0, 0]);
                }
            }

            let encrypt_app_fwd = parsed_tls.is_some()
                && (cfg.tls.as_ref().is_some_and(|t| t.encrypt_app_forwarding)
                    || cfg.policy.security.require_encryption);
            let app_tls: Option<(Arc<glommio_metal_net::rustls::ServerConfig>, u16)> =
                if encrypt_app_fwd {
                    let tls_port = cfg
                        .tls
                        .as_ref()
                        .and_then(|t| t.tls_app_port)
                        .unwrap_or(8443);
                    parsed_tls
                        .as_ref()
                        .map(|mtls| (Arc::clone(&mtls.server_config), tls_port))
                } else {
                    None
                };
            let fwd_tls_port = app_tls.as_ref().map(|(_, p)| *p);
            let fwd_http_client = if let Some(mtls) = parsed_tls.as_ref().filter(|_| encrypt_app_fwd) {
                MetalHttpClient::new(
                    Rc::clone(&net),
                    MetalHttpClientConfig::new()
                        .with_tls_config(Arc::clone(&mtls.client_config))
                        .with_tls_server_name(mtls.server_name.clone()),
                )
            } else {
                MetalHttpClient::new(Rc::clone(&net), MetalHttpClientConfig::new())
            };

            let node_epoch = cfg
                .node_epoch
                .unwrap_or_else(|| clock.unix_now_secs().max(1));
            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] config (imds={imds_ok}): cluster={} node_id={:?} az={} shards={} transport={} policy={} tls_fwd={:?} voters={:?} seeds={} s3_bucket={} admin={:?}",
                    cfg.cluster_name,
                    cfg.node_id,
                    cfg.az,
                    local_shards,
                    transport.capabilities().name,
                    cfg.policy.profile_name,
                    fwd_tls_port,
                    cfg.initial_voters,
                    cfg.seeds.len(),
                    cfg.s3_bucket,
                    cfg.admin
                );
            }

            // Phase 4: Spawn Core-0 async S3 worker, cross-node HTTP/HTTPS forwarder,
            // and off-control-loop DeferAsync task executor.
            let async_http_client = http_client.clone();
            let s3_client = build_s3_client(&cfg, http_client, clock.clone(), tag).await;
            let async_s3_client = s3_client.clone();
            let resolved_node_id = cfg.resolve_node_id(IpAddr::V4(local_ip));
            let local_ctrl_addr =
                core::net::SocketAddr::new(IpAddr::V4(local_ip), cfg.mux_port.unwrap_or(cfg.swim_port));
            let local_app_addr = core::net::SocketAddr::new(IpAddr::V4(local_ip), cfg.app_port);
            let s3_discovery_refresh_ms =
                (cfg.discovery_ttl.as_millis() as u64 / 3).clamp(1_000, 10_000);
            let s3_discovery_orch = s3_client.as_ref().and_then(|_| {
                S3DiscoveryConfig::from_boot_config(
                    &cfg,
                    resolved_node_id,
                    node_epoch,
                    local_ctrl_addr,
                    local_app_addr,
                    Duration::from_millis(s3_discovery_refresh_ms),
                )
                .map(S3DiscoveryOrchestrator::new)
            });
            if let (Some(orch), Some(client)) = (s3_discovery_orch.as_ref(), s3_client.as_ref())
                && (cfg.initial_voters.is_empty() || cfg.seeds.is_empty())
            {
                metal_s3_bootstrap_discovery(
                    client,
                    &net,
                    &clock,
                    &mut watchdog,
                    &mut cfg,
                    orch,
                    tag,
                )
                .await;
            }
            let (s3_tx, s3_rx) = metal_unbounded_channel::<S3Job>();
            let (s3_done_tx, mut s3_done_rx) = metal_unbounded_channel::<S3Done>();
            let s3_enabled = s3_client.is_some();
            let mut last_s3_discovery_ms: u64 = 0;
            let s3_worker =
                s3_client.map(|client| spawn_local(s3_worker_task(client, s3_rx, s3_done_tx)));
            let mut s3_inflight: usize = 0;

            let (fwd_tx, fwd_rx) = metal_unbounded_channel::<ForwardJob>();
            let fwd_inflight = Rc::new(Cell::new(0usize));
            let fwd_worker = spawn_local(forward_worker_task(
                fwd_http_client,
                fwd_tls_port,
                fwd_rx,
                bsp_shared.reply_txs.clone(),
                Rc::clone(&fwd_inflight),
            ));

            let (async_tx, async_rx) = metal_unbounded_channel::<AsyncAppJob>();
            let async_inflight = Rc::new(Cell::new(0usize));
            let async_ctx = Rc::new(MetalAsyncTaskContext {
                core_id: 0,
                dns: async_dns,
                http_client: async_http_client,
                tls_config: async_tls_config,
                clock: clock.clone(),
                local_ip,
                s3_client: async_s3_client,
            });
            let async_worker = spawn_local(async_app_worker_task::<R>(
                async_ctx,
                async_rx,
                bsp_shared.shard_txs.clone(),
                bsp_shared.reply_txs.clone(),
                Rc::clone(&async_inflight),
            ));

            // Phase 5: Initialize generic ClusterEngine<A::Partition>, A::default(),
            // broadcast ShardMsg::Init to AP RSS shards, and bind Core 0 HTTP/HTTPS sockets.
            let mut app = A::default();
            let mut engine: ClusterEngine<A::Partition> = ClusterEngine::new(
                cfg.clone(),
                IpAddr::V4(local_ip),
                node_epoch,
                recovered_raft.as_deref(),
                now().as_nanos(),
            )
            .with_local_shards(local_shards);

            let mut core0_wal_recs = Vec::new();
            let mut ap_wal_recs: Vec<Vec<TabletWalRecord>> =
                (0..local_shards).map(|_| Vec::new()).collect();
            for rec in recovered_tablet_records {
                let target_core = engine.core_for_tablet(rec.tablet_id);
                if target_core == 0 {
                    core0_wal_recs.push(rec);
                } else if let Some(slot) = ap_wal_recs.get_mut(target_core) {
                    slot.push(rec);
                }
            }
            if !core0_wal_recs.is_empty() {
                let _ = engine.load_recovered_tablet_wal(core0_wal_recs);
            }

            let initial_topo = Arc::new(engine.export_shard_topology());
            let mut last_broadcast_topo_gen = engine.control().topology_gen();
            let mut last_broadcast_quorum_lost = initial_topo.quorum_lost;
            let mut last_broadcast_lease_exp = initial_topo.lease_expires_at_ns;
            let mut last_broadcast_hydrating_fp = {
                let mut h = 0xcbf2_9ce4_8422_2325u64;
                for &tid in &initial_topo.hydrating_tablets {
                    h ^= u64::from(tid) + 1;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                h
            };
            let init_rt = build_node_runtime_info(
                app.service_name(),
                arch_label,
                &nic_driver,
                now().as_nanos() / 1_000_000,
                clock.unix_now_secs(),
                online_cores as u16,
                &wal,
                0,
                0,
                0,
                0,
                &bsp_shared.core_stats,
            );
            refresh_admin_cache(&engine, &init_rt, &bsp_shared.admin_cache);

            for (q, recs) in ap_wal_recs.iter_mut().enumerate().take(local_shards).skip(1) {
                if let Some(tx) = bsp_shared.shard_txs.get(q) {
                    let _ = tx.try_send(ShardMsg::Init {
                        cfg: Box::new(cfg.clone()),
                        initial_topo: Arc::clone(&initial_topo),
                        app_tls: app_tls.clone(),
                        recovered_wal: core::mem::take(recs),
                    });
                }
            }

            let (mut app_server, mut admin_server) = {
                let mut st = net.borrow_mut();
                rss::build_http_and_admin_servers(
                    st.sockets_mut(),
                    cfg.app_port,
                    16_384,
                    app_tls,
                    &cfg.admin,
                )
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] READY node={} app={} ip={local_ip} mode={io_mode} shards={local_shards} transport={} ctrl=:{} app=:{} tls_app={:?} admin={:?} s3={s3_enabled}",
                    engine.node_id(),
                    app.service_name(),
                    transport.capabilities().name,
                    cfg.mux_port.unwrap_or(cfg.swim_port),
                    cfg.app_port,
                    fwd_tls_port,
                    cfg.admin
                );
            }

            let mut pending_actions: Vec<ClusterAction> = Vec::with_capacity(64);
            let mut core0_pending_durable: BTreeMap<u64, PendingMetalDurableS3> = BTreeMap::new();
            let mut ap_fallback_wal_flags: BTreeMap<u64, bool> = BTreeMap::new();
            let mut staged_shard: Option<ShardMsg> = None;
            let mut staged_done: Option<ForwardDone> = None;
            let mut staged_cmd: Option<Core0Cmd> = None;
            let mut last_tick_ms = 0u64;
            let mut last_wdt_ms = 0u64;
            let mut last_acpi_poll_ms = 0u64;
            let mut last_admin_cache_ms = 0u64;
            let mut core0_app_requests: u64 = 0;
            let mut core0_fwd_local: u64 = 0;
            let mut core0_fwd_remote: u64 = 0;
            let mut shutdown_at_ms: Option<u64> = None;
            let mut acpi_poweroff = false;

            loop {
                // 1. Poll NIC ingress (including RSS-steered frames from APs) and drain control transport.
                let (polled, rx_delta, net_rx, net_tx, net_drops) = {
                    let mut st = net.borrow_mut();
                    let rx_before = st.rx_packets();
                    let polled = st.poll_ingress();
                    let rx_delta = st.rx_packets().saturating_sub(rx_before);
                    (
                        polled,
                        rx_delta,
                        st.rx_packets(),
                        st.tx_packets(),
                        st.tx_drops(),
                    )
                };

                let now_ns = now().as_nanos();
                let uptime_ms = polled.uptime_ms;
                update_crash_uptime_ms(uptime_ms);

                let ctrl_rx_count =
                    transport.drain_sockets(uptime_ms, now_ns / 1_000, rx_delta > 0) as u64;

                if let Some(ref mut wdt) = watchdog
                    && uptime_ms.saturating_sub(last_wdt_ms) >= 500
                {
                    last_wdt_ms = uptime_ms;
                    wdt.pet();
                }

                // Poll virtual ACPI power button every 200ms (AWS EC2 stop/terminate, QEMU system_powerdown).
                if !acpi_poweroff && uptime_ms.saturating_sub(last_acpi_poll_ms) >= 200 {
                    last_acpi_poll_ms = uptime_ms;
                    if power_button_pressed() {
                        let mut s = MetalSerial::new();
                        let _ = writeln!(
                            s,
                            "[{tag}] ACPI power button pressed -> flushing state and powering off"
                        );
                        acpi_poweroff = true;
                        shutdown_at_ms = Some(uptime_ms);
                    }
                }

                // 2. Feed inbound SWIM, Raft & Handoff messages into ClusterEngine.
                pending_actions.clear();
                while let Some(msg) = transport.try_pop_inbound() {
                    match msg.channel {
                        ControlChannel::Swim => {
                            pending_actions.extend(engine.on_swim_udp(
                                msg.from_addr,
                                &msg.payload,
                                now_ns,
                            ));
                        }
                        ControlChannel::Handoff => {
                            pending_actions.extend(engine.on_handoff_packet(
                                msg.from_addr,
                                &msg.payload,
                                now_ns,
                            ));
                        }
                        ControlChannel::Raft => {
                            pending_actions.extend(engine.on_raft_udp(
                                msg.from_addr,
                                &msg.payload,
                                now_ns,
                            ));
                        }
                        ControlChannel::Admin | ControlChannel::AppData => {}
                    }
                }

                // 3. Drain cross-core AP commands, intra-node HttpForwards, S3 completions, and deferred replies.
                let mut had_async_done = false;
                while let Some(cmd) = staged_cmd.take().or_else(|| core0_cmd_rx.try_recv().ok()) {
                    had_async_done = true;
                    match cmd {
                        Core0Cmd::TabletMeta {
                            tablet_id,
                            lsn,
                            dirty,
                            item_count,
                        } => {
                            engine.on_shard_tablet_meta(tablet_id, lsn, dirty, item_count);
                        }
                        Core0Cmd::SnapshotReady {
                            tablet_id,
                            epoch,
                            lsn,
                            bytes,
                            for_drain_epoch,
                        } => {
                            pending_actions.extend(engine.on_shard_snapshot_ready(
                                tablet_id,
                                epoch,
                                lsn,
                                bytes,
                                for_drain_epoch,
                                now().as_nanos(),
                            ));
                        }
                        Core0Cmd::TriggerCheckpoints => {
                            pending_actions.extend(engine.trigger_all_checkpoints(now().as_nanos()));
                        }
                        Core0Cmd::RemoteForward {
                            reply_core,
                            token,
                            owner_addr,
                            method,
                            raw_path,
                            body,
                        } => {
                            fwd_inflight.set(fwd_inflight.get().saturating_add(1));
                            let _ = fwd_tx.try_send(ForwardJob::Proxy {
                                reply_core,
                                token,
                                owner_addr,
                                method,
                                raw_path,
                                body,
                            });
                        }
                        Core0Cmd::FallbackWalWrite {
                            reply_core,
                            owner_core,
                            token,
                            tablet_id,
                            epoch,
                            lsn,
                            payload,
                            response,
                        } => {
                            let ok = if wal.has_local_disk() {
                                wal.persist_tablet_wal(
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    &payload,
                                    now().as_nanos(),
                                )
                            } else {
                                true
                            };
                            if let Some(stx) = bsp_shared.shard_txs.get(owner_core) {
                                let _ = stx.try_send(ShardMsg::FallbackWalComplete {
                                    reply_core,
                                    token,
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    ok,
                                    response,
                                });
                            }
                        }
                        Core0Cmd::DurableS3Put {
                            owner_core,
                            durable_write_id,
                            tablet_id,
                            epoch,
                            lsn,
                            key,
                            bytes,
                            wal_payload,
                            needs_fallback_wal,
                        } => {
                            ap_fallback_wal_flags.insert(durable_write_id, needs_fallback_wal);
                            pending_actions.extend(engine.on_shard_durable_s3_put(
                                owner_core,
                                durable_write_id,
                                tablet_id,
                                epoch,
                                lsn,
                                key,
                                bytes,
                                wal_payload,
                            ));
                        }
                        Core0Cmd::RunAsyncApp {
                            owner_core,
                            reply_core,
                            token,
                            task,
                        } => {
                            let _ = async_tx.try_send(AsyncAppJob::Run {
                                owner_core,
                                reply_core,
                                token,
                                task,
                            });
                        }
                        #[cfg(feature = "qemu-exit")]
                        Core0Cmd::ShutdownRequested => {
                            if shutdown_at_ms.is_none() {
                                shutdown_at_ms = Some(uptime_ms);
                            }
                        }
                    }
                }

                while let Some(msg) = staged_shard
                    .take()
                    .or_else(|| core0_shard_rx.try_recv().ok())
                {
                    had_async_done = true;
                    match msg {
                        ShardMsg::HttpForward {
                            reply_core,
                            token,
                            method,
                            path,
                            raw_path,
                            body,
                            forwarded,
                            no_forward,
                        } => {
                            let app_req = AppRequest {
                                method: &method,
                                path: &path,
                                raw_path: &raw_path,
                                body: &body,
                                forwarded,
                                no_forward,
                            };
                            let (outcome, acts) =
                                engine.dispatch_http(&mut app, &app_req, now().as_nanos());
                            match outcome {
                                AppOutcome::Respond(resp) => {
                                    pending_actions.extend(acts);
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(token, resp));
                                    }
                                }
                                AppOutcome::PersistThenRespond {
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    response,
                                } => {
                                    let resp = complete_core0_persist_then_respond(
                                        &mut engine,
                                        &mut wal,
                                        acts,
                                        &mut pending_actions,
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        response,
                                    );
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(token, resp));
                                    }
                                }
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    response,
                                    ..
                                } => {
                                    core0_pending_durable.insert(
                                        durable_write_id,
                                        PendingMetalDurableS3 {
                                            reply_core,
                                            token,
                                            response,
                                        },
                                    );
                                    pending_actions.extend(acts);
                                }
                                AppOutcome::DeferAsync(task) => {
                                    pending_actions.extend(acts);
                                    let _ = async_tx.try_send(AsyncAppJob::Run {
                                        owner_core: 0,
                                        reply_core,
                                        token,
                                        task,
                                    });
                                }
                                AppOutcome::Forward { owner_http_addr, .. } => {
                                    pending_actions.extend(acts);
                                    core0_fwd_remote = core0_fwd_remote.saturating_add(1);
                                    fwd_inflight.set(fwd_inflight.get().saturating_add(1));
                                    let _ = fwd_tx.try_send(ForwardJob::Proxy {
                                        reply_core,
                                        token,
                                        owner_addr: owner_http_addr,
                                        method,
                                        raw_path,
                                        body,
                                    });
                                }
                                AppOutcome::ForwardLocalCore { .. } => {
                                    pending_actions.extend(acts);
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(
                                            token,
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "shard_routing_changed",
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        ShardMsg::AsyncAppComplete {
                            reply_core,
                            token,
                            task,
                            result,
                        } => {
                            let (outcome, acts) = engine.dispatch_async_complete(
                                &mut app,
                                &task,
                                result,
                                now().as_nanos(),
                            );
                            match outcome {
                                AppOutcome::Respond(resp) => {
                                    pending_actions.extend(acts);
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(token, resp));
                                    }
                                }
                                AppOutcome::PersistThenRespond {
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    response,
                                } => {
                                    let resp = complete_core0_persist_then_respond(
                                        &mut engine,
                                        &mut wal,
                                        acts,
                                        &mut pending_actions,
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        response,
                                    );
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(token, resp));
                                    }
                                }
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    response,
                                    ..
                                } => {
                                    core0_pending_durable.insert(
                                        durable_write_id,
                                        PendingMetalDurableS3 {
                                            reply_core,
                                            token,
                                            response,
                                        },
                                    );
                                    pending_actions.extend(acts);
                                }
                                AppOutcome::DeferAsync(_) => {
                                    pending_actions.extend(acts);
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(
                                            token,
                                            AppResponse::error_json(
                                                "500 Internal Server Error",
                                                "nested_defer_async_not_supported",
                                            ),
                                        ));
                                    }
                                }
                                AppOutcome::Forward { .. }
                                | AppOutcome::ForwardLocalCore { .. } => {
                                    pending_actions.extend(acts);
                                    if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                        let _ = rtx.try_send(ForwardDone::new(
                                            token,
                                            AppResponse::error_json(
                                                "503 Service Unavailable",
                                                "ownership_changed_after_async",
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }

                while let Ok(done) = s3_done_rx.try_recv() {
                    had_async_done = true;
                    s3_inflight = s3_inflight.saturating_sub(1);
                    let cur_ns = now().as_nanos();
                    match done {
                        S3Done::Put {
                            tablet_id,
                            key,
                            etag,
                            bytes,
                            latency_ms,
                            for_drain_epoch,
                            ok,
                            error,
                        } => {
                            pending_actions.extend(engine.on_s3_put_complete(
                                tablet_id,
                                key,
                                etag,
                                bytes,
                                latency_ms,
                                for_drain_epoch,
                                ok,
                                error,
                                cur_ns,
                            ));
                        }
                        S3Done::Hydrate {
                            tablet_id,
                            key,
                            etag,
                            snapshot_bytes,
                            latency_ms,
                            ok,
                            error,
                        } => {
                            pending_actions.extend(engine.on_s3_hydrate_complete(
                                tablet_id,
                                key,
                                etag,
                                snapshot_bytes,
                                latency_ms,
                                ok,
                                error,
                                cur_ns,
                            ));
                        }
                        S3Done::GcDone => {}
                        S3Done::DiscoveredSeeds(seeds) => {
                            if !seeds.is_empty() {
                                pending_actions
                                    .extend(engine.ingest_discovered_seeds(&seeds, cur_ns));
                            }
                        }
                    }
                }

                while let Some(done) = staged_done
                    .take()
                    .or_else(|| core0_done_rx.try_recv().ok())
                {
                    had_async_done = true;
                    let _ = app_server.complete_deferred_response(done.token, &done.resp);
                }

                // 4. Advance periodic ClusterEngine + MetalApp timers every 20ms.
                if uptime_ms.saturating_sub(last_tick_ms) >= 20 {
                    last_tick_ms = uptime_ms;
                    let cur_ns = now().as_nanos();
                    pending_actions.extend(engine.tick(cur_ns));
                    pending_actions.extend(engine.dispatch_app_tick(&mut app, uptime_ms, cur_ns));
                }

                // 4b. Periodic S3 dynamic membership heartbeat & seed discovery refresh.
                if let Some(ref orch) = s3_discovery_orch
                    && s3_inflight == 0
                    && shutdown_at_ms.is_none()
                    && uptime_ms.saturating_sub(last_s3_discovery_ms) >= s3_discovery_refresh_ms
                {
                    last_s3_discovery_ms = uptime_ms;
                    if s3_tx
                        .try_send(S3Job::DiscoveryRefresh {
                            orch: orch.clone(),
                            now_unix_secs: clock.unix_now_secs(),
                        })
                        .is_ok()
                    {
                        s3_inflight = s3_inflight.saturating_add(1);
                    }
                }

                // 5. Execute ClusterActions (NVMe FUA durability strictly before control sends,
                //    and InstallShardSnapshot strictly before topology broadcast).
                let had_actions = !pending_actions.is_empty();
                dispatch_actions(
                    &mut pending_actions,
                    &transport,
                    &mut wal,
                    s3_enabled,
                    &s3_tx,
                    &mut s3_inflight,
                    &bsp_shared.shard_txs,
                    &bsp_shared.reply_txs,
                    &mut core0_pending_durable,
                    &mut ap_fallback_wal_flags,
                    &mut engine,
                    uptime_ms,
                    now().as_nanos() / 1_000,
                );

                // Broadcast updated topology snapshot to AP RSS shards whenever topology_gen
                // advances, quorum_lost transitions (fail-closed partition fencing), OR
                // the hydrating tablet set changes (so AP cores never stay stuck returning
                // 503 hydrating for Core-0-hydrated tablets).
                let cur_quorum_lost = !engine.control().last_quorum_lease_valid()
                    || engine.control().is_self_quarantined();
                let cur_hydrating_fp = if local_shards > 1 {
                    let mut h = 0xcbf2_9ce4_8422_2325u64;
                    let total_tablets = engine.control().tablet_table().num_tablets() as u32;
                    for tid in 0..total_tablets {
                        if engine.is_tablet_hydrating(tid) {
                            h ^= u64::from(tid) + 1;
                            h = h.wrapping_mul(0x0100_0000_01b3);
                        }
                    }
                    h
                } else {
                    last_broadcast_hydrating_fp
                };
                let cur_lease_exp = engine.control().quorum_lease_expires_at_ns();
                let lease_refresh_due = match (cur_lease_exp, last_broadcast_lease_exp) {
                    (Some(cur), Some(prev)) => {
                        cur.saturating_sub(prev) >= 100_000_000 || cur < prev
                    }
                    (None, None) => false,
                    _ => true,
                };
                if local_shards > 1
                    && (engine.control().topology_gen() != last_broadcast_topo_gen
                        || cur_quorum_lost != last_broadcast_quorum_lost
                        || cur_hydrating_fp != last_broadcast_hydrating_fp
                        || lease_refresh_due)
                {
                    let snap = Arc::new(engine.export_shard_topology());
                    let mut all_sent = true;
                    for q in 1..local_shards {
                        if let Some(tx) = bsp_shared.shard_txs.get(q)
                            && tx.try_send(ShardMsg::UpdateTopology(Arc::clone(&snap))).is_err()
                        {
                            all_sent = false;
                        }
                    }
                    if all_sent {
                        last_broadcast_topo_gen = engine.control().topology_gen();
                        last_broadcast_quorum_lost = cur_quorum_lost;
                        last_broadcast_hydrating_fp = cur_hydrating_fp;
                        last_broadcast_lease_exp = cur_lease_exp;
                    }
                }

                // 6. Aggregate node-wide telemetry across all cores and refresh AdminCache for APs.
                let nv0 = wal.inspect();
                if let Some(st0) = bsp_shared.core_stats.first() {
                    st0.publish(
                        net_rx,
                        net_tx,
                        net_drops,
                        core0_app_requests,
                        core0_fwd_local,
                        core0_fwd_remote,
                        nv0.wal_frames,
                        nv0.wal_bytes,
                        nv0.last_fua_us,
                        nv0.max_fua_us,
                    );
                }
                let runtime_info = build_node_runtime_info(
                    app.service_name(),
                    arch_label,
                    &nic_driver,
                    uptime_ms,
                    clock.unix_now_secs(),
                    online_cores as u16,
                    &wal,
                    net_rx,
                    net_tx,
                    net_drops,
                    core0_app_requests,
                    &bsp_shared.core_stats,
                );
                if local_shards > 1
                    && !matches!(cfg.admin.mode, AdminMode::Disabled)
                    && uptime_ms.saturating_sub(last_admin_cache_ms) >= 100
                {
                    last_admin_cache_ms = uptime_ms;
                    refresh_admin_cache(&engine, &runtime_info, &bsp_shared.admin_cache);
                }

                // 7. Poll Core 0 App HTTP (:8080) and Dedicated Admin HTTP (:9644) servers.
                let scan_listeners = rx_delta > ctrl_rx_count;
                let wall_ms = clock.unix_now_secs().saturating_mul(1000);
                let mut app_http_actions: Vec<ClusterAction> = Vec::new();
                #[cfg(feature = "qemu-exit")]
                let mut req_shutdown = false;
                #[cfg(not(feature = "qemu-exit"))]
                let req_shutdown = false;

                let (app_outcome, admin_outcome, flush_ms, flush_changed, rx_pending) = {
                    let mut st = net.borrow_mut();
                    let app_outcome = app_server.poll(
                        st.sockets_mut(),
                        wall_ms,
                        scan_listeners,
                        |req, responder| {
                            core0_app_requests = core0_app_requests.saturating_add(1);
                            #[cfg(feature = "qemu-exit")]
                            if req.path == "/shutdown" {
                                req_shutdown = true;
                                responder.respond(
                                    "200 OK",
                                    "application/json",
                                    b"{\"shutting_down\":true}\n",
                                    false,
                                );
                                return;
                            }
                            if matches!(cfg.admin.mode, AdminMode::SharedPort)
                                && let Some((status, ct, body)) =
                                    engine.handle_admin_http(req.path, &runtime_info)
                            {
                                responder.respond(status, ct, &body, req.keep_alive);
                                return;
                            }
                            let app_req = AppRequest::from_http_parts(
                                req.method,
                                req.path,
                                req.raw_path,
                                req.headers_raw,
                                req.body,
                            );
                            let (outcome, actions) =
                                engine.dispatch_http(&mut app, &app_req, now().as_nanos());
                            match outcome {
                                AppOutcome::Respond(resp) => {
                                    app_http_actions.extend(actions);
                                    responder.respond_http(&resp, req.keep_alive);
                                }
                                AppOutcome::PersistThenRespond {
                                    tablet_id,
                                    epoch,
                                    lsn,
                                    response,
                                } => {
                                    let resp = complete_core0_persist_then_respond(
                                        &mut engine,
                                        &mut wal,
                                        actions,
                                        &mut app_http_actions,
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        response,
                                    );
                                    responder.respond_http(&resp, req.keep_alive);
                                }
                                AppOutcome::DeferDurableS3 {
                                    durable_write_id,
                                    response,
                                    ..
                                } => {
                                    let token = responder.defer(req.keep_alive);
                                    core0_pending_durable.insert(
                                        durable_write_id,
                                        PendingMetalDurableS3 {
                                            reply_core: 0,
                                            token,
                                            response,
                                        },
                                    );
                                    app_http_actions.extend(actions);
                                }
                                AppOutcome::DeferAsync(task) => {
                                    app_http_actions.extend(actions);
                                    let token = responder.defer(req.keep_alive);
                                    let _ = async_tx.try_send(AsyncAppJob::Run {
                                        owner_core: 0,
                                        reply_core: 0,
                                        token,
                                        task,
                                    });
                                }
                                AppOutcome::ForwardLocalCore { target_core, .. } => {
                                    app_http_actions.extend(actions);
                                    core0_fwd_local = core0_fwd_local.saturating_add(1);
                                    let token = responder.defer(req.keep_alive);
                                    if let Some(tx) = bsp_shared.shard_txs.get(target_core) {
                                        let _ = tx.try_send(ShardMsg::HttpForward {
                                            reply_core: 0,
                                            token,
                                            method: String::from(req.method),
                                            path: String::from(req.path),
                                            raw_path: String::from(req.raw_path),
                                            body: req.body.to_vec(),
                                            forwarded: app_req.forwarded,
                                            no_forward: app_req.no_forward,
                                        });
                                    }
                                }
                                AppOutcome::Forward { owner_http_addr, .. } => {
                                    app_http_actions.extend(actions);
                                    core0_fwd_remote = core0_fwd_remote.saturating_add(1);
                                    let token = responder.defer(req.keep_alive);
                                    fwd_inflight.set(fwd_inflight.get().saturating_add(1));
                                    let _ = fwd_tx.try_send(ForwardJob::Proxy {
                                        reply_core: 0,
                                        token,
                                        owner_addr: owner_http_addr,
                                        method: String::from(req.method),
                                        raw_path: String::from(req.raw_path),
                                        body: req.body.to_vec(),
                                    });
                                }
                            }
                        },
                        |_msg, _reply| {},
                    );

                    let admin_outcome = if let Some(ref mut srv) = admin_server {
                        srv.poll(
                            st.sockets_mut(),
                            wall_ms,
                            scan_listeners,
                            |req, responder| {
                                if let Some((status, ct, body)) =
                                    engine.handle_admin_http(req.path, &runtime_info)
                                {
                                    responder.respond(status, ct, &body, req.keep_alive);
                                } else {
                                    responder.respond(
                                        "404 Not Found",
                                        "application/json",
                                        b"{\"error\":\"admin_route_not_found\"}\n",
                                        req.keep_alive,
                                    );
                                }
                            },
                            |_msg, _reply| {},
                        )
                    } else {
                        Default::default()
                    };

                    let (flush_ms, flush_changed) = st.flush_egress();
                    let rx_pending = st.has_rx_pending();
                    (
                        app_outcome,
                        admin_outcome,
                        flush_ms,
                        flush_changed,
                        rx_pending,
                    )
                };

                if !app_http_actions.is_empty() {
                    dispatch_actions(
                        &mut app_http_actions,
                        &transport,
                        &mut wal,
                        s3_enabled,
                        &s3_tx,
                        &mut s3_inflight,
                        &bsp_shared.shard_txs,
                        &bsp_shared.reply_txs,
                        &mut core0_pending_durable,
                        &mut ap_fallback_wal_flags,
                        &mut engine,
                        flush_ms,
                        now().as_nanos() / 1_000,
                    );
                    let _ = net.borrow_mut().flush_egress();
                }

                if (req_shutdown || bsp_shared.shutdown_requested.load(Ordering::Acquire))
                    && shutdown_at_ms.is_none()
                {
                    shutdown_at_ms = Some(uptime_ms);
                }

                if let Some(shut_ms) = shutdown_at_ms
                    && flush_ms.saturating_sub(shut_ms) >= 40
                {
                    if let Some(ref mut wdt) = watchdog {
                        wdt.disable(&pci);
                    }
                    transport.shutdown();
                    // Drain Core-0 outbound HTTP/S3 workers BEFORE stopping AP RSS workers
                    // so any in-flight TCP reply landing on a secondary queue still steers cleanly.
                    let _ = s3_tx.try_send(S3Job::Stop {
                        deregister: s3_discovery_orch.clone(),
                    });
                    if let Some(task) = s3_worker {
                        task.await;
                    }
                    let _ = fwd_tx.try_send(ForwardJob::Stop);
                    fwd_worker.await;
                    let _ = async_tx.try_send(AsyncAppJob::Stop);
                    async_worker.await;
                    for q in 1..local_shards {
                        if let Some(tx) = bsp_shared.shard_txs.get(q) {
                            let _ = tx.try_send(ShardMsg::Stop);
                        }
                    }
                    for tx in &ap_idle_stop_txs {
                        let _ = tx.try_send(());
                    }
                    break;
                }

                // 8. Cooperative yield or borrow-safe MSI-X + cross-core channel idle sleep.
                let busy = rx_pending
                    || polled.socket_changed
                    || flush_changed
                    || ctrl_rx_count > 0
                    || had_async_done
                    || had_actions
                    || app_outcome.has_pending_work
                    || admin_outcome.has_pending_work
                    || !core0_shard_rx.is_empty()
                    || !core0_done_rx.is_empty()
                    || !core0_cmd_rx.is_empty();

                if s3_inflight > 0
                    || fwd_inflight.get() > 0
                    || async_inflight.get() > 0
                    || transport.uses_async_net_tasks()
                {
                    if busy {
                        yield_now().await;
                    } else {
                        sleep(Duration::from_millis(1)).await;
                    }
                } else if busy {
                    yield_now().await;
                } else {
                    let next_tick_ms = 20u64.saturating_sub(flush_ms.saturating_sub(last_tick_ms));
                    let budget = Duration::from_millis(next_tick_ms.clamp(1, 20));
                    wait_core0_idle(
                        &net,
                        budget,
                        &mut core0_shard_rx,
                        &mut staged_shard,
                        &mut core0_done_rx,
                        &mut staged_done,
                        &mut core0_cmd_rx,
                        &mut staged_cmd,
                    )
                    .await;
                }
            }

            // Log final per-core RSS & steering summary before powering off.
            let mut summary = String::new();
            for (cid, st) in bsp_shared.core_stats.iter().enumerate() {
                let _ = write!(
                    summary,
                    " core{cid}(rx={},tx={},app={},fwd_l={},fwd_r={},wal={})",
                    st.rx_packets.load(Ordering::Relaxed),
                    st.tx_packets.load(Ordering::Relaxed),
                    st.app_requests.load(Ordering::Relaxed),
                    st.forwarded_local.load(Ordering::Relaxed),
                    st.forwarded_remote.load(Ordering::Relaxed),
                    st.wal_frames.load(Ordering::Relaxed),
                );
            }
            let (steered, steer_drops) = match &shared_rss_steer {
                Some(s) => (s.steered_frames(), s.steered_drops()),
                None => (0, 0),
            };
            let mut s = MetalSerial::new();
            let _ = writeln!(
                s,
                "[{tag}] RSS summary:{summary} steered={steered} steer_drops={steer_drops}"
            );

            acpi_poweroff
        },
    );

    // SAFETY: All APs parked, watchdog disarmed, and NVMe WAL flushed.
    unsafe { finalize_power_off(acpi_powered_off, tag) }
}

#[allow(clippy::too_many_arguments)]
fn build_node_runtime_info(
    service_name: &str,
    arch_label: &str,
    nic_driver: &str,
    uptime_ms: u64,
    unix_secs: u64,
    cores: u16,
    wal0: &ClusterWalStore,
    net_rx0: u64,
    net_tx0: u64,
    net_drops0: u64,
    app_reqs0: u64,
    core_stats: &[RssCoreStats],
) -> NodeRuntimeInfo {
    let mut nvme = wal0.inspect();
    let mut total_rx = net_rx0;
    let mut total_tx = net_tx0;
    let mut total_drops = net_drops0;
    let mut total_app_reqs = app_reqs0;
    for st in core_stats.iter().skip(1) {
        total_rx = total_rx.saturating_add(st.rx_packets.load(Ordering::Relaxed));
        total_tx = total_tx.saturating_add(st.tx_packets.load(Ordering::Relaxed));
        total_drops = total_drops.saturating_add(st.tx_drops.load(Ordering::Relaxed));
        total_app_reqs = total_app_reqs.saturating_add(st.app_requests.load(Ordering::Relaxed));
        nvme.wal_frames = nvme
            .wal_frames
            .saturating_add(st.wal_frames.load(Ordering::Relaxed));
        nvme.wal_bytes = nvme
            .wal_bytes
            .saturating_add(st.wal_bytes.load(Ordering::Relaxed));
        let ap_last = st.last_fua_us.load(Ordering::Relaxed);
        if ap_last > 0 {
            nvme.last_fua_us = ap_last;
        }
        nvme.max_fua_us = nvme.max_fua_us.max(st.max_fua_us.load(Ordering::Relaxed));
    }
    NodeRuntimeInfo {
        runtime: String::from("glommio-metal"),
        service_name: String::from(service_name),
        arch: String::from(arch_label),
        nic_driver: String::from(nic_driver),
        uptime_ms,
        unix_secs,
        cores,
        nvme: NvmeInspect {
            enabled: nvme.enabled,
            wal_frames: nvme.wal_frames,
            wal_bytes: nvme.wal_bytes,
            last_fua_us: nvme.last_fua_us,
            max_fua_us: nvme.max_fua_us,
        },
        net_rx_packets: total_rx,
        net_tx_packets: total_tx,
        net_tx_drops: total_drops,
        app_requests: total_app_reqs,
    }
}

fn refresh_admin_cache<P: PartitionState>(
    engine: &ClusterEngine<P>,
    runtime: &NodeRuntimeInfo,
    cache: &SharedAdminCache,
) {
    let cfg = &engine.config().admin;
    let cluster_path = cfg.cluster_path();
    let metrics_path = cfg.metrics_path();
    let health_path = cfg.health_path();
    let cluster_json = engine
        .handle_admin_http(&cluster_path, runtime)
        .map_or_else(Vec::new, |(_, _, b)| b);
    let metrics_text = engine
        .handle_admin_http(&metrics_path, runtime)
        .map_or_else(Vec::new, |(_, _, b)| b);
    let health_json = engine
        .handle_admin_http(&health_path, runtime)
        .map_or_else(Vec::new, |(_, _, b)| b);
    cache.store(Arc::new(AdminResponses {
        cluster_json,
        metrics_text,
        health_json,
    }));
}

#[allow(clippy::too_many_arguments)]
fn complete_core0_persist_then_respond<P: PartitionState>(
    engine: &mut ClusterEngine<P>,
    wal: &mut ClusterWalStore,
    actions: Vec<ClusterAction>,
    remaining: &mut Vec<ClusterAction>,
    tablet_id: u32,
    epoch: u64,
    lsn: u64,
    response: AppResponse,
) -> AppResponse {
    let mut wal_payload = None;
    for act in actions {
        match act {
            ClusterAction::PersistTabletWal { payload, .. } => {
                wal_payload = Some(payload);
            }
            other => remaining.push(other),
        }
    }
    let ok = if wal.has_local_disk() {
        wal_payload
            .as_deref()
            .is_none_or(|p| wal.persist_tablet_wal(tablet_id, epoch, lsn, p, now().as_nanos()))
    } else {
        true
    };
    if !ok {
        engine.abort_staged_write(tablet_id, lsn, false);
        return AppResponse::error_json("503 Service Unavailable", "wal_persist_failed");
    }
    match engine.commit_staged_write(tablet_id, epoch, lsn, now().as_nanos()) {
        Ok(_) => response,
        Err(err) => AppResponse::error_json("503 Service Unavailable", err),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_actions<P: PartitionState>(
    actions: &mut Vec<ClusterAction>,
    transport: &MetalControlTransport,
    wal: &mut ClusterWalStore,
    s3_enabled: bool,
    s3_tx: &MetalSender<S3Job>,
    s3_inflight: &mut usize,
    shard_txs: &[MetalSender<ShardMsg>],
    reply_txs: &[MetalSender<ForwardDone>],
    core0_pending_durable: &mut BTreeMap<u64, PendingMetalDurableS3>,
    ap_fallback_wal_flags: &mut BTreeMap<u64, bool>,
    engine: &mut ClusterEngine<P>,
    now_ms: u64,
    now_us: u64,
) {
    let batch: Vec<ClusterAction> = core::mem::take(actions);

    // Pass 1: durably persist Raft & tablet WAL frames BEFORE transmitting any
    // outbound Raft RPCs (Raft Persist-Before-Send durability invariant).
    // Fail closed: if a hardware WAL disk is present and `persist_raft_state`
    // fails, suppress outbound `SendRaftUdp` packets for this batch.
    let mut raft_persist_ok = true;
    for action in &batch {
        match action {
            ClusterAction::PersistRaftState { bytes } => {
                if wal.has_local_disk() && !wal.persist_raft_state(bytes, now().as_nanos()) {
                    raft_persist_ok = false;
                }
            }
            ClusterAction::PersistTabletWal {
                tablet_id,
                epoch,
                lsn,
                payload,
            } => {
                let _ = wal.persist_tablet_wal(*tablet_id, *epoch, *lsn, payload, now().as_nanos());
            }
            _ => {}
        }
    }

    // Pass 2: transmit control envelopes, shard commands, and S3 jobs.
    let mut deferred_followups: Vec<ClusterAction> = Vec::new();
    for action in batch {
        match action {
            ClusterAction::PersistRaftState { .. }
            | ClusterAction::PersistTabletWal { .. }
            | ClusterAction::CompactTabletWal { .. } => {}
            ClusterAction::SendSwimUdp { to, payload } => {
                let _ = transport.send_nonblocking(
                    ControlEnvelope {
                        channel: ControlChannel::Swim,
                        to_node: None,
                        to_addr: to,
                        payload,
                    },
                    now_ms,
                    now_us,
                );
            }
            ClusterAction::SendHandoff { to, payload } => {
                let _ = transport.send_nonblocking(
                    ControlEnvelope {
                        channel: ControlChannel::Handoff,
                        to_node: None,
                        to_addr: to,
                        payload,
                    },
                    now_ms,
                    now_us,
                );
            }
            ClusterAction::SendRaftUdp { to, payload } => {
                if !raft_persist_ok {
                    continue;
                }
                let _ = transport.send_nonblocking(
                    ControlEnvelope {
                        channel: ControlChannel::Raft,
                        to_node: None,
                        to_addr: to,
                        payload,
                    },
                    now_ms,
                    now_us,
                );
            }
            ClusterAction::RequestShardSnapshot {
                target_core,
                tablet_id,
                epoch,
                for_drain_epoch,
            } => {
                if let Some(tx) = shard_txs.get(target_core) {
                    let _ = tx.try_send(ShardMsg::RequestSnapshot {
                        tablet_id,
                        epoch,
                        for_drain_epoch,
                    });
                }
            }
            ClusterAction::InstallShardSnapshot {
                target_core,
                tablet_id,
                raw_snapshot,
                s3_key,
                s3_etag,
            } => {
                if let Some(tx) = shard_txs.get(target_core) {
                    let _ = tx.try_send(ShardMsg::InstallSnapshot {
                        tablet_id,
                        raw_snapshot,
                        s3_key,
                        s3_etag,
                    });
                }
            }
            ClusterAction::MarkShardCheckpointed {
                target_core,
                tablet_id,
                lsn,
                s3_key,
                s3_etag,
            } => {
                if let Some(tx) = shard_txs.get(target_core) {
                    let _ = tx.try_send(ShardMsg::MarkCheckpointed {
                        tablet_id,
                        lsn,
                        s3_key,
                        s3_etag,
                    });
                }
            }
            ClusterAction::DropShardTablet {
                target_core,
                tablet_id,
            } => {
                if let Some(tx) = shard_txs.get(target_core) {
                    let _ = tx.try_send(ShardMsg::DropTablet { tablet_id });
                }
            }
            ClusterAction::S3PutTabletSnapshot {
                tablet_id,
                epoch: _,
                lsn: _,
                key,
                bytes,
                for_drain_epoch,
            } => {
                if s3_enabled {
                    let _ = s3_tx.try_send(S3Job::Put {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                    });
                    *s3_inflight += 1;
                } else {
                    let len = bytes.len() as u64;
                    deferred_followups.extend(engine.on_s3_put_complete(
                        tablet_id,
                        key,
                        None,
                        len,
                        0,
                        for_drain_epoch,
                        false,
                        Some(String::from("S3 client unavailable")),
                        now().as_nanos(),
                    ));
                }
            }
            ClusterAction::S3GcTabletSnapshots {
                prefix,
                confirmed_key,
                retain_count,
                ..
            } => {
                if s3_enabled
                    && s3_tx
                        .try_send(S3Job::GcSnapshots {
                            prefix,
                            confirmed_key,
                            retain_count,
                        })
                        .is_ok()
                {
                    *s3_inflight += 1;
                }
            }
            ClusterAction::CompleteDurableS3Write(done) => {
                if done.target_core == 0 {
                    let pending = core0_pending_durable.remove(&done.durable_write_id);
                    let resp = if !done.ok {
                        let msg = done.error.as_deref().unwrap_or("s3_durable_write_failed");
                        AppResponse::error_json("503 Service Unavailable", msg)
                    } else if wal.has_local_disk()
                        && !wal.persist_tablet_wal(
                            done.tablet_id,
                            done.epoch,
                            done.lsn,
                            &done.wal_payload,
                            now().as_nanos(),
                        )
                    {
                        engine.abort_staged_write(done.tablet_id, done.lsn, false);
                        AppResponse::error_json("503 Service Unavailable", "wal_persist_failed")
                    } else {
                        match engine.commit_staged_durable_s3(
                            done.tablet_id,
                            done.epoch,
                            done.lsn,
                            done.key,
                            done.etag,
                            now().as_nanos(),
                        ) {
                            Ok(_) => pending.as_ref().map_or_else(
                                || AppResponse::ok_json(b"{\"ok\":true}".to_vec()),
                                |p| p.response.clone(),
                            ),
                            Err(err) => AppResponse::error_json("503 Service Unavailable", err),
                        }
                    };
                    if let Some(p) = pending
                        && let Some(rtx) = reply_txs.get(p.reply_core)
                    {
                        let _ = rtx.try_send(ForwardDone::new(p.token, resp));
                    }
                } else {
                    let needs_fb = ap_fallback_wal_flags
                        .remove(&done.durable_write_id)
                        .unwrap_or(false);
                    let fallback_wal_ok = if done.ok && needs_fb {
                        Some(if wal.has_local_disk() {
                            wal.persist_tablet_wal(
                                done.tablet_id,
                                done.epoch,
                                done.lsn,
                                &done.wal_payload,
                                now().as_nanos(),
                            )
                        } else {
                            true
                        })
                    } else {
                        None
                    };
                    if let Some(stx) = shard_txs.get(done.target_core) {
                        let _ = stx.try_send(ShardMsg::DurableS3Complete {
                            durable_write_id: done.durable_write_id,
                            tablet_id: done.tablet_id,
                            epoch: done.epoch,
                            lsn: done.lsn,
                            key: done.key,
                            etag: done.etag,
                            ok: done.ok,
                            error: done.error,
                            fallback_wal_ok,
                        });
                    }
                }
            }
            ClusterAction::S3HydrateTablet {
                tablet_id,
                epoch: _,
                prefix,
            } => {
                if s3_enabled {
                    let _ = s3_tx.try_send(S3Job::Hydrate { tablet_id, prefix });
                    *s3_inflight += 1;
                } else {
                    deferred_followups.extend(engine.on_s3_hydrate_complete(
                        tablet_id,
                        None,
                        None,
                        None,
                        0,
                        true,
                        None,
                        now().as_nanos(),
                    ));
                }
            }
        }
    }
    if !deferred_followups.is_empty() {
        for act in deferred_followups {
            match act {
                ClusterAction::SendRaftUdp { to, payload } => {
                    let _ = transport.send_nonblocking(
                        ControlEnvelope {
                            channel: ControlChannel::Raft,
                            to_node: None,
                            to_addr: to,
                            payload,
                        },
                        now_ms,
                        now_us,
                    );
                }
                ClusterAction::InstallShardSnapshot {
                    target_core,
                    tablet_id,
                    raw_snapshot,
                    s3_key,
                    s3_etag,
                } => {
                    if let Some(tx) = shard_txs.get(target_core) {
                        let _ = tx.try_send(ShardMsg::InstallSnapshot {
                            tablet_id,
                            raw_snapshot,
                            s3_key,
                            s3_etag,
                        });
                    }
                }
                ClusterAction::MarkShardCheckpointed {
                    target_core,
                    tablet_id,
                    lsn,
                    s3_key,
                    s3_etag,
                } => {
                    if let Some(tx) = shard_txs.get(target_core) {
                        let _ = tx.try_send(ShardMsg::MarkCheckpointed {
                            tablet_id,
                            lsn,
                            s3_key,
                            s3_etag,
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

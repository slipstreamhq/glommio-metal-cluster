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
pub mod pg;
mod rss;
pub mod service;
mod wal;

pub use crate::service::{
    MetalAsyncService, MetalS3Client, OwnedServiceRequest, ServiceBootContext, ServiceResponse,
    run_uefi_service,
};
pub use glommio_metal_net::{MetalDnsResolver, rustls::ClientConfig};
pub use glommio_metal_runtime::boot::MetalSerial;

use alloc::{collections::BTreeMap, format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    fmt::Write as _,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    panic::PanicInfo,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use glommio_cluster_inspect::{AdminMode, AdminRoute, NvmeInspect};
pub use glommio_metal_cluster_core::{
    AppContext, AppOutcome, AppRequest, AppResponse, ClusterAction, ClusterBootConfig,
    ClusterEngine, KeyRoute, KvApp, KvPartition, LocalShardEngine, MetalApp, NodeRuntimeInfo,
    PartitionHandle, PartitionState, ShardEffect, ShardTopologySnapshot, SimAppCluster,
};
#[cfg(target_arch = "x86_64")]
use glommio_metal_drivers::PciIoPortAccess;
pub use glommio_metal_drivers::IoTopologyPolicy;
use glommio_metal_drivers::{
    DEFAULT_NVME_DMA_PAGES, EcamRegion, MetalBlockDevice, MetalDevices, PciBusAccess, ProbeConfig,
    collect_pci_mmio_ranges, install_nvme_crash_hook, read_crash_sector, update_crash_uptime_ms,
};
pub use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
use glommio_metal_net::{
    ConnTimeoutConfig, HttpServerConfig, IpChange, MetalAwsTokenRefresher, MetalHttpClient,
    MetalHttpClientConfig, MetalHttpRequest, MetalHttpWsServer, MetalNetPool, MetalNetStack,
    MetalNetWorkerSpec, MetalUdpArpGuard, MetalUdpSocket, MetalWallClock, NetStackConfig,
    RssSteerConfig, aws_credentials_to_s3_provider, build_tls13_client_config_webpki,
    calibrate_clock_from_response_date,
    cloud_auth_core::{
        AwsAuthConfig, AwsCredentials, AwsCredentialsBackend, AwsCredentialsClient,
        DEFAULT_IMDS_ENDPOINT,
    },
    refresh_crypto_features,
    s3_core::{ObjectStore, PutCondition, S3Client, S3CoreConfig},
    seed_metal_rng,
    smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Address},
};
pub use glommio_metal_runtime::glommio_metal_shardheap::shardheap::ShardAlloc;
use glommio_metal_runtime::{
    MetalReceiver, MetalSender, MetalTakeCell, ShardHeapHooks,
    boot::{
        MetalBootConfig, MetalEarlyBoot, ShardContext, acpi_power_info,
        power_button_pressed, system_power_off,
    },
    device_irq_vector, metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};

use crate::{
    rss::{
        AdminResponses, Core0Cmd, ForwardDone, ForwardJob, RssCoreStats, ShardMsg,
        SharedAdminCache, wait_net_or_channels,
    },
    wal::ClusterWalStore,
};

/// Initial fallback UTC Unix timestamp before IMDSv2 HTTP `Date` calibration.
const FALLBACK_UNIX_SECS: u64 = 1_766_000_000;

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

/// Defines `#[global_allocator]`, `#[panic_handler]`, and the UEFI `efi_main`
/// entry point for any [`MetalApp`] in one line.
#[macro_export]
macro_rules! metal_node_main {
    ($app:ty) => {
        $crate::metal_node_main!($app, $crate::MetalNodeConfig::default());
    };
    ($app:ty, $cfg:expr) => {
        #[global_allocator]
        static GLOBAL_ALLOC: $crate::ShardAlloc = $crate::ShardAlloc::new();

        #[cfg(not(test))]
        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
            // SAFETY: Privileged bare-metal execution after UEFI entry.
            unsafe { $crate::handle_panic(info, ($cfg).log_tag) }
        }

        /// UEFI firmware entry point generated by `glommio_metal_node::metal_node_main!`.
        ///
        /// # Safety
        /// Must only be invoked by UEFI firmware with valid `image_handle` and `system_table`.
        #[unsafe(no_mangle)]
        pub unsafe extern "efiapi" fn efi_main(
            image_handle: $crate::Handle,
            system_table: *const $crate::SystemTable,
        ) -> $crate::Status {
            // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
            unsafe { $crate::run_uefi_app::<$app>(image_handle, system_table, $cfg) }
        }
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
    Stop,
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
    let mut wal = ClusterWalStore::open_worker_slice(wal_dev, shard_id, shared.total_wal_slices);
    let mut stack = net_spec.into_stack();

    let mut staged_msg: Option<ShardMsg> = None;
    let mut staged_done: Option<ForwardDone> = None;

    // Phase A: Immediately poll this core's hardware RSS NIC queue so any DHCPv4,
    // IMDSv2, S3, or SWIM/Raft frames hashed onto this queue are steered to Core 0
    // while Core 0 completes DHCPv4 + IMDSv2 bootstrap.
    let (cfg, initial_topo) = loop {
        let polled = stack.poll_ingress();
        let (_, flush_changed) = stack.flush_egress();
        let mut init_payload: Option<(ClusterBootConfig, Arc<ShardTopologySnapshot>)> = None;
        let mut stop = false;
        while let Some(msg) = staged_msg.take().or_else(|| shard_rx.try_recv().ok()) {
            match msg {
                ShardMsg::Init { cfg, initial_topo } => {
                    init_payload = Some((cfg, initial_topo));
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
        if let Some(pair) = init_payload {
            break pair;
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
    // App HTTP (:8080) listener, and cached read-only Admin HTTP (:9644) listener.
    let mut app = A::default();
    let mut shard: LocalShardEngine<A::Partition> =
        LocalShardEngine::new(shard_id, shared.local_shards, (*initial_topo).clone());
    let timeouts = ConnTimeoutConfig {
        tls_handshake_ms: 3_000,
        http_header_ms: 2_500,
        write_stall_ms: 5_000,
        ws_idle_ms: 30_000,
    };
    let mut app_server = MetalHttpWsServer::new(
        stack.sockets_mut(),
        None,
        HttpServerConfig {
            http_port: cfg.app_port,
            tls_port: 0,
            http_slots: 16,
            tls_slots: 0,
            tcp_rx_buf_bytes: 32_768,
            tcp_tx_buf_bytes: 65_536,
            max_req_bytes: 16_384,
            timeouts,
            ..HttpServerConfig::default()
        },
    );
    let mut admin_server = match cfg.admin.mode {
        AdminMode::DedicatedPort { port } => Some(MetalHttpWsServer::new(
            stack.sockets_mut(),
            None,
            HttpServerConfig {
                http_port: port,
                tls_port: 0,
                http_slots: 8,
                tls_slots: 0,
                tcp_rx_buf_bytes: 16_384,
                tcp_tx_buf_bytes: 65_536,
                max_req_bytes: 8_192,
                timeouts,
                ..HttpServerConfig::default()
            },
        )),
        AdminMode::SharedPort | AdminMode::Disabled => None,
    };

    let mut app_requests: u64 = 0;
    let mut forwarded_local: u64 = 0;
    let mut forwarded_remote: u64 = 0;
    let mut logged_first_req = false;
    let mut last_tick_ms: u64 = 0;
    let mut last_stats_ms: u64 = 0;
    let mut pending_effects: Vec<ShardEffect> = Vec::with_capacity(32);
    let mut meta_coalesce: BTreeMap<u32, (u64, bool, u64)> = BTreeMap::new();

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
            let _ = app_server.complete_deferred(
                done.token,
                done.status,
                done.content_type,
                &done.body,
            );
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
                    pending_effects.extend(effs);
                    match outcome {
                        AppOutcome::Respond(resp) => {
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone {
                                    token,
                                    status: resp.status,
                                    content_type: resp.content_type,
                                    body: resp.body,
                                });
                            }
                        }
                        AppOutcome::Forward { owner_http_addr, .. } => {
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
                            if let Some(rtx) = shared.reply_txs.get(reply_core) {
                                let _ = rtx.try_send(ForwardDone {
                                    token,
                                    status: "503 Service Unavailable",
                                    content_type: "application/json",
                                    body: b"{\"error\":\"shard_routing_changed\"}\n".to_vec(),
                                });
                            }
                        }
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
                            dirty: false,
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
                let mut app_req = AppRequest::new(
                    req.method,
                    req.path,
                    req.raw_path,
                    req.body,
                );
                if has_header_truthy(req.headers_raw, "x-glommio-forwarded") {
                    app_req.forwarded = true;
                }
                if has_header_truthy(req.headers_raw, "x-glommio-no-forward") {
                    app_req.no_forward = true;
                }
                let (outcome, effs) = shard.dispatch_http(&mut app, &app_req, now().as_nanos());
                pending_effects.extend(effs);
                match outcome {
                    AppOutcome::Respond(resp) => {
                        responder.respond(
                            resp.status,
                            resp.content_type,
                            &resp.body,
                            req.keep_alive,
                        );
                    }
                    AppOutcome::ForwardLocalCore { target_core, .. } => {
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
                        lsn,
                        payload,
                    } => {
                        if wal.has_local_disk() {
                            wal.persist_tablet_wal(tablet_id, lsn, &payload, eff_ns);
                        } else {
                            let _ = shared.core0_cmd_tx.try_send(Core0Cmd::FallbackWalWrite {
                                tablet_id,
                                lsn,
                                payload,
                            });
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

fn respond_cached_admin(
    route: AdminRoute,
    cached: &AdminResponses,
    responder: &mut glommio_metal_net::HttpResponder<'_>,
    keep_alive: bool,
) {
    match route {
        AdminRoute::Cluster => {
            responder.respond("200 OK", "application/json", &cached.cluster_json, keep_alive);
        }
        AdminRoute::Metrics => {
            responder.respond(
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &cached.metrics_text,
                keep_alive,
            );
        }
        AdminRoute::Health => {
            responder.respond("200 OK", "application/json", &cached.health_json, keep_alive);
        }
    }
}

async fn fetch_imds_boot_config(
    http: &MetalHttpClient,
    clock: &MetalWallClock,
    watchdog: &mut Option<glommio_metal_drivers::I6300esbWatchdog>,
    retries: u32,
    tag: &str,
) -> (ClusterBootConfig, bool) {
    let timeout = Duration::from_millis(1_600);
    let max_attempts = retries.max(1);
    let mut tok = None;
    for attempt in 0..max_attempts {
        if let Some(wdt) = watchdog.as_mut() {
            wdt.pet();
        }
        match http
            .send(MetalHttpRequest {
                method: String::from("PUT"),
                url: format!("{DEFAULT_IMDS_ENDPOINT}/latest/api/token"),
                headers: vec![(
                    String::from("x-aws-ec2-metadata-token-ttl-seconds"),
                    String::from("21600"),
                )],
                body: Vec::new(),
                timeout,
                max_response_bytes: 4096,
            })
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                tok = Some(resp);
                break;
            }
            Err(err) => {
                let mut s = MetalSerial::new();
                let _ = writeln!(s, "[{tag}] IMDSv2 attempt {attempt} err: {err}");
                if attempt + 1 < max_attempts {
                    sleep(Duration::from_millis(200)).await;
                }
            }
            Ok(resp) => {
                let mut s = MetalSerial::new();
                let _ = writeln!(s, "[{tag}] IMDSv2 attempt {attempt} status={}", resp.status);
                if attempt + 1 < max_attempts {
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    let Some(tok) = tok else {
        return (ClusterBootConfig::default(), false);
    };
    if let Some(calibrated) = calibrate_clock_from_response_date(clock, &tok.headers) {
        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[{tag}] calibrated UTC clock from IMDSv2 Date header: unix={calibrated}"
        );
    }
    let token = String::from_utf8_lossy(&tok.body).trim().into();
    let token_hdr = vec![(String::from("x-aws-ec2-metadata-token"), token)];

    let mut cfg = match http
        .send(MetalHttpRequest {
            method: String::from("GET"),
            url: format!("{DEFAULT_IMDS_ENDPOINT}/latest/user-data"),
            headers: token_hdr.clone(),
            body: Vec::new(),
            timeout,
            max_response_bytes: 64 * 1024,
        })
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let text = String::from_utf8_lossy(&resp.body);
            ClusterBootConfig::parse_user_data(&text)
        }
        _ => ClusterBootConfig::default(),
    };

    if let Ok(az_resp) = http
        .send(MetalHttpRequest {
            method: String::from("GET"),
            url: format!("{DEFAULT_IMDS_ENDPOINT}/latest/meta-data/placement/availability-zone"),
            headers: token_hdr,
            body: Vec::new(),
            timeout,
            max_response_bytes: 1024,
        })
        .await
        && (200..300).contains(&az_resp.status)
    {
        let az_raw = String::from_utf8_lossy(&az_resp.body);
        let az = az_raw.trim();
        if !az.is_empty() && cfg.az == "local" {
            cfg.az = String::from(az);
        }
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

async fn s3_worker_task(
    s3: S3Client<
        MetalHttpClient,
        MetalWallClock,
        MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
    >,
    mut rx: MetalReceiver<S3Job>,
    done_tx: MetalSender<S3Done>,
) {
    while let Some(job) = rx.recv().await {
        match job {
            S3Job::Stop => break,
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
            S3Job::Hydrate { tablet_id, prefix } => {
                let t0_ns = now().as_nanos();
                let res: Result<
                    Option<(String, String, Vec<u8>)>,
                    glommio_metal_net::s3_core::ObjectStoreError,
                > = async {
                    let mut list = s3.list_prefix(&prefix).await?;
                    list.sort_by(|a, b| a.key.cmp(&b.key));
                    let Some(latest) = list.pop() else {
                        return Ok(None);
                    };
                    let obj = s3.get(&latest.key).await?;
                    Ok(Some((latest.key, obj.etag, obj.bytes)))
                }
                .await;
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

fn map_status_code(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        201 => "201 Created",
        204 => "204 No Content",
        400 => "400 Bad Request",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        503 => "503 Service Unavailable",
        _ => "502 Bad Gateway",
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
                let url = format!("http://{owner_addr}{raw_path}");
                let req = MetalHttpRequest {
                    method,
                    url,
                    headers: vec![(String::from("x-glommio-forwarded"), String::from("1"))],
                    body,
                    timeout: Duration::from_secs(2),
                    max_response_bytes: 64 * 1024,
                };
                let done = match http.send(req).await {
                    Ok(resp) => ForwardDone {
                        token,
                        status: map_status_code(resp.status),
                        content_type: map_content_type(&resp.headers),
                        body: resp.body,
                    },
                    Err(err) => ForwardDone {
                        token,
                        status: "502 Bad Gateway",
                        content_type: "application/json",
                        body: format!("{{\"error\":\"forward_failed\",\"detail\":\"{err}\"}}\n")
                            .into_bytes(),
                    },
                };
                fwd_inflight.set(fwd_inflight.get().saturating_sub(1));
                if let Some(tx) = reply_txs.get(reply_core) {
                    let _ = tx.try_send(done);
                }
            }
        }
    }
}

#[inline]
fn has_header_truthy(headers_raw: &str, name: &str) -> bool {
    headers_raw.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case(name)
                && matches!(v.trim(), "1" | "true" | "TRUE" | "yes")
        } else {
            false
        }
    })
}

#[inline]
fn to_smol_endpoint(addr: SocketAddr) -> Option<IpEndpoint> {
    match addr {
        SocketAddr::V4(v4) => Some(IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(v4.ip().octets())),
            v4.port(),
        )),
        SocketAddr::V6(_) => None,
    }
}

#[inline]
fn from_smol_endpoint(ep: IpEndpoint) -> Option<SocketAddr> {
    match ep.addr {
        IpAddress::Ipv4(v4) => Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(v4.octets()),
            ep.port,
        ))),
    }
}

/// Parks Core 0 via `wait_net_or_channels` strictly when no sibling Core-0
/// async worker (`s3_inflight == 0 && fwd_inflight == 0`) can borrow `net`.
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
    let tag = node_cfg.log_tag;

    // 1. Exit UEFI Boot Services, parse ACPI (MADT/SRAT/MCFG/FADT/DSDT), install `shardheap`.
    // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
    let early = unsafe {
        MetalEarlyBoot::enter_uefi(
            image_handle,
            system_table,
            ShardHeapHooks,
            MetalBootConfig::default(),
        )
    };
    let mut serial = MetalSerial::new();
    let _ = writeln!(serial, "[{tag}] entered efi_main");
    if let Some(pwr) = acpi_power_info() {
        let _ = writeln!(
            serial,
            "[{tag}] ACPI power: pm1a_evt={:#x} pm1a_cnt={:#x} slp_typa={:?}",
            pwr.pm1a_evt_blk, pwr.pm1a_cnt_blk, pwr.slp_typa
        );
    }

    // 2. Enumerate PCIe devices (ACPI MCFG ECAM or x86_64 Type-1 I/O ports fallback).
    let pci = if let Some(ecam_desc) = early.mcfg().and_then(|m| m.regions().first().copied()) {
        // SAFETY: ACPI MCFG ECAM window is identity-mapped under UEFI.
        PciBusAccess::Ecam(
            unsafe { EcamRegion::new(ecam_desc, early.direct_map()) }.expect("map ECAM"),
        )
    } else {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: CPL 0 on x86_64 with standard PCI Type-1 ports 0xCF8/0xCFC.
            PciBusAccess::IoPort(unsafe { PciIoPortAccess::new(7) })
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            panic!("ACPI MCFG missing (required for PCIe ECAM on non-x86_64)");
        }
    };
    let pci_devices = pci.enumerate_devices();
    let pci_mmio = collect_pci_mmio_ranges(&pci_devices);

    // 3. Activate hardened W^X page tables, calibrate TSC, and boot SMP AP cores.
    let kernel = early.harden_and_boot_smp(&pci_mmio);
    let online_cores = kernel.online_cores();
    let aps_online = kernel.aps_online();
    let _ = writeln!(
        serial,
        "[{tag}] W^X + SMP online: cores={online_cores}, ram={} MiB, pcie={}",
        kernel.free_bytes() / (1024 * 1024),
        pci_devices.len()
    );

    // 4. Policy-driven PCIe auto-probe (NIC RSS queues, per-core NVMe queues, RNG, watchdog).
    let probe_cfg = ProbeConfig::default()
        .with_initial_seed(kernel.boot_tsc())
        .with_watchdog_heartbeat_secs(node_cfg.watchdog_secs);
    let mut devices = kernel.with_frame_provider(|pages| {
        // SAFETY: All PCIe BARs mapped UC MMIO by `harden_and_boot_smp`.
        unsafe {
            MetalDevices::probe_with_policy(
                &pci,
                &pci_devices,
                kernel.direct_map(),
                pages,
                probe_cfg,
                node_cfg.io_policy,
                kernel.apic_ids(),
                device_irq_vector,
            )
        }
    });

    install_nvme_crash_hook(devices.crash_sink.take());
    #[cfg(feature = "qemu-exit")]
    glommio_metal_runtime::set_exception_exit_hook(qemu_exception_exit);

    let mut watchdog = devices.watchdog.take();
    if let Some(ref mut wdt) = watchdog {
        wdt.pet();
    }

    let nic = devices
        .nic
        .expect("no supported NIC (AWS ENA or virtio-net) found on PCIe bus");
    let nic_driver = String::from(nic.driver_name());
    let mac = nic.mac_address();
    let io_mode = devices.topology.mode.as_str();
    let net_q_count = devices.topology.net_queue_count;
    let nvme_q_count = 1 + devices.extra_nvme_queues.len();
    let _ = writeln!(
        serial,
        "[{tag}] I/O topology: mode={io_mode} net_q={net_q_count} nvme_q={nvme_q_count} cores={online_cores} nic={nic_driver} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} msix={} rss={}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        nic.msix_enabled(),
        devices.ena_rss_configured
    );

    // Hardware crypto probe + CSPRNG seeding.
    let crypto_caps = refresh_crypto_features();
    let mut seed_buf = [0u8; 24];
    seed_buf[0..8].copy_from_slice(&devices.rng_entropy.to_le_bytes());
    seed_buf[8..16].copy_from_slice(&kernel.boot_tsc().to_le_bytes());
    seed_buf[16..22].copy_from_slice(&mac);
    seed_metal_rng(&seed_buf);
    let _ = writeln!(serial, "[{tag}] crypto_caps={crypto_caps}");

    // Configure multi-queue RSS pool with Layer 3 cross-core steering for Core 0's
    // DHCPv4, outbound client replies (IMDSv2/S3/VPC forward), and SWIM/Raft UDP.
    let primary_irq_slot = devices.topology.net_irq_slots.first().copied().unwrap_or(0);
    let steer_cfg = RssSteerConfig::default_client_steering().with_extra_udp_ports([
        glommio_metal_cluster_core::DEFAULT_SWIM_PORT,
        glommio_metal_cluster_core::DEFAULT_RAFT_PORT,
        0,
        0,
    ]);
    let pool = MetalNetPool::from_devices(
        nic,
        devices.extra_nics,
        &devices.topology,
        NetStackConfig::new(devices.rng_entropy, primary_irq_slot)
            .with_fallback_ipv4(None)
            .with_rss_steer(Some(steer_cfg)),
    );
    let local_shards = pool.queue_count().min(online_cores);
    let rss_workers_count = local_shards.saturating_sub(1);

    // Materialize dedicated per-core NVMe block queues for AP RSS shards (`1..local_shards`).
    let mut ap_wal_devs: Vec<MetalTakeCell<MetalBlockDevice>> = Vec::new();
    if rss_workers_count > 0 && devices.block.is_some() && !devices.extra_nvme_queues.is_empty() {
        let mut extra_qs = devices.extra_nvme_queues;
        kernel.with_frame_provider(|pages| {
            for (idx, q) in extra_qs.drain(..).take(rss_workers_count).enumerate() {
                let lbl = format!("PCIe NVMe (AP-RSS-{})", idx + 1);
                if let Some(dev) =
                    MetalBlockDevice::from_nvme_queue(q, pages, DEFAULT_NVME_DMA_PAGES, lbl)
                {
                    ap_wal_devs.push(MetalTakeCell::new(dev));
                }
            }
        });
    }
    let total_wal_slices = if devices.block.is_some() {
        1 + ap_wal_devs.len()
    } else {
        1
    };

    // Recover prior crash record (if any) + Core 0's Raft & disjoint tablet NVMe WAL slice.
    let mut block_dev = devices.block;
    if let Some(rec) = block_dev.as_mut().and_then(read_crash_sector) {
        let _ = writeln!(
            serial,
            "[{tag}] RECOVERED PRIOR CRASH: kind={} msg=\"{}\"",
            rec.kind.as_str(),
            rec.message()
        );
    }
    let (mut wal, recovered_raft) =
        ClusterWalStore::open_primary_and_recover(block_dev, total_wal_slices);
    let _ = writeln!(
        serial,
        "[{tag}] WAL={} slices={total_wal_slices} recovered_frames={} recovered_raft={}",
        wal.label,
        wal.recovered_frames,
        recovered_raft.is_some()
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

    let arch_label = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };

    let acpi_powered_off = kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_entry_main::<A>,
        move |_ctx, bsp_shared| async move {
            let net: Rc<RefCell<MetalNetStack<'static>>> = Rc::new(RefCell::new(pool.primary));

            // Phase 1: Acquire authoritative DHCPv4 lease (AP RSS workers are already
            // polling secondary queues and steering any DHCPv4 replies to Core 0).
            let local_ip = loop {
                let (ip_opt, change) = {
                    let mut st = net.borrow_mut();
                    let polled = st.poll_ingress();
                    let _ = st.flush_egress();
                    (st.leased_ip().map(|c| c.address()), polled.ip_change)
                };
                if let Some(ref mut wdt) = watchdog {
                    wdt.pet();
                }
                if let Some(IpChange::DhcpConfigured { cidr, router }) = change {
                    let mut s = MetalSerial::new();
                    let _ = writeln!(s, "[{tag}] DHCPv4 lease: {cidr} gw={router:?}");
                }
                if let Some(ip) = ip_opt {
                    break Ipv4Addr::from(ip.octets());
                }
                sleep(Duration::from_millis(5)).await;
            };

            // Phase 2: Calibrated wall clock + WebPKI TLS 1.3 outbound HTTP client
            // (and a plaintext peer-forwarding client sharing the same Core 0 stack).
            let clock = MetalWallClock::from_unix_now_secs(FALLBACK_UNIX_SECS);
            let mut http_cfg = MetalHttpClientConfig::new();
            if let Ok(tls_cfg) = build_tls13_client_config_webpki(Arc::new(clock.clone())) {
                http_cfg = http_cfg.with_tls_config(tls_cfg);
            }
            let http_client = MetalHttpClient::new(Rc::clone(&net), http_cfg);
            let fwd_http_client =
                MetalHttpClient::new(Rc::clone(&net), MetalHttpClientConfig::new());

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
            if let Some(ref steer) = shared_rss_steer {
                steer.set_extra_udp_ports([cfg.swim_port, cfg.raft_port, 0, 0]);
            }
            let node_epoch = cfg
                .node_epoch
                .unwrap_or_else(|| clock.unix_now_secs().max(1));
            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] config (imds={imds_ok}): cluster={} node_id={:?} az={} shards={} voters={:?} seeds={} s3_bucket={} admin={:?}",
                    cfg.cluster_name,
                    cfg.node_id,
                    cfg.az,
                    local_shards,
                    cfg.initial_voters,
                    cfg.seeds.len(),
                    cfg.s3_bucket,
                    cfg.admin
                );
            }

            // Phase 4: Spawn Core-0 async S3 worker and cross-node HTTP forwarding worker.
            let s3_client = build_s3_client(&cfg, http_client, clock.clone(), tag).await;
            let (s3_tx, s3_rx) = metal_unbounded_channel::<S3Job>();
            let (s3_done_tx, mut s3_done_rx) = metal_unbounded_channel::<S3Done>();
            let s3_enabled = s3_client.is_some();
            let s3_worker =
                s3_client.map(|client| spawn_local(s3_worker_task(client, s3_rx, s3_done_tx)));
            let mut s3_inflight: usize = 0;

            let (fwd_tx, fwd_rx) = metal_unbounded_channel::<ForwardJob>();
            let fwd_inflight = Rc::new(Cell::new(0usize));
            let fwd_worker = spawn_local(forward_worker_task(
                fwd_http_client,
                fwd_rx,
                bsp_shared.reply_txs.clone(),
                Rc::clone(&fwd_inflight),
            ));

            // Phase 5: Initialize generic ClusterEngine<A::Partition>, A::default(),
            // broadcast ShardMsg::Init to AP RSS shards, and bind Core 0 sockets.
            let mut app = A::default();
            let mut engine: ClusterEngine<A::Partition> = ClusterEngine::new(
                cfg.clone(),
                local_ip,
                node_epoch,
                recovered_raft.as_deref(),
                now().as_nanos(),
            )
            .with_local_shards(local_shards);

            let initial_topo = Arc::new(engine.export_shard_topology());
            let mut last_broadcast_topo_gen = engine.topology_gen();
            let init_rt = build_node_runtime_info(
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

            for q in 1..local_shards {
                if let Some(tx) = bsp_shared.shard_txs.get(q) {
                    let _ = tx.try_send(ShardMsg::Init {
                        cfg: cfg.clone(),
                        initial_topo: Arc::clone(&initial_topo),
                    });
                }
            }

            let timeouts = ConnTimeoutConfig {
                tls_handshake_ms: 3_000,
                http_header_ms: 2_500,
                write_stall_ms: 5_000,
                ws_idle_ms: 30_000,
            };

            let (mut swim_udp, mut raft_udp, mut app_server, mut admin_server) = {
                let mut st = net.borrow_mut();
                let swim_udp = MetalUdpSocket::bind(st.sockets_mut(), cfg.swim_port, 64, 64)
                    .expect("bind SWIM UDP socket");
                let raft_udp = MetalUdpSocket::bind(st.sockets_mut(), cfg.raft_port, 64, 64)
                    .expect("bind Raft UDP socket");
                let app_server = MetalHttpWsServer::new(
                    st.sockets_mut(),
                    None,
                    HttpServerConfig {
                        http_port: cfg.app_port,
                        tls_port: 0,
                        http_slots: 16,
                        tls_slots: 0,
                        tcp_rx_buf_bytes: 32_768,
                        tcp_tx_buf_bytes: 65_536,
                        max_req_bytes: 16_384,
                        timeouts,
                        ..HttpServerConfig::default()
                    },
                );
                let admin_server = match cfg.admin.mode {
                    AdminMode::DedicatedPort { port } => Some(MetalHttpWsServer::new(
                        st.sockets_mut(),
                        None,
                        HttpServerConfig {
                            http_port: port,
                            tls_port: 0,
                            http_slots: 8,
                            tls_slots: 0,
                            tcp_rx_buf_bytes: 16_384,
                            tcp_tx_buf_bytes: 65_536,
                            max_req_bytes: 8_192,
                            timeouts,
                            ..HttpServerConfig::default()
                        },
                    )),
                    AdminMode::SharedPort | AdminMode::Disabled => None,
                };
                (swim_udp, raft_udp, app_server, admin_server)
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] READY node={} app={} ip={local_ip} mode={io_mode} shards={local_shards} swim=:{} raft=:{} app=:{} admin={:?} s3={s3_enabled}",
                    engine.node_id(),
                    app.service_name(),
                    cfg.swim_port,
                    cfg.raft_port,
                    cfg.app_port,
                    cfg.admin
                );
            }

            let mut swim_rx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(32);
            let mut raft_rx_batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(32);
            let mut swim_rx_spill: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(16);
            let mut raft_rx_spill: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(16);
            let mut arp_guard = MetalUdpArpGuard::new();
            let mut pending_actions: Vec<ClusterAction> = Vec::with_capacity(64);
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
                // 1. Poll NIC ingress (including RSS-steered frames from APs) and drain SWIM + Raft UDP.
                swim_rx_batch.clear();
                raft_rx_batch.clear();
                swim_rx_batch.append(&mut swim_rx_spill);
                raft_rx_batch.append(&mut raft_rx_spill);
                let (polled, rx_delta, net_rx, net_tx, net_drops) = {
                    let mut st = net.borrow_mut();
                    let rx_before = st.rx_packets();
                    let polled = st.poll_ingress();
                    let rx_delta = st.rx_packets().saturating_sub(rx_before);
                    while let Some(pkt) =
                        swim_udp.try_recv_in_place(st.sockets_mut(), |data, ep| {
                            from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
                        })
                    {
                        if let Some(item) = pkt {
                            swim_rx_batch.push(item);
                        }
                    }
                    while let Some(pkt) =
                        raft_udp.try_recv_in_place(st.sockets_mut(), |data, ep| {
                            from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
                        })
                    {
                        if let Some(item) = pkt {
                            raft_rx_batch.push(item);
                        }
                    }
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

                // 2. Feed inbound SWIM & Raft datagrams into ClusterEngine.
                let udp_rx_count = (swim_rx_batch.len() + raft_rx_batch.len()) as u64;
                pending_actions.clear();
                for (from, raw) in swim_rx_batch.drain(..) {
                    if let SocketAddr::V4(v4) = from {
                        arp_guard.note_peer_alive(v4.ip().octets());
                    }
                    pending_actions.extend(engine.on_swim_udp(from, &raw, now_ns));
                }
                for (from, raw) in raft_rx_batch.drain(..) {
                    if let SocketAddr::V4(v4) = from {
                        arp_guard.note_peer_alive(v4.ip().octets());
                    }
                    pending_actions.extend(engine.on_raft_udp(from, &raw, now_ns));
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
                            tablet_id,
                            lsn,
                            payload,
                        } => {
                            wal.persist_tablet_wal(tablet_id, lsn, &payload, now().as_nanos());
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
                    if let ShardMsg::HttpForward {
                        reply_core,
                        token,
                        method,
                        path,
                        raw_path,
                        body,
                        forwarded,
                        no_forward,
                    } = msg
                    {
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
                        pending_actions.extend(acts);
                        match outcome {
                            AppOutcome::Respond(resp) => {
                                if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone {
                                        token,
                                        status: resp.status,
                                        content_type: resp.content_type,
                                        body: resp.body,
                                    });
                                }
                            }
                            AppOutcome::Forward { owner_http_addr, .. } => {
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
                                if let Some(rtx) = bsp_shared.reply_txs.get(reply_core) {
                                    let _ = rtx.try_send(ForwardDone {
                                        token,
                                        status: "503 Service Unavailable",
                                        content_type: "application/json",
                                        body: b"{\"error\":\"shard_routing_changed\"}\n".to_vec(),
                                    });
                                }
                            }
                        }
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
                                snapshot_bytes.as_deref(),
                                latency_ms,
                                ok,
                                error,
                                cur_ns,
                            ));
                        }
                    }
                }

                while let Some(done) = staged_done
                    .take()
                    .or_else(|| core0_done_rx.try_recv().ok())
                {
                    had_async_done = true;
                    let _ = app_server.complete_deferred(
                        done.token,
                        done.status,
                        done.content_type,
                        &done.body,
                    );
                }

                // 4. Advance periodic ClusterEngine + MetalApp timers every 20ms.
                if uptime_ms.saturating_sub(last_tick_ms) >= 20 {
                    last_tick_ms = uptime_ms;
                    let cur_ns = now().as_nanos();
                    pending_actions.extend(engine.tick(cur_ns));
                    pending_actions.extend(engine.dispatch_app_tick(&mut app, uptime_ms, cur_ns));
                }

                // 5. Execute ClusterActions (NVMe FUA durability strictly before UDP sends,
                //    and InstallShardSnapshot strictly before topology broadcast).
                let had_actions = !pending_actions.is_empty();
                dispatch_actions(
                    &mut pending_actions,
                    &net,
                    &mut swim_udp,
                    &mut raft_udp,
                    &mut arp_guard,
                    &mut swim_rx_spill,
                    &mut raft_rx_spill,
                    &mut wal,
                    s3_enabled,
                    &s3_tx,
                    &mut s3_inflight,
                    &bsp_shared.shard_txs,
                    &mut engine,
                    uptime_ms,
                );

                // Broadcast updated topology snapshot to AP RSS shards whenever topology_gen advances.
                if local_shards > 1 && engine.topology_gen() != last_broadcast_topo_gen {
                    last_broadcast_topo_gen = engine.topology_gen();
                    let snap = Arc::new(engine.export_shard_topology());
                    for q in 1..local_shards {
                        if let Some(tx) = bsp_shared.shard_txs.get(q) {
                            let _ = tx.try_send(ShardMsg::UpdateTopology(Arc::clone(&snap)));
                        }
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
                let scan_listeners = rx_delta > udp_rx_count;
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
                            let mut app_req = AppRequest::new(
                                req.method,
                                req.path,
                                req.raw_path,
                                req.body,
                            );
                            if has_header_truthy(req.headers_raw, "x-glommio-forwarded") {
                                app_req.forwarded = true;
                            }
                            if has_header_truthy(req.headers_raw, "x-glommio-no-forward") {
                                app_req.no_forward = true;
                            }
                            let (outcome, actions) =
                                engine.dispatch_http(&mut app, &app_req, now().as_nanos());
                            app_http_actions.extend(actions);
                            match outcome {
                                AppOutcome::Respond(resp) => {
                                    responder.respond(
                                        resp.status,
                                        resp.content_type,
                                        &resp.body,
                                        req.keep_alive,
                                    );
                                }
                                AppOutcome::ForwardLocalCore { target_core, .. } => {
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
                        &net,
                        &mut swim_udp,
                        &mut raft_udp,
                        &mut arp_guard,
                        &mut swim_rx_spill,
                        &mut raft_rx_spill,
                        &mut wal,
                        s3_enabled,
                        &s3_tx,
                        &mut s3_inflight,
                        &bsp_shared.shard_txs,
                        &mut engine,
                        flush_ms,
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
                    // Drain Core-0 outbound HTTP/S3 workers BEFORE stopping AP RSS workers
                    // so any in-flight TCP reply landing on a secondary queue still steers cleanly.
                    let _ = s3_tx.try_send(S3Job::Stop);
                    if let Some(task) = s3_worker {
                        task.await;
                    }
                    let _ = fwd_tx.try_send(ForwardJob::Stop);
                    fwd_worker.await;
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
                    || udp_rx_count > 0
                    || had_async_done
                    || had_actions
                    || app_outcome.has_pending_work
                    || admin_outcome.has_pending_work
                    || !core0_shard_rx.is_empty()
                    || !core0_done_rx.is_empty()
                    || !core0_cmd_rx.is_empty();

                if s3_inflight > 0 || fwd_inflight.get() > 0 {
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

    if acpi_powered_off {
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[{tag}] clean ACPI/PSCI shutdown complete -> power off");
        // SAFETY: All APs parked, watchdog disarmed, and NVMe WAL flushed.
        unsafe { system_power_off() }
    }

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[{tag}] clean shutdown complete");
        // SAFETY: CPL 0 QEMU `isa-debug-exit`.
        unsafe { glommio_metal_runtime::boot::qemu_exit(0x10) }
    }

    #[cfg(not(feature = "qemu-exit"))]
    {
        // SAFETY: Clean shutdown on bare metal after ExitBootServices.
        unsafe { system_power_off() }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_node_runtime_info(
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
fn dispatch_actions<P: PartitionState>(
    actions: &mut Vec<ClusterAction>,
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    swim_udp: &mut MetalUdpSocket,
    raft_udp: &mut MetalUdpSocket,
    arp_guard: &mut MetalUdpArpGuard,
    swim_rx_spill: &mut Vec<(SocketAddr, Vec<u8>)>,
    raft_rx_spill: &mut Vec<(SocketAddr, Vec<u8>)>,
    wal: &mut ClusterWalStore,
    s3_enabled: bool,
    s3_tx: &MetalSender<S3Job>,
    s3_inflight: &mut usize,
    shard_txs: &[MetalSender<ShardMsg>],
    engine: &mut ClusterEngine<P>,
    now_ms: u64,
) {
    let mut deferred_followups: Vec<ClusterAction> = Vec::new();
    for action in actions.drain(..) {
        match action {
            ClusterAction::PersistRaftState { bytes } => {
                wal.persist_raft_state(&bytes, now().as_nanos());
            }
            ClusterAction::PersistTabletWal {
                tablet_id,
                lsn,
                payload,
            } => {
                wal.persist_tablet_wal(tablet_id, lsn, &payload, now().as_nanos());
            }
            ClusterAction::SendSwimUdp { to, payload } => {
                if let Some(ep) = to_smol_endpoint(to) {
                    let mut st = net.borrow_mut();
                    arp_guard.send_isolated(
                        &mut st,
                        swim_udp,
                        ep,
                        &payload,
                        now_ms,
                        |data, remote| {
                            if let Some(sa) = from_smol_endpoint(remote) {
                                swim_rx_spill.push((sa, data.to_vec()));
                            }
                        },
                    );
                }
            }
            ClusterAction::SendRaftUdp { to, payload } => {
                if let Some(ep) = to_smol_endpoint(to) {
                    let mut st = net.borrow_mut();
                    arp_guard.send_isolated(
                        &mut st,
                        raft_udp,
                        ep,
                        &payload,
                        now_ms,
                        |data, remote| {
                            if let Some(sa) = from_smol_endpoint(remote) {
                                raft_rx_spill.push((sa, data.to_vec()));
                            }
                        },
                    );
                }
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
                    if let Some(ep) = to_smol_endpoint(to) {
                        let mut st = net.borrow_mut();
                        arp_guard.send_isolated(
                            &mut st,
                            raft_udp,
                            ep,
                            &payload,
                            now_ms,
                            |data, remote| {
                                if let Some(sa) = from_smol_endpoint(remote) {
                                    raft_rx_spill.push((sa, data.to_vec()));
                                }
                            },
                        );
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
                _ => {}
            }
        }
    }
}

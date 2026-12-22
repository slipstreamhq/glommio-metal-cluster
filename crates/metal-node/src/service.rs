//! Standalone bare-metal async HTTP service host ([`MetalAsyncService`],
//! [`run_uefi_service`], and [`crate::metal_service_main!`]).
//!
//! Shares [`crate::boot_platform::MetalPlatformBoot`] with [`crate::run_uefi_app`],
//! providing full UEFI bootstrap, W^X SMP, multi-queue hardware RSS scaling
//! (`IoTopologyPolicy::Auto` with per-core ephemeral port partitioning),
//! DHCPv4, EC2 IMDSv2 `user_data`, concurrent `spawn_local` request handling
//! with bounded concurrency, cancel-safe MSI-X + cross-core channel IRQ idle
//! parking (`wait_net_or_channels`), optional `:9644/_glommio/{cluster,metrics,health}`
//! `glommio-cluster-inspect` admin inspection, and fast ACPI S5 / PSCI graceful
//! shutdown with **zero** forced Raft, SWIM, tablet, or actor-framework
//! coupling.

use alloc::{format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    fmt::Write as _,
    future::Future,
    net::{IpAddr, Ipv4Addr},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use glommio_cluster_inspect::{
    ActorInspectState, AdminConfig, AdminMode, AdminRoute, CLUSTER_INSPECT_SCHEMA_VERSION,
    ClusterInspectSnapshot, PROMETHEUS_CONTENT_TYPE, RaftInspectState, SwimMemberInspect,
    format_prometheus_metrics,
};
use glommio_metal_cluster_core::ClusterBootConfig;
use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
use glommio_metal_net::{
    ConnTimeoutConfig, HttpDeferredToken, HttpServerConfig, MetalAwsTokenRefresher,
    MetalDnsResolver, MetalHttpClient, MetalHttpWsServer, MetalNetStack, MetalNetWorkerSpec,
    MetalWallClock, RssSteerConfig,
    rustls::ClientConfig,
    s3_core::S3Client,
};
use glommio_metal_runtime::{
    MetalReceiver, MetalSender, MetalTakeCell,
    boot::{MetalSerial, ShardContext, power_button_pressed},
    glommio_core::sync::Semaphore,
    metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};
pub use http1_core::{HttpResponse as ServiceResponse, OwnedHttpRequest as OwnedServiceRequest};

use crate::{
    MetalNodeConfig, build_s3_client,
    boot_platform::{
        MetalPlatformBoot, acquire_dhcpv4_lease, build_core0_http_clients, fetch_imds_boot_meta,
        finalize_power_off,
    },
    rss::{AdminResponses, SharedAdminCache, wait_net_or_channels},
};

/// Maximum concurrent in-flight [`MetalAsyncService::handle`] tasks spawned on Core 0.
const MAX_CONCURRENT_SERVICE_REQUESTS: u64 = 32;

/// Bare-metal S3 client type available in [`ServiceBootContext`].
pub type MetalS3Client = S3Client<
    MetalHttpClient,
    MetalWallClock,
    MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
>;

/// Resources provided to [`MetalAsyncService::init`] once DHCPv4 and IMDSv2
/// boot configuration have completed on Core 0.
pub struct ServiceBootContext {
    /// Core 0's RSS-steered `smoltcp` network stack (handles outbound TCP/UDP/DNS/TLS).
    pub net: Rc<RefCell<MetalNetStack<'static>>>,
    /// Core-local DNS A-record resolver and ephemeral port allocator (automatically
    /// partitioned to Core 0's disjoint RSS ephemeral port range).
    pub dns: MetalDnsResolver,
    /// Reusable outbound HTTP/1.1 + WebPKI TLS 1.3 client.
    pub http_client: MetalHttpClient,
    /// WebPKI TLS 1.3 client config for outbound TLS / STARTTLS connections.
    pub tls_config: Option<Arc<ClientConfig>>,
    /// IMDSv2-calibrated UTC wall clock.
    pub clock: MetalWallClock,
    /// Authoritative DHCPv4 IPv4 address leased by this unikernel.
    pub local_ip: Ipv4Addr,
    /// Raw EC2 IMDSv2 `/latest/user-data` text (empty if IMDSv2 was unavailable).
    pub user_data: String,
    /// Optional S3 client initialized automatically when `s3_bucket=` is set in `user_data`.
    pub s3_client: Option<MetalS3Client>,
    /// Total online SMP CPU cores.
    pub online_cores: usize,
    /// Active hardware NIC RSS queues serving inbound HTTP `:8080`.
    pub local_shards: usize,
    /// Detected bare-metal NIC driver name (`"virtio-net"` or `"aws-ena"`).
    pub nic_driver: String,
}

impl ServiceBootContext {
    /// Looks up a `key=value` line inside `self.user_data` (ignoring comments
    /// starting with `#` and trimming whitespace).
    #[must_use]
    pub fn user_data_kv(&self, key: &str) -> Option<&str> {
        for line in self.user_data.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == key
            {
                return Some(v.trim());
            }
        }
        None
    }
}

/// Composable standalone bare-metal async HTTP service trait.
///
/// Services implementing this trait receive full concurrent `spawn_local` async
/// `.await` support inside [`Self::handle`] (for PostgreSQL queries, parallel
/// S3 object store I/O, outbound HTTP, or opt-in `actor-core` local shard
/// regions) while scaling inbound HTTP across all hardware RSS NIC queues and
/// exposing optional `:9644/_glommio/*` observability with zero forced Raft,
/// SWIM, or actor dependencies.
pub trait MetalAsyncService: Sized + 'static {
    /// Short service label reported in `:9644/_glommio/{cluster,health}`.
    fn service_name(&self) -> &'static str {
        "glommio-metal-service"
    }

    /// Initializes service state (for example opening a PostgreSQL connection
    /// or building an `S3StateStore`) after DHCPv4 and IMDSv2 complete.
    fn init(ctx: ServiceBootContext) -> impl Future<Output = Result<Self, String>>;

    /// Handles an inbound HTTP request asynchronously and concurrently.
    fn handle(&self, req: OwnedServiceRequest) -> impl Future<Output = ServiceResponse>;

    /// Optional actor-system telemetry exported on `:9644/_glommio/{cluster,metrics}`.
    fn actor_inspect(&self) -> Option<ActorInspectState> {
        None
    }

    /// Optional graceful shutdown hook invoked on ACPI powerdown / `/shutdown`
    /// after all in-flight [`Self::handle`] tasks drain and while outbound
    /// networking and AP RSS steering are still active.
    fn on_shutdown(&self) -> impl Future<Output = ()> {
        async {}
    }
}

/// Defines `#[global_allocator]`, `#[panic_handler]`, and the UEFI `efi_main`
/// entry point for any standalone [`MetalAsyncService`] in one line.
#[macro_export]
macro_rules! metal_service_main {
    ($svc:ty) => {
        $crate::metal_service_main!($svc, $crate::MetalNodeConfig::default());
    };
    ($svc:ty, $cfg:expr) => {
        #[global_allocator]
        static GLOBAL_ALLOC: $crate::ShardAlloc = $crate::ShardAlloc::new();

        #[cfg(not(test))]
        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
            // SAFETY: Privileged bare-metal execution after UEFI entry.
            unsafe { $crate::handle_panic(info, ($cfg).log_tag) }
        }

        /// UEFI firmware entry point generated by `glommio_metal_node::metal_service_main!`.
        ///
        /// # Safety
        /// Must only be invoked by UEFI firmware with valid `image_handle` and `system_table`.
        #[unsafe(no_mangle)]
        pub unsafe extern "efiapi" fn efi_main(
            image_handle: $crate::Handle,
            system_table: *const $crate::SystemTable,
        ) -> $crate::Status {
            // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
            unsafe { $crate::run_uefi_service::<$svc>(image_handle, system_table, $cfg) }
        }
    };
}

enum ServiceApMsg {
    Start {
        app_port: u16,
        admin: AdminConfig,
    },
    Stop,
}

enum ServiceWork {
    Request {
        reply_core: usize,
        token: HttpDeferredToken,
        req: OwnedServiceRequest,
    },
    Stop,
}

struct ServiceApRequest {
    reply_core: usize,
    token: HttpDeferredToken,
    req: OwnedServiceRequest,
}

struct ServiceDone {
    token: HttpDeferredToken,
    resp: ServiceResponse,
}

struct ServiceShared {
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_ctrl_rxs: Vec<MetalTakeCell<MetalReceiver<ServiceApMsg>>>,
    ap_done_rxs: Vec<MetalTakeCell<MetalReceiver<ServiceDone>>>,
    ap_idle_stop_rxs: Vec<MetalTakeCell<MetalReceiver<()>>>,
    ap_req_tx: MetalSender<ServiceApRequest>,
    admin_cache: SharedAdminCache,
    shutdown_requested: AtomicBool,
    ap_requests: Vec<AtomicU64>,
    ap_rx_packets: Vec<AtomicU64>,
    ap_tx_packets: Vec<AtomicU64>,
    ap_tx_drops: Vec<AtomicU64>,
}

fn respond_service_admin(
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
            responder.respond("200 OK", PROMETHEUS_CONTENT_TYPE, &cached.metrics_text, keep_alive);
        }
        AdminRoute::Health => {
            responder.respond("200 OK", "application/json", &cached.health_json, keep_alive);
        }
    }
}

async fn ap_service_main(ctx: ShardContext, shared: Arc<ServiceShared>) {
    let shard_id = ctx.shard_index();
    let ap_slot = shard_id.saturating_sub(1);

    let Some(net_spec) = shared.ap_net_workers.get(ap_slot).and_then(|c| c.take()) else {
        if let Some(mut stop_rx) = shared.ap_idle_stop_rxs.get(ap_slot).and_then(|c| c.take()) {
            let _ = stop_rx.recv().await;
        }
        return;
    };

    let mut ctrl_rx = shared.ap_ctrl_rxs[ap_slot].take().expect("ap ctrl_rx");
    let mut done_rx = shared.ap_done_rxs[ap_slot].take().expect("ap done_rx");
    let mut stack = net_spec.into_stack();
    let mut staged_ctrl: Option<ServiceApMsg> = None;
    let mut staged_done: Option<ServiceDone> = None;

    // Phase A: Poll this core's hardware RSS queue immediately during Core 0's
    // DHCPv4 / IMDSv2 / DB init so outbound replies steered across queues never stall.
    let (app_port, admin_cfg) = loop {
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let (_flush_ms, flush_changed) = stack.flush_egress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        match staged_ctrl.take().or_else(|| ctrl_rx.try_recv().ok()) {
            Some(ServiceApMsg::Start { app_port, admin }) => break (app_port, admin),
            Some(ServiceApMsg::Stop) => return,
            None => {}
        }
        if shared.shutdown_requested.load(Ordering::Acquire) {
            return;
        }
        if rx_delta > 0 || polled.socket_changed || flush_changed || stack.has_rx_pending() {
            yield_now().await;
        } else {
            wait_net_or_channels::<ServiceApMsg, ServiceDone, ()>(
                &mut stack,
                Duration::from_millis(20),
                &mut ctrl_rx,
                &mut staged_ctrl,
                &mut done_rx,
                &mut staged_done,
                None,
            )
            .await;
        }
    };

    let timeouts = ConnTimeoutConfig {
        tls_handshake_ms: 3_000,
        http_header_ms: 2_500,
        write_stall_ms: 5_000,
        ws_idle_ms: 30_000,
    };
    let mut server = MetalHttpWsServer::new(
        stack.sockets_mut(),
        None,
        HttpServerConfig {
            http_port: app_port,
            tls_port: 0,
            http_slots: 16,
            tls_slots: 0,
            tcp_rx_buf_bytes: 32_768,
            tcp_tx_buf_bytes: 65_536,
            max_req_bytes: 32_768,
            timeouts,
            ..HttpServerConfig::default()
        },
    );
    let mut admin_server = match admin_cfg.mode {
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

    loop {
        if let Some(ServiceApMsg::Stop) = staged_ctrl.take().or_else(|| ctrl_rx.try_recv().ok()) {
            break;
        }
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        let mut had_done = false;
        while let Some(done) = staged_done.take().or_else(|| done_rx.try_recv().ok()) {
            had_done = true;
            server.complete_deferred(
                done.token,
                done.resp.status,
                done.resp.content_type,
                &done.resp.body,
            );
        }

        let now_ms = now().as_nanos() / 1_000_000;
        let outcome = server.poll(
            stack.sockets_mut(),
            now_ms,
            rx_delta > 0,
            |req, responder| {
                #[cfg(feature = "qemu-exit")]
                if req.path == "/shutdown" {
                    shared.shutdown_requested.store(true, Ordering::Release);
                    responder.respond(
                        "200 OK",
                        "application/json",
                        br#"{"shutdown":true}"#,
                        false,
                    );
                    return;
                }
                if matches!(admin_cfg.mode, AdminMode::SharedPort)
                    && let Some(route) = admin_cfg.match_route(req.path)
                {
                    let cached = shared.admin_cache.load();
                    respond_service_admin(route, &cached, responder, req.keep_alive);
                    return;
                }
                if let Some(counter) = shared.ap_requests.get(shard_id) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                let token = responder.defer(req.keep_alive);
                let _ = shared.ap_req_tx.try_send(ServiceApRequest {
                    reply_core: shard_id,
                    token,
                    req: OwnedServiceRequest {
                        method: String::from(req.method),
                        path: String::from(req.path),
                        raw_path: String::from(req.raw_path),
                        body: req.body.to_vec(),
                    },
                });
            },
            |_, _| {},
        );
        let admin_outcome = if let Some(ref mut srv) = admin_server {
            srv.poll(
                stack.sockets_mut(),
                now_ms,
                rx_delta > 0,
                |req, responder| {
                    if let Some(route) = admin_cfg.match_route(req.path) {
                        let cached = shared.admin_cache.load();
                        respond_service_admin(route, &cached, responder, req.keep_alive);
                    } else {
                        responder.respond(
                            "404 Not Found",
                            "application/json",
                            b"{\"error\":\"admin_route_not_found\"}",
                            req.keep_alive,
                        );
                    }
                },
                |_, _| {},
            )
        } else {
            Default::default()
        };

        let (_flush_ms, flush_changed) = stack.flush_egress();
        if let Some(c) = shared.ap_rx_packets.get(shard_id) {
            c.store(stack.rx_packets(), Ordering::Relaxed);
        }
        if let Some(c) = shared.ap_tx_packets.get(shard_id) {
            c.store(stack.tx_packets(), Ordering::Relaxed);
        }
        if let Some(c) = shared.ap_tx_drops.get(shard_id) {
            c.store(stack.tx_drops(), Ordering::Relaxed);
        }

        let busy = stack.has_rx_pending()
            || rx_delta > 0
            || polled.socket_changed
            || flush_changed
            || had_done
            || outcome.has_pending_work
            || admin_outcome.has_pending_work
            || !ctrl_rx.is_empty()
            || !done_rx.is_empty();
        if busy {
            yield_now().await;
        } else {
            wait_net_or_channels::<ServiceApMsg, ServiceDone, ()>(
                &mut stack,
                Duration::from_millis(20),
                &mut ctrl_rx,
                &mut staged_ctrl,
                &mut done_rx,
                &mut staged_done,
                None,
            )
            .await;
        }
    }
}

async fn service_worker_task<S: MetalAsyncService>(
    service: Rc<S>,
    mut work_rx: MetalReceiver<ServiceWork>,
    reply_txs: Vec<MetalSender<ServiceDone>>,
    inflight: Rc<Cell<usize>>,
    completed_seq: Rc<Cell<u64>>,
) {
    let concurrency = Rc::new(Semaphore::new(MAX_CONCURRENT_SERVICE_REQUESTS));
    while let Some(work) = work_rx.recv().await {
        match work {
            ServiceWork::Stop => {
                // Wait for every spawned concurrent `handle` task to finish before
                // invoking `on_shutdown` so no task touches torn-down DB/S3/actor state.
                let _all_drained = concurrency
                    .acquire_permit(MAX_CONCURRENT_SERVICE_REQUESTS)
                    .await;
                service.on_shutdown().await;
                break;
            }
            ServiceWork::Request {
                reply_core,
                token,
                req,
            } => {
                let Ok(permit) = concurrency.acquire_static_permit(1).await else {
                    inflight.set(inflight.get().saturating_sub(1));
                    continue;
                };
                let svc = Rc::clone(&service);
                let reply_tx = reply_txs.get(reply_core).cloned();
                let inflight_ref = Rc::clone(&inflight);
                let completed_ref = Rc::clone(&completed_seq);
                spawn_local(async move {
                    let _permit = permit;
                    let resp = svc.handle(req).await;
                    inflight_ref.set(inflight_ref.get().saturating_sub(1));
                    completed_ref.set(completed_ref.get().wrapping_add(1));
                    if let Some(tx) = reply_tx {
                        let _ = tx.try_send(ServiceDone { token, resp });
                    }
                })
                .detach();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_service_admin_responses<S: MetalAsyncService>(
    service: &S,
    parsed_boot: &ClusterBootConfig,
    arch_label: &str,
    nic_driver: &str,
    local_ip: Ipv4Addr,
    app_port: u16,
    uptime_ms: u64,
    unix_secs: u64,
    online_cores: usize,
    net_rx: u64,
    net_tx: u64,
    net_drops: u64,
    shared: &ServiceShared,
) -> AdminResponses {
    let mut total_rx = net_rx;
    let mut total_tx = net_tx;
    let mut total_drops = net_drops;
    let mut total_reqs = 0u64;
    for (idx, cnt) in shared.ap_requests.iter().enumerate() {
        total_reqs = total_reqs.saturating_add(cnt.load(Ordering::Relaxed));
        if idx > 0 {
            if let Some(c) = shared.ap_rx_packets.get(idx) {
                total_rx = total_rx.saturating_add(c.load(Ordering::Relaxed));
            }
            if let Some(c) = shared.ap_tx_packets.get(idx) {
                total_tx = total_tx.saturating_add(c.load(Ordering::Relaxed));
            }
            if let Some(c) = shared.ap_tx_drops.get(idx) {
                total_drops = total_drops.saturating_add(c.load(Ordering::Relaxed));
            }
        }
    }
    let admin_port = parsed_boot.admin.effective_port(app_port).unwrap_or(0);
    let node_id = parsed_boot.resolve_node_id(IpAddr::V4(local_ip));
    let cores = online_cores.max(1) as u16;
    let admin_base_url = if admin_port > 0 {
        Some(format!("http://{local_ip}:{admin_port}"))
    } else {
        None
    };
    let snap = ClusterInspectSnapshot {
        schema_version: CLUSTER_INSPECT_SCHEMA_VERSION,
        cluster_name: parsed_boot.cluster_name.clone(),
        runtime: String::from("glommio-metal"),
        service_name: String::from(service.service_name()),
        node_id,
        node_epoch: 1,
        arch: String::from(arch_label),
        az: parsed_boot.az.clone(),
        ipv4: format!("{local_ip}"),
        app_port,
        admin_port,
        admin_prefix: parsed_boot.admin.prefix.clone(),
        swim_port: 0,
        raft_port: 0,
        uptime_ms,
        unix_secs,
        cores,
        nic_driver: String::from(nic_driver),
        s3_bucket: parsed_boot.s3_bucket.clone(),
        s3_endpoint: parsed_boot.s3_endpoint.clone(),
        raft: RaftInspectState {
            role: String::from("Standalone"),
            voters: vec![node_id],
            is_voter: true,
            ..Default::default()
        },
        members: vec![SwimMemberInspect {
            node_id,
            node_epoch: 1,
            swim_addr: format!("{local_ip}:0"),
            admin_base_url,
            status: String::from("Alive"),
            incarnation: 0,
            num_shards: cores,
            phi: None,
        }],
        topology_epoch: 0,
        num_tablets: 0,
        tablets: Vec::new(),
        nvme: Default::default(),
        s3_ops: Vec::new(),
        events: Vec::new(),
        net_rx_packets: total_rx,
        net_tx_packets: total_tx,
        net_tx_drops: total_drops,
        app_requests: total_reqs,
        actors: service.actor_inspect(),
    };
    let cluster_json = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
    let metrics_text = format_prometheus_metrics(&snap).into_bytes();
    let health_json =
        serde_json::to_vec(&snap.health(true)).unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
    AdminResponses {
        cluster_json,
        metrics_text,
        health_json,
    }
}

/// Parks Core 0 via `wait_net_or_channels` strictly when `inflight == 0`
/// (guaranteeing no Core-0 async request task can borrow `net` while parked).
#[allow(clippy::await_holding_refcell_ref)]
async fn wait_service_core0_idle(
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    budget: Duration,
    ap_req_rx: &mut MetalReceiver<ServiceApRequest>,
    staged_ap_req: &mut Option<ServiceApRequest>,
    done_rx: &mut MetalReceiver<ServiceDone>,
    staged_done: &mut Option<ServiceDone>,
) {
    let mut st = net.borrow_mut();
    wait_net_or_channels::<ServiceApRequest, ServiceDone, ()>(
        &mut st,
        budget,
        ap_req_rx,
        staged_ap_req,
        done_rx,
        staged_done,
        None,
    )
    .await;
}

/// Boots the bare-metal UEFI kernel via [`MetalPlatformBoot`], acquires DHCPv4
/// and IMDSv2 config, initializes `S`, scales inbound HTTP `:8080` across all
/// hardware RSS NIC queues with concurrent `spawn_local` request execution,
/// IRQ-parked idle waiting, and optional `:9644/_glommio/*` admin inspection,
/// running until graceful ACPI S5 / PSCI / `/shutdown` termination.
///
/// # Safety
/// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
pub unsafe fn run_uefi_service<S: MetalAsyncService>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node_cfg: MetalNodeConfig,
) -> Status {
    let tag = node_cfg.log_tag;

    // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
    let platform = unsafe {
        MetalPlatformBoot::boot_uefi(
            image_handle,
            system_table,
            node_cfg,
            RssSteerConfig::default_client_steering(),
            " (standalone async service)",
        )
    };
    let mut watchdog = platform.watchdog;
    let pci = platform.pci;
    let online_cores = platform.online_cores;
    let aps_online = platform.aps_online;
    let local_shards = platform.local_shards;
    let nic_driver = platform.nic_driver;
    let arch_label = platform.arch_label;
    let rss_workers_count = local_shards.saturating_sub(1);
    let shared_rss_steer = platform.pool.shared_rss_steer;

    // Wire cross-core channels for Core 0 + AP RSS workers.
    // Note: AP cores send incoming requests to `ap_req_tx`, which Core 0's main
    // loop drains and forwards to `work_tx` strictly after dropping `net.borrow_mut()`.
    // This guarantees zero concurrent `RefCell` borrow hazards when Core 0 parks in
    // `wait_service_core0_idle` while `inflight == 0`.
    let (ap_req_tx, mut ap_req_rx) = metal_unbounded_channel::<ServiceApRequest>();
    let (work_tx, work_rx) = metal_unbounded_channel::<ServiceWork>();
    let (core0_done_tx, mut core0_done_rx) = metal_unbounded_channel::<ServiceDone>();

    let mut reply_txs = Vec::with_capacity(local_shards);
    reply_txs.push(core0_done_tx);

    let mut ap_ctrl_txs = Vec::with_capacity(rss_workers_count);
    let mut ap_ctrl_rxs = Vec::with_capacity(rss_workers_count);
    let mut ap_done_rxs = Vec::with_capacity(rss_workers_count);
    for _ in 0..rss_workers_count {
        let (ctx_tx, ctx_rx) = metal_unbounded_channel::<ServiceApMsg>();
        let (dtx, drx) = metal_unbounded_channel::<ServiceDone>();
        ap_ctrl_txs.push(ctx_tx);
        ap_ctrl_rxs.push(MetalTakeCell::new(ctx_rx));
        reply_txs.push(dtx);
        ap_done_rxs.push(MetalTakeCell::new(drx));
    }

    let mut ap_idle_stop_txs = Vec::with_capacity(aps_online);
    let mut ap_idle_stop_rxs = Vec::with_capacity(aps_online);
    for _ in 0..aps_online {
        let (tx, rx) = metal_unbounded_channel::<()>();
        ap_idle_stop_txs.push(tx);
        ap_idle_stop_rxs.push(MetalTakeCell::new(rx));
    }

    let ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>> = platform
        .pool
        .workers
        .into_iter()
        .take(rss_workers_count)
        .map(MetalTakeCell::new)
        .collect();
    let ap_requests: Vec<AtomicU64> = (0..local_shards).map(|_| AtomicU64::new(0)).collect();
    let ap_rx_packets: Vec<AtomicU64> = (0..local_shards).map(|_| AtomicU64::new(0)).collect();
    let ap_tx_packets: Vec<AtomicU64> = (0..local_shards).map(|_| AtomicU64::new(0)).collect();
    let ap_tx_drops: Vec<AtomicU64> = (0..local_shards).map(|_| AtomicU64::new(0)).collect();

    let shared = Arc::new(ServiceShared {
        ap_net_workers,
        ap_ctrl_rxs,
        ap_done_rxs,
        ap_idle_stop_rxs,
        ap_req_tx,
        admin_cache: SharedAdminCache::new(),
        shutdown_requested: AtomicBool::new(false),
        ap_requests,
        ap_rx_packets,
        ap_tx_packets,
        ap_tx_drops,
    });

    let primary_net = platform.pool.primary;
    let acpi_powered_off = platform.kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_service_main,
        move |_ctx, bsp_shared| async move {
            let net: Rc<RefCell<MetalNetStack<'static>>> = Rc::new(RefCell::new(primary_net));

            // Phase 1: Acquire DHCPv4 lease.
            let local_ip = acquire_dhcpv4_lease(&net, &mut watchdog, tag).await;

            // Phase 2: Wall clock + WebPKI TLS 1.3 + HTTP client + DNS resolver.
            let clients = build_core0_http_clients(&net);

            // Phase 3: Fetch IMDSv2 user-data and optional S3 client.
            let imds = fetch_imds_boot_meta(
                &clients.http_client,
                &clients.clock,
                &mut watchdog,
                node_cfg.imds_retries,
                true,
                tag,
            )
            .await;
            let mut parsed_boot = ClusterBootConfig::parse_user_data(&imds.user_data);
            if let Some(az) = imds.az
                && parsed_boot.az == "local"
            {
                parsed_boot.az = az;
            }
            let app_port = parsed_boot.app_port;
            let s3_client = if parsed_boot.s3_enabled() {
                build_s3_client(
                    &parsed_boot,
                    clients.http_client.clone(),
                    clients.clock.clone(),
                    tag,
                )
                .await
            } else {
                None
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] IMDSv2={} ip={local_ip} port={app_port} admin={:?} s3={}",
                    imds.imds_ok,
                    parsed_boot.admin,
                    s3_client.is_some()
                );
            }

            // Phase 4: Initialize application service `S`.
            let boot_ctx = ServiceBootContext {
                net: Rc::clone(&net),
                dns: clients.dns,
                http_client: clients.http_client,
                tls_config: clients.tls_config,
                clock: clients.clock.clone(),
                local_ip,
                user_data: imds.user_data,
                s3_client,
                online_cores,
                local_shards,
                nic_driver: nic_driver.clone(),
            };
            let service = match S::init(boot_ctx).await {
                Ok(svc) => Rc::new(svc),
                Err(err) => panic!("[{tag}] MetalAsyncService::init failed: {err}"),
            };

            // Publish initial AdminCache snapshot for AP RSS cores before starting them.
            let init_admin = build_service_admin_responses(
                service.as_ref(),
                &parsed_boot,
                arch_label,
                &nic_driver,
                local_ip,
                app_port,
                now().as_nanos() / 1_000_000,
                clients.clock.unix_now_secs(),
                online_cores,
                0,
                0,
                0,
                &bsp_shared,
            );
            bsp_shared.admin_cache.store(Arc::new(init_admin));

            // Phase 5: Spawn Core 0 concurrent service dispatcher & start AP RSS HTTP servers.
            let inflight = Rc::new(Cell::new(0usize));
            let completed_seq = Rc::new(Cell::new(0u64));
            let worker = spawn_local(service_worker_task(
                Rc::clone(&service),
                work_rx,
                reply_txs,
                Rc::clone(&inflight),
                Rc::clone(&completed_seq),
            ));

            for tx in &ap_ctrl_txs {
                let _ = tx.try_send(ServiceApMsg::Start {
                    app_port,
                    admin: parsed_boot.admin.clone(),
                });
            }

            let timeouts = ConnTimeoutConfig {
                tls_handshake_ms: 3_000,
                http_header_ms: 2_500,
                write_stall_ms: 5_000,
                ws_idle_ms: 30_000,
            };
            let (mut app_server, mut admin_server) = {
                let mut st = net.borrow_mut();
                let app_server = MetalHttpWsServer::new(
                    st.sockets_mut(),
                    None,
                    HttpServerConfig {
                        http_port: app_port,
                        tls_port: 0,
                        http_slots: 16,
                        tls_slots: 0,
                        tcp_rx_buf_bytes: 32_768,
                        tcp_tx_buf_bytes: 65_536,
                        max_req_bytes: 32_768,
                        timeouts,
                        ..HttpServerConfig::default()
                    },
                );
                let admin_server = match parsed_boot.admin.mode {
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
                (app_server, admin_server)
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] service listening on http://{local_ip}:{app_port} (name={} cores={online_cores} shards={local_shards} admin={:?})",
                    service.service_name(),
                    parsed_boot.admin
                );
            }

            let mut staged_ap_req: Option<ServiceApRequest> = None;
            let mut staged_done: Option<ServiceDone> = None;
            let shutdown_at_ms: Cell<Option<u64>> = Cell::new(None);
            let mut last_wdt_ms = 0u64;
            let mut last_admin_refresh_ms = 0u64;
            let mut last_admin_completed_seq = 0u64;
            let mut acpi_shutdown = false;

            loop {
                let now_ms = now().as_nanos() / 1_000_000;
                if now_ms.saturating_sub(last_wdt_ms) >= 1_000 {
                    last_wdt_ms = now_ms;
                    if let Some(ref mut wdt) = watchdog {
                        wdt.pet();
                    }
                }

                // 1. Drain cross-core AP HTTP requests into Core 0's concurrent dispatcher.
                let mut had_ap_req = false;
                while let Some(ap_req) = staged_ap_req.take().or_else(|| ap_req_rx.try_recv().ok())
                {
                    had_ap_req = true;
                    inflight.set(inflight.get().saturating_add(1));
                    let _ = work_tx.try_send(ServiceWork::Request {
                        reply_core: ap_req.reply_core,
                        token: ap_req.token,
                        req: ap_req.req,
                    });
                }

                // 2. Poll Core 0 NIC ingress, complete finished deferred replies, and serve HTTP/Admin.
                let (
                    rx_delta,
                    polled,
                    had_done,
                    outcome,
                    admin_outcome,
                    flush_changed,
                    rx_pending,
                    net_rx,
                    net_tx,
                    net_drops,
                ) = {
                    let mut st = net.borrow_mut();
                    let rx_before = st.rx_packets();
                    let polled = st.poll_ingress();
                    let rx_delta = st.rx_packets().saturating_sub(rx_before);
                    let mut had_done = false;
                    while let Some(done) =
                        staged_done.take().or_else(|| core0_done_rx.try_recv().ok())
                    {
                        had_done = true;
                        app_server.complete_deferred(
                            done.token,
                            done.resp.status,
                            done.resp.content_type,
                            &done.resp.body,
                        );
                    }
                    let rx_snap = st.rx_packets();
                    let tx_snap = st.tx_packets();
                    let drops_snap = st.tx_drops();
                    let outcome = app_server.poll(
                        st.sockets_mut(),
                        now_ms,
                        rx_delta > 0,
                        |req, responder| {
                            #[cfg(feature = "qemu-exit")]
                            if req.path == "/shutdown" {
                                bsp_shared.shutdown_requested.store(true, Ordering::Release);
                                responder.respond(
                                    "200 OK",
                                    "application/json",
                                    br#"{"shutdown":true}"#,
                                    false,
                                );
                                return;
                            }
                            if matches!(parsed_boot.admin.mode, AdminMode::SharedPort)
                                && let Some(route) = parsed_boot.admin.match_route(req.path)
                            {
                                let fresh = Arc::new(build_service_admin_responses(
                                    service.as_ref(),
                                    &parsed_boot,
                                    arch_label,
                                    &nic_driver,
                                    local_ip,
                                    app_port,
                                    now_ms,
                                    clients.clock.unix_now_secs(),
                                    online_cores,
                                    rx_snap,
                                    tx_snap,
                                    drops_snap,
                                    &bsp_shared,
                                ));
                                bsp_shared.admin_cache.store(Arc::clone(&fresh));
                                respond_service_admin(route, &fresh, responder, req.keep_alive);
                                return;
                            }
                            if let Some(counter) = bsp_shared.ap_requests.first() {
                                counter.fetch_add(1, Ordering::Relaxed);
                            }
                            let token = responder.defer(req.keep_alive);
                            inflight.set(inflight.get().saturating_add(1));
                            let _ = work_tx.try_send(ServiceWork::Request {
                                reply_core: 0,
                                token,
                                req: OwnedServiceRequest {
                                    method: String::from(req.method),
                                    path: String::from(req.path),
                                    raw_path: String::from(req.raw_path),
                                    body: req.body.to_vec(),
                                },
                            });
                        },
                        |_, _| {},
                    );
                    let admin_outcome = if let Some(ref mut srv) = admin_server {
                        srv.poll(
                            st.sockets_mut(),
                            now_ms,
                            rx_delta > 0,
                            |req, responder| {
                                if let Some(route) = parsed_boot.admin.match_route(req.path) {
                                    let fresh = Arc::new(build_service_admin_responses(
                                        service.as_ref(),
                                        &parsed_boot,
                                        arch_label,
                                        &nic_driver,
                                        local_ip,
                                        app_port,
                                        now_ms,
                                        clients.clock.unix_now_secs(),
                                        online_cores,
                                        rx_snap,
                                        tx_snap,
                                        drops_snap,
                                        &bsp_shared,
                                    ));
                                    bsp_shared.admin_cache.store(Arc::clone(&fresh));
                                    respond_service_admin(
                                        route,
                                        &fresh,
                                        responder,
                                        req.keep_alive,
                                    );
                                } else {
                                    responder.respond(
                                        "404 Not Found",
                                        "application/json",
                                        b"{\"error\":\"admin_route_not_found\"}",
                                        req.keep_alive,
                                    );
                                }
                            },
                            |_, _| {},
                        )
                    } else {
                        Default::default()
                    };
                    let (_flush_ms, flush_changed) = st.flush_egress();
                    (
                        rx_delta,
                        polled,
                        had_done,
                        outcome,
                        admin_outcome,
                        flush_changed,
                        st.has_rx_pending(),
                        st.rx_packets(),
                        st.tx_packets(),
                        st.tx_drops(),
                    )
                };

                // 3. Refresh `:9644/_glommio/*` admin snapshot cache on burst completion
                //    (so AP RSS cores immediately serve fresh counters) or every 150 ms.
                let cur_completed = completed_seq.get();
                let burst_settled =
                    inflight.get() == 0 && cur_completed != last_admin_completed_seq;
                if !matches!(parsed_boot.admin.mode, AdminMode::Disabled)
                    && (burst_settled || now_ms.saturating_sub(last_admin_refresh_ms) >= 150)
                {
                    last_admin_refresh_ms = now_ms;
                    last_admin_completed_seq = cur_completed;
                    let next = build_service_admin_responses(
                        service.as_ref(),
                        &parsed_boot,
                        arch_label,
                        &nic_driver,
                        local_ip,
                        app_port,
                        now_ms,
                        clients.clock.unix_now_secs(),
                        online_cores,
                        net_rx,
                        net_tx,
                        net_drops,
                        &bsp_shared,
                    );
                    bsp_shared.admin_cache.store(Arc::new(next));
                }

                // 4. Check ACPI power button or `/shutdown`.
                if power_button_pressed() {
                    acpi_shutdown = true;
                    bsp_shared.shutdown_requested.store(true, Ordering::Release);
                }
                if bsp_shared.shutdown_requested.load(Ordering::Acquire) {
                    if shutdown_at_ms.get().is_none() {
                        shutdown_at_ms.set(Some(now_ms));
                    }
                    let elapsed = now_ms.saturating_sub(shutdown_at_ms.get().unwrap_or(now_ms));
                    if acpi_shutdown || elapsed >= 80 {
                        if let Some(ref mut wdt) = watchdog {
                            wdt.disable(&pci);
                        }
                        let _ = work_tx.try_send(ServiceWork::Stop);
                        worker.await;
                        for tx in &ap_ctrl_txs {
                            let _ = tx.try_send(ServiceApMsg::Stop);
                        }
                        for tx in &ap_idle_stop_txs {
                            let _ = tx.try_send(());
                        }
                        break;
                    }
                }

                // 5. Cooperative yield or borrow-safe MSI-X + cross-core channel idle park.
                let busy = rx_pending
                    || rx_delta > 0
                    || polled.socket_changed
                    || flush_changed
                    || had_ap_req
                    || had_done
                    || outcome.has_pending_work
                    || admin_outcome.has_pending_work
                    || !ap_req_rx.is_empty()
                    || !core0_done_rx.is_empty();
                if inflight.get() > 0 {
                    if busy {
                        yield_now().await;
                    } else {
                        sleep(Duration::from_millis(1)).await;
                    }
                } else if busy {
                    yield_now().await;
                } else {
                    wait_service_core0_idle(
                        &net,
                        Duration::from_millis(20),
                        &mut ap_req_rx,
                        &mut staged_ap_req,
                        &mut core0_done_rx,
                        &mut staged_done,
                    )
                    .await;
                }
            }

            let (steered, steer_drops) = match &shared_rss_steer {
                Some(s) => (s.steered_frames(), s.steered_drops()),
                None => (0, 0),
            };
            let mut per_core = String::new();
            for (cid, cnt) in bsp_shared.ap_requests.iter().enumerate() {
                let _ = write!(per_core, " core{cid}={}", cnt.load(Ordering::Relaxed));
            }
            let mut s = MetalSerial::new();
            let _ = writeln!(
                s,
                "[{tag}] service shutdown complete (steered={steered} steer_drops={steer_drops}{per_core})"
            );
            acpi_shutdown
        },
    );

    // SAFETY: All AP cores parked, watchdog disabled, service cleanly terminated.
    unsafe { finalize_power_off(acpi_powered_off, tag) }
}

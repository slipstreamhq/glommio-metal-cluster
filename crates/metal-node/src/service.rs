//! Standalone bare-metal async HTTP service host (`MetalAsyncService`,
//! [`run_uefi_service`], and [`crate::metal_service_main!`]).
//!
//! Provides full UEFI bootstrap, W^X SMP, multi-queue hardware RSS scaling
//! (`IoTopologyPolicy::Auto`), DHCPv4, EC2 IMDSv2 `user_data`, outbound
//! `MetalDnsResolver` / `MetalTcpStream` / `MetalTlsClientStream` /
//! `MetalHttpClient` / optional `S3Client`, and fast ACPI S5 / PSCI graceful
//! shutdown with **zero** forced Raft, SWIM, tablet, or actor-framework
//! coupling.

use alloc::{format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    fmt::Write as _,
    future::Future,
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use glommio_metal_cluster_core::ClusterBootConfig;
#[cfg(target_arch = "x86_64")]
use glommio_metal_drivers::PciIoPortAccess;
use glommio_metal_drivers::{
    EcamRegion, MetalDevices, PciBusAccess, ProbeConfig, collect_pci_mmio_ranges,
    install_nvme_crash_hook,
};
use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
use glommio_metal_net::{
    ConnTimeoutConfig, HttpDeferredToken, HttpServerConfig, IpChange, MetalAwsTokenRefresher,
    MetalDnsResolver, MetalHttpClient, MetalHttpClientConfig, MetalHttpRequest, MetalHttpWsServer,
    MetalNetPool, MetalNetStack, MetalNetWorkerSpec, MetalWallClock, NetStackConfig,
    RssSteerConfig, build_tls13_client_config_webpki, calibrate_clock_from_response_date,
    cloud_auth_core::DEFAULT_IMDS_ENDPOINT,
    refresh_crypto_features,
    rustls::ClientConfig,
    s3_core::S3Client,
    seed_metal_rng,
};
use glommio_metal_runtime::{
    MetalReceiver, MetalSender, MetalTakeCell, ShardHeapHooks,
    boot::{
        MetalBootConfig, MetalEarlyBoot, MetalSerial, ShardContext, acpi_power_info,
        power_button_pressed, system_power_off,
    },
    device_irq_vector, metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};

use crate::{FALLBACK_UNIX_SECS, MetalNodeConfig, build_s3_client};

/// Bare-metal S3 client type available in [`ServiceBootContext`].
pub type MetalS3Client = S3Client<
    MetalHttpClient,
    MetalWallClock,
    MetalAwsTokenRefresher<MetalHttpClient, MetalWallClock>,
>;

/// Owned inbound HTTP request delivered to [`MetalAsyncService::handle`].
#[derive(Clone, Debug)]
pub struct OwnedServiceRequest {
    /// HTTP verb (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, ...).
    pub method: String,
    /// Request path without query string.
    pub path: String,
    /// Raw request path including query string.
    pub raw_path: String,
    /// Request payload bytes.
    pub body: Vec<u8>,
}

/// HTTP response returned by [`MetalAsyncService::handle`].
#[derive(Clone, Debug)]
pub struct ServiceResponse {
    /// HTTP status line suffix (for example `"200 OK"`, `"201 Created"`).
    pub status: &'static str,
    /// MIME content type.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Resources provided to [`MetalAsyncService::init`] once DHCPv4 and IMDSv2
/// boot configuration have completed on Core 0.
pub struct ServiceBootContext {
    /// Core 0's RSS-steered `smoltcp` network stack (handles outbound TCP/UDP/DNS/TLS).
    pub net: Rc<RefCell<MetalNetStack<'static>>>,
    /// Core-local DNS A-record resolver and ephemeral port allocator (`49_152..=65_535`).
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
/// Services implementing this trait receive full async `.await` support inside
/// [`Self::init`] and [`Self::handle`] (for PostgreSQL queries, S3 object store
/// I/O, outbound HTTP, or opt-in `actor-core` local shard regions) while
/// scaling inbound HTTP across all hardware RSS NIC queues with zero forced
/// Raft, SWIM, or actor dependencies.
pub trait MetalAsyncService: Sized + 'static {
    /// Initializes service state (for example opening a PostgreSQL connection
    /// or building an `S3StateStore`) after DHCPv4 and IMDSv2 complete.
    fn init(ctx: ServiceBootContext) -> impl Future<Output = Result<Self, String>>;

    /// Handles a single inbound HTTP request asynchronously.
    fn handle(&mut self, req: OwnedServiceRequest) -> impl Future<Output = ServiceResponse>;

    /// Optional graceful shutdown hook invoked on ACPI powerdown / `/shutdown`
    /// while outbound networking and AP RSS steering are still active.
    fn on_shutdown(&mut self) -> impl Future<Output = ()> {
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
    Start { app_port: u16 },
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

struct ServiceDone {
    token: HttpDeferredToken,
    resp: ServiceResponse,
}

struct ServiceShared {
    log_tag: &'static str,
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_ctrl_rxs: Vec<MetalTakeCell<MetalReceiver<ServiceApMsg>>>,
    ap_done_rxs: Vec<MetalTakeCell<MetalReceiver<ServiceDone>>>,
    ap_idle_stop_rxs: Vec<MetalTakeCell<MetalReceiver<()>>>,
    work_tx: MetalSender<ServiceWork>,
    inflight: AtomicU64,
    shutdown_requested: AtomicBool,
    ap_requests: Vec<AtomicU64>,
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

    // Phase A: Poll this core's hardware RSS queue immediately during Core 0's
    // DHCPv4 / IMDSv2 / DB init so outbound replies steered to Core 0 never stall.
    let app_port = loop {
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let (_flush_ms, flush_changed) = stack.flush_egress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        match ctrl_rx.try_recv() {
            Ok(ServiceApMsg::Start { app_port }) => break app_port,
            Ok(ServiceApMsg::Stop) => return,
            Err(_) => {}
        }
        if shared.shutdown_requested.load(Ordering::Acquire) {
            return;
        }
        if rx_delta > 0 || polled.socket_changed || flush_changed {
            yield_now().await;
        } else {
            sleep(Duration::from_millis(1)).await;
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

    loop {
        if let Ok(ServiceApMsg::Stop) = ctrl_rx.try_recv() {
            break;
        }
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        let mut had_done = false;
        while let Ok(done) = done_rx.try_recv() {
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
                if let Some(counter) = shared.ap_requests.get(shard_id) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                let token = responder.defer(req.keep_alive);
                shared.inflight.fetch_add(1, Ordering::AcqRel);
                let _ = shared.work_tx.try_send(ServiceWork::Request {
                    reply_core: shard_id,
                    token,
                    req: OwnedServiceRequest {
                        method: String::from(req.method),
                        path: String::from(req.path),
                        raw_path: String::from(req.raw_path),
                        body: req.body.as_bytes().to_vec(),
                    },
                });
            },
            |_, _| {},
        );
        let (_flush_ms, flush_changed) = stack.flush_egress();
        if rx_delta > 0 || polled.socket_changed || flush_changed || had_done || outcome.has_pending_work {
            yield_now().await;
        } else {
            sleep(Duration::from_millis(1)).await;
        }
    }
    let _ = shared.log_tag;
}

async fn fetch_imds_raw_user_data(
    http: &MetalHttpClient,
    clock: &MetalWallClock,
    watchdog: &mut Option<glommio_metal_drivers::I6300esbWatchdog>,
    retries: u32,
    tag: &str,
) -> (String, bool) {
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
            Err(_) | Ok(_) => {
                if attempt + 1 < max_attempts {
                    sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }
    let Some(tok) = tok else {
        return (String::new(), false);
    };
    if let Some(calibrated) = calibrate_clock_from_response_date(clock, &tok.headers) {
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[{tag}] calibrated UTC clock from IMDSv2: unix={calibrated}");
    }
    let token = String::from_utf8_lossy(&tok.body).trim().into();
    let user_data = match http
        .send(MetalHttpRequest {
            method: String::from("GET"),
            url: format!("{DEFAULT_IMDS_ENDPOINT}/latest/user-data"),
            headers: vec![(String::from("x-aws-ec2-metadata-token"), token)],
            body: Vec::new(),
            timeout,
            max_response_bytes: 64 * 1024,
        })
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            String::from_utf8_lossy(&resp.body).into_owned()
        }
        _ => String::new(),
    };
    (user_data, true)
}

async fn service_worker_task<S: MetalAsyncService>(
    mut service: S,
    mut work_rx: MetalReceiver<ServiceWork>,
    reply_txs: Vec<MetalSender<ServiceDone>>,
    shared: Arc<ServiceShared>,
) {
    while let Some(work) = work_rx.recv().await {
        match work {
            ServiceWork::Stop => {
                service.on_shutdown().await;
                break;
            }
            ServiceWork::Request {
                reply_core,
                token,
                req,
            } => {
                let resp = service.handle(req).await;
                shared.inflight.fetch_sub(1, Ordering::AcqRel);
                if let Some(tx) = reply_txs.get(reply_core) {
                    let _ = tx.try_send(ServiceDone { token, resp });
                }
            }
        }
    }
}

/// Boots the bare-metal UEFI kernel, probes hardware (`IoTopologyPolicy::Auto`),
/// acquires DHCPv4 + IMDSv2 config, initializes `S`, scales inbound HTTP `:8080`
/// across all hardware RSS NIC queues while routing outbound DB/S3/HTTP I/O
/// through Core 0's RSS-steered network stack, and runs until graceful ACPI S5 /
/// PSCI / `/shutdown` termination.
///
/// # Safety
/// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
pub unsafe fn run_uefi_service<S: MetalAsyncService>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node_cfg: MetalNodeConfig,
) -> Status {
    let tag = node_cfg.log_tag;

    // 1. Exit UEFI Boot Services, parse ACPI, install `shardheap`.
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
    let _ = writeln!(serial, "[{tag}] entered efi_main (standalone async service)");
    if let Some(pwr) = acpi_power_info() {
        let _ = writeln!(
            serial,
            "[{tag}] ACPI power: pm1a_evt={:#x} pm1a_cnt={:#x} slp_typa={:?}",
            pwr.pm1a_evt_blk, pwr.pm1a_cnt_blk, pwr.slp_typa
        );
    }

    // 2. Enumerate PCIe devices.
    let pci = if let Some(ecam_desc) = early.mcfg().and_then(|m| m.regions().first().copied()) {
        // SAFETY: ACPI MCFG ECAM window is identity-mapped under UEFI.
        PciBusAccess::Ecam(
            unsafe { EcamRegion::new(ecam_desc, early.direct_map()) }.expect("map ECAM"),
        )
    } else {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: CPL 0 on x86_64 with standard PCI Type-1 ports.
            PciBusAccess::IoPort(unsafe { PciIoPortAccess::new(7) })
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            panic!("ACPI MCFG missing (required for PCIe ECAM on non-x86_64)");
        }
    };
    let pci_devices = pci.enumerate_devices();
    let pci_mmio = collect_pci_mmio_ranges(&pci_devices);

    // 3. Activate hardened W^X page tables, calibrate TSC, boot SMP AP cores.
    let kernel = early.harden_and_boot_smp(&pci_mmio);
    let online_cores = kernel.online_cores();
    let aps_online = kernel.aps_online();
    let _ = writeln!(
        serial,
        "[{tag}] W^X + SMP online: cores={online_cores}, ram={} MiB",
        kernel.free_bytes() / (1024 * 1024),
    );

    // 4. Policy-driven PCIe auto-probe.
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
    glommio_metal_runtime::set_exception_exit_hook(crate::qemu_exception_exit);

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
    let _ = writeln!(
        serial,
        "[{tag}] I/O topology: mode={io_mode} net_q={net_q_count} cores={online_cores} nic={nic_driver} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );

    // Hardware crypto probe + CSPRNG seeding.
    let crypto_caps = refresh_crypto_features();
    let mut seed_buf = [0u8; 24];
    seed_buf[0..8].copy_from_slice(&devices.rng_entropy.to_le_bytes());
    seed_buf[8..16].copy_from_slice(&kernel.boot_tsc().to_le_bytes());
    seed_buf[16..22].copy_from_slice(&mac);
    seed_metal_rng(&seed_buf);
    let _ = writeln!(serial, "[{tag}] crypto_caps={crypto_caps}");

    // 5. Multi-queue RSS pool with outbound client reply steering to Core 0.
    let primary_irq_slot = devices.topology.net_irq_slots.first().copied().unwrap_or(0);
    let pool = MetalNetPool::from_devices(
        nic,
        devices.extra_nics,
        &devices.topology,
        NetStackConfig::new(devices.rng_entropy, primary_irq_slot)
            .with_fallback_ipv4(None)
            .with_rss_steer(Some(RssSteerConfig::default_client_steering())),
    );
    let local_shards = pool.queue_count().min(online_cores);
    let rss_workers_count = local_shards.saturating_sub(1);
    let shared_rss_steer = pool.shared_rss_steer;

    // 6. Wire cross-core channels for Core 0 + AP RSS workers.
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

    let ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>> = pool
        .workers
        .into_iter()
        .take(rss_workers_count)
        .map(MetalTakeCell::new)
        .collect();
    let ap_requests: Vec<AtomicU64> = (0..local_shards).map(|_| AtomicU64::new(0)).collect();

    let shared = Arc::new(ServiceShared {
        log_tag: tag,
        ap_net_workers,
        ap_ctrl_rxs,
        ap_done_rxs,
        ap_idle_stop_rxs,
        work_tx: work_tx.clone(),
        inflight: AtomicU64::new(0),
        shutdown_requested: AtomicBool::new(false),
        ap_requests,
    });

    let acpi_powered_off = kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_service_main,
        move |_ctx, bsp_shared| async move {
            let net: Rc<RefCell<MetalNetStack<'static>>> = Rc::new(RefCell::new(pool.primary));

            // Phase 1: Acquire DHCPv4 lease.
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

            // Phase 2: Wall clock + WebPKI TLS 1.3 + HTTP client + DNS resolver.
            let clock = MetalWallClock::from_unix_now_secs(FALLBACK_UNIX_SECS);
            let tls_config = build_tls13_client_config_webpki(Arc::new(clock.clone())).ok();
            let mut http_cfg = MetalHttpClientConfig::new();
            if let Some(ref tls) = tls_config {
                http_cfg = http_cfg.with_tls_config(Arc::clone(tls));
            }
            let http_client = MetalHttpClient::new(Rc::clone(&net), http_cfg);
            let dns = MetalDnsResolver::new(Rc::clone(&net), None);

            // Phase 3: Fetch IMDSv2 user-data and optional S3 client.
            let (user_data, imds_ok) = fetch_imds_raw_user_data(
                &http_client,
                &clock,
                &mut watchdog,
                node_cfg.imds_retries,
                tag,
            )
            .await;
            let parsed_boot = ClusterBootConfig::parse_user_data(&user_data);
            let app_port = parsed_boot.app_port;
            let s3_client = if parsed_boot.s3_enabled() {
                build_s3_client(&parsed_boot, http_client.clone(), clock.clone(), tag).await
            } else {
                None
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] IMDSv2={imds_ok} ip={local_ip} port={app_port} s3={}",
                    s3_client.is_some()
                );
            }

            // Phase 4: Initialize application service `S`.
            let boot_ctx = ServiceBootContext {
                net: Rc::clone(&net),
                dns,
                http_client,
                tls_config,
                clock,
                local_ip,
                user_data,
                s3_client,
                online_cores,
                local_shards,
                nic_driver: nic_driver.clone(),
            };
            let service = match S::init(boot_ctx).await {
                Ok(svc) => svc,
                Err(err) => panic!("[{tag}] MetalAsyncService::init failed: {err}"),
            };

            // Phase 5: Spawn Core 0 async service worker & start AP RSS HTTP servers.
            let worker = spawn_local(service_worker_task(
                service,
                work_rx,
                reply_txs,
                Arc::clone(&bsp_shared),
            ));

            for tx in &ap_ctrl_txs {
                let _ = tx.try_send(ServiceApMsg::Start { app_port });
            }

            let timeouts = ConnTimeoutConfig {
                tls_handshake_ms: 3_000,
                http_header_ms: 2_500,
                write_stall_ms: 5_000,
                ws_idle_ms: 30_000,
            };
            let mut app_server = {
                let mut st = net.borrow_mut();
                MetalHttpWsServer::new(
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
                )
            };

            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[{tag}] service listening on http://{local_ip}:{app_port} (cores={online_cores} shards={local_shards})"
                );
            }

            let shutdown_at_ms: Cell<Option<u64>> = Cell::new(None);
            let mut last_wdt_ms = 0u64;
            let mut acpi_shutdown = false;

            loop {
                let now_ms = now().as_nanos() / 1_000_000;
                if now_ms.saturating_sub(last_wdt_ms) >= 1_000 {
                    last_wdt_ms = now_ms;
                    if let Some(ref mut wdt) = watchdog {
                        wdt.pet();
                    }
                }

                // 1. Poll Core 0 NIC ingress and complete finished deferred replies.
                let (rx_delta, polled, had_done, outcome, flush_changed) = {
                    let mut st = net.borrow_mut();
                    let rx_before = st.rx_packets();
                    let polled = st.poll_ingress();
                    let rx_delta = st.rx_packets().saturating_sub(rx_before);
                    let mut had_done = false;
                    while let Ok(done) = core0_done_rx.try_recv() {
                        had_done = true;
                        app_server.complete_deferred(
                            done.token,
                            done.resp.status,
                            done.resp.content_type,
                            &done.resp.body,
                        );
                    }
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
                            if let Some(counter) = bsp_shared.ap_requests.first() {
                                counter.fetch_add(1, Ordering::Relaxed);
                            }
                            let token = responder.defer(req.keep_alive);
                            bsp_shared.inflight.fetch_add(1, Ordering::AcqRel);
                            let _ = work_tx.try_send(ServiceWork::Request {
                                reply_core: 0,
                                token,
                                req: OwnedServiceRequest {
                                    method: String::from(req.method),
                                    path: String::from(req.path),
                                    raw_path: String::from(req.raw_path),
                                    body: req.body.as_bytes().to_vec(),
                                },
                            });
                        },
                        |_, _| {},
                    );
                    let (_flush_ms, flush_changed) = st.flush_egress();
                    (rx_delta, polled, had_done, outcome, flush_changed)
                };

                // 2. Check ACPI power button or `/shutdown`.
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

                // 3. Yield cooperatively (never holding `net.borrow_mut()` across `.await`).
                let busy = rx_delta > 0
                    || polled.socket_changed
                    || flush_changed
                    || had_done
                    || outcome.has_pending_work
                    || !core0_done_rx.is_empty();
                if busy {
                    yield_now().await;
                } else {
                    sleep(Duration::from_millis(1)).await;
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

    if acpi_powered_off {
        // SAFETY: All AP cores parked, watchdog disabled, service cleanly terminated.
        unsafe { system_power_off() }
    }
    #[cfg(feature = "qemu-exit")]
    // SAFETY: Privileged QEMU execution with `isa-debug-exit`.
    unsafe {
        glommio_metal_runtime::boot::qemu_exit(0x10)
    }
    #[cfg(not(feature = "qemu-exit"))]
    // SAFETY: All cores halted cleanly; power off via ACPI S5 / PSCI.
    unsafe {
        system_power_off()
    }
}

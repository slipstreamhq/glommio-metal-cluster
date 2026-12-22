//! Lock-free per-core RSS direct server runner ([`MetalDirectNode`],
//! [`DirectCoreHandler`], [`run_uefi_direct`]) for high-throughput bare-metal
//! UEFI applications needing HTTP/1.1, pure-Rust TLS 1.3, RFC 6455 WebSocket,
//! optional QUIC v1 / HTTP/3 (`feature = "h3"`), zero-copy UDP, per-core NVMe
//! WAL block devices, crash-sector recovery, and hardware watchdog integration
//! with **zero `unsafe` or low-level hardware imports in the leaf application**.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt::Write as _,
    future::Future,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use glommio_metal_drivers::{
    DEFAULT_NVME_DMA_PAGES, MetalBlockDevice, format_crash_record_json, read_crash_sector,
    update_crash_uptime_ms,
};
use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
#[cfg(feature = "h3")]
use glommio_metal_net::MetalH3Server;
use glommio_metal_net::{
    HttpServerConfig, HwAes128Gcm, IpChange, MetalHttpWsServer, MetalNetWorkerSpec,
    MetalTimeProvider, MetalUdpSocket, build_tls13_server_config, generate_self_signed_ed25519,
    rustls::ServerConfig, smoltcp::wire::IpEndpoint,
};
use glommio_metal_runtime::boot::ShardContext;

pub use glommio_metal_drivers::IoTopologyPolicy;
#[cfg(feature = "h3")]
pub use glommio_metal_net::{H3Request, H3Responder};
pub use glommio_metal_net::{
    ConnTimeoutConfig, HttpRequest, HttpResponder, WsReply, parse_query_usize, push_u64_ascii_str,
};
pub use glommio_metal_runtime::{
    MetalOneshotReceiver, MetalOneshotSender, MetalReceiver, MetalSender, MetalTakeCell,
    boot::{MetalSerial, ipi_irq_count},
    metal_oneshot, metal_unbounded_channel, now, spawn_local, yield_now,
};

use crate::{
    MetalNodeConfig,
    boot_platform::{MetalPlatformBoot, finalize_power_off},
};

/// Safe wrapper around a bare-metal NVMe / VirtIO-Blk device owned exclusively
/// by one CPU core (zero `unsafe` exposed to leaf applications).
#[repr(transparent)]
pub struct DirectBlockDevice(MetalBlockDevice);

impl DirectBlockDevice {
    /// Human-readable hardware device label (e.g. `"PCIe NVMe"`, `"VirtIO-Blk"`).
    #[inline]
    #[must_use]
    pub fn label(&self) -> &str {
        self.0.label()
    }

    /// Total 4 KiB pages exposed by this block device.
    #[inline]
    #[must_use]
    pub fn page_count(&self) -> u64 {
        self.0.page_count()
    }

    /// Returns `true` if backed by PCIe NVMe (supporting deep pipelined FUA queues).
    #[inline]
    #[must_use]
    pub fn is_nvme(&self) -> bool {
        self.0.is_nvme()
    }

    /// Reads 4 KiB page `page_index` into `out`.
    #[inline]
    pub fn read_page(&mut self, page_index: u64, out: &mut [u8; 4096]) -> Result<(), &'static str> {
        self.0.read_page(page_index, out).map_err(|_| "block read failed")
    }

    /// Durably writes a single 4 KiB page and flushes to media.
    #[inline]
    pub fn write_page_and_flush(
        &mut self,
        page_index: u64,
        data: &[u8],
    ) -> Result<(), &'static str> {
        self.0
            .write_page_and_flush(page_index, data)
            .map_err(|_| "block write+flush failed")
    }

    /// Durably writes a batch of 4 KiB pages and issues a single trailing flush.
    #[inline]
    pub fn write_pages_and_flush(&mut self, pages: &[(u64, &[u8])]) -> Result<(), &'static str> {
        self.0
            .write_pages_and_flush(pages)
            .map_err(|_| "block batch write+flush failed")
    }

    /// Writes `pages` using pipelined NVMe FUA commands up to queue depth `max_qd`.
    #[inline]
    pub fn write_pages_pipelined_fua(
        &mut self,
        pages: &[(u64, &[u8])],
        max_qd: usize,
    ) -> Result<(), &'static str> {
        self.0
            .write_pages_pipelined_fua(pages, max_qd)
            .map_err(|_| "block pipelined fua failed")
    }
}

/// Configuration for [`run_uefi_direct`].
#[derive(Clone, Debug)]
pub struct DirectNodeConfig {
    /// Serial log prefix (for example `"metal-ticker"`).
    pub log_tag: &'static str,
    /// NIC / NVMe I/O topology policy (default [`IoTopologyPolicy::Auto`]).
    pub io_policy: IoTopologyPolicy,
    /// Intel `i6300esb` hardware watchdog heartbeat in seconds (default `10`).
    pub watchdog_secs: u32,
    /// Base UTC wall-clock epoch in milliseconds (must lie inside TLS cert validity window).
    pub base_epoch_ms: u64,
    /// Plaintext HTTP/1.1 + WebSocket listening port (default `8080`).
    pub http_port: u16,
    /// TLS 1.3 HTTPS/WSS (and QUIC/HTTP/3 UDP when `feature = "h3"`) listening port (default `8443`).
    pub tls_port: u16,
    /// Optional raw zero-copy UDP listening port (for example `Some(9000)`).
    pub udp_port: Option<u16>,
    /// Primary (Core 0) plaintext HTTP TCP socket slots (default `32`).
    pub http_slots_primary: usize,
    /// Primary (Core 0) TLS 1.3 HTTPS TCP socket slots (default `8`).
    pub tls_slots_primary: usize,
    /// Secondary (AP RSS worker) plaintext HTTP TCP socket slots (default `16`).
    pub http_slots_ap: usize,
    /// Secondary (AP RSS worker) TLS 1.3 HTTPS TCP socket slots (default `4`).
    pub tls_slots_ap: usize,
    /// Enable pure-Rust `#![no_std]` TLS 1.3 server on `tls_port` (default `true`).
    pub enable_tls: bool,
    /// Enable pure-Rust `#![no_std]` QUIC v1 / HTTP/3 server on UDP `tls_port` when `feature = "h3"` is active (default `true`).
    pub enable_h3: bool,
    /// Self-signed Ed25519 X.509 certificate hostname (default `"glommio-metal.local"`).
    pub tls_hostname: &'static str,
    /// Static IPv4 SAN entries embedded in the ephemeral TLS certificate.
    pub tls_san_ipv4s: &'static [[u8; 4]],
    /// Use `NetStackConfig`'s built-in static IPv4 fallback (`10.0.2.15/24`) if DHCP times out.
    pub use_default_fallback_ipv4: bool,
    /// Connection idle / handshake / Slowloris timeout configuration.
    pub timeouts: ConnTimeoutConfig,
    /// Milliseconds to continue flushing egress after shutdown is requested (default `40`).
    pub shutdown_flush_delay_ms: u64,
    /// Milliseconds to continue flushing egress before firing a requested W^X rodata fault (default `30`).
    pub wx_fault_flush_delay_ms: u64,
}

impl Default for DirectNodeConfig {
    fn default() -> Self {
        #[cfg(feature = "qemu-exit")]
        let timeouts = ConnTimeoutConfig {
            tls_handshake_ms: 2_000,
            http_header_ms: 1_500,
            write_stall_ms: 5_000,
            ws_idle_ms: 30_000,
        };
        #[cfg(not(feature = "qemu-exit"))]
        let timeouts = ConnTimeoutConfig::default();

        Self {
            log_tag: "metal-direct",
            io_policy: IoTopologyPolicy::Auto,
            watchdog_secs: 10,
            base_epoch_ms: 1_766_000_000_000,
            http_port: 8080,
            tls_port: 8443,
            udp_port: None,
            http_slots_primary: 32,
            tls_slots_primary: 8,
            http_slots_ap: 16,
            tls_slots_ap: 4,
            enable_tls: true,
            enable_h3: true,
            tls_hostname: "glommio-metal.local",
            tls_san_ipv4s: &[[127, 0, 0, 1], [10, 0, 2, 15]],
            use_default_fallback_ipv4: true,
            timeouts,
            shutdown_flush_delay_ms: 40,
            wx_fault_flush_delay_ms: 30,
        }
    }
}

/// Hardware, topology, and crash-recovery metadata handed to [`MetalDirectNode::init`].
pub struct DirectBootInfo {
    /// Active NIC driver name (`"virtio-net"`, `"aws-ena"`).
    pub nic_driver: &'static str,
    /// NIC hardware MAC address.
    pub mac: [u8; 6],
    /// Selected I/O topology mode label (`"sq-shared-bsp"`, `"sq-dedicated-io"`, `"mq-per-core"`).
    pub io_mode: &'static str,
    /// Number of active NIC RX/TX hardware queue pairs.
    pub net_queues: usize,
    /// Number of active NVMe I/O queues.
    pub nvme_queues: usize,
    /// `true` if NIC hardware TX checksum offload is active.
    pub tx_csum_on: bool,
    /// `true` if PCIe MSI-X interrupt delivery is active.
    pub msix_on: bool,
    /// `true` if TLS 1.3 is enabled.
    pub tls_on: bool,
    /// `true` if Core 0 is dedicated to I/O (`sq-dedicated-io`).
    pub dedicated_io_core: bool,
    /// Total online SMP cores (`1..=64`).
    pub online_cores: usize,
    /// Online Application Processor (AP) cores (`online_cores - 1`).
    pub aps_online: usize,
    /// Active compute shard count determined by the I/O topology policy.
    pub compute_shards: usize,
    /// Number of active secondary per-core RSS network workers on AP cores.
    pub rss_workers_count: usize,
    /// Free physical RAM discovered at boot (bytes).
    pub free_ram_bytes: u64,
    /// Hardware RNG entropy seed collected during probe.
    pub rng_seed: u64,
    /// APIC / MPIDR IDs of all online cores.
    pub apic_ids: Vec<u32>,
    /// APIC / MPIDR IDs of the active compute shard cores.
    pub compute_apic_ids: Vec<u32>,
    /// `true` if a prior CRC32C crash dump was recovered from the reserved NVMe crash sector.
    pub crash_recovered: bool,
    /// Pre-formatted JSON payload describing any recovered prior crash (`{"recovered":...}`).
    pub last_crash_json: String,
    /// Primary block device (NVMe / VirtIO-Blk) handed to the application for WAL recovery/writes.
    pub primary_block: Option<DirectBlockDevice>,
}

/// IPv4 address lifecycle transition observed by a core's network stack.
#[derive(Clone, Debug)]
pub enum DirectIpEvent {
    /// DHCPv4 lease acquired (with formatted IPv4 and optional gateway string).
    DhcpConfigured {
        /// Formatted IPv4 address (e.g. `"10.0.2.15"`).
        ip: String,
        /// Formatted CIDR (e.g. `"10.0.2.15/24"`).
        cidr: String,
        /// Formatted gateway description.
        router: String,
    },
    /// Static fallback IPv4 activated after DHCP timeout.
    StaticFallback {
        /// Formatted IPv4 address.
        ip: String,
        /// Formatted CIDR.
        cidr: String,
    },
    /// DHCPv4 lease lost or deconfigured.
    DhcpDeconfigured,
}

/// Per-iteration live network & protocol telemetry passed into [`DirectCoreHandler`].
#[derive(Clone, Copy, Debug)]
pub struct DirectNetStats<'a> {
    /// Current leased IPv4 string (or `"pending"`).
    pub ip: &'a str,
    /// Monotonic uptime in milliseconds.
    pub uptime_ms: u64,
    /// Wall-clock timestamp in milliseconds (`base_epoch_ms + uptime_ms`).
    pub wall_ms: u64,
    /// Total Ethernet frames received on this core's NIC queue.
    pub rx_packets: u64,
    /// Total Ethernet frames transmitted on this core's NIC queue.
    pub tx_packets: u64,
    /// Total MMIO doorbell rings on this core's NIC queue.
    pub doorbell_rings: u64,
    /// Total PCIe MSI-X interrupts serviced on this core's NIC queue.
    pub irq_count: u64,
    /// Total cross-core Dekker wake IPIs serviced globally.
    pub ipi_irqs: u64,
    /// Total TX drops on this core's NIC queue.
    pub tx_drops: u64,
    /// Total UDP datagrams received on this core's raw UDP socket.
    pub udp_rx: u64,
    /// Total UDP datagrams transmitted on this core's raw UDP socket.
    pub udp_tx: u64,
    /// Total hardware watchdog pets (Core 0 only; `0` on AP cores).
    pub wdt_pets: u64,
    /// Total HTTP/HTTPS/WS requests served on this core.
    pub total_http_reqs: u64,
    /// Total TLS 1.3 requests served on this core.
    pub tls_reqs: u64,
    /// Total HTTP/3 requests served on this core.
    pub h3_reqs: u64,
    /// Total idle/Slowloris connections evicted on this core.
    pub timeouts: u64,
    /// Active upgraded WebSocket clients on this core.
    pub ws_clients: usize,
}

/// Control flags mutated by HTTP route handlers to request graceful shutdown
/// or W^X hardware fault testing.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectControl {
    /// `true` to initiate graceful shutdown after flushing pending HTTP responses.
    pub shutdown_requested: bool,
    /// `true` to trigger a test-only W^X `.rdata` page fault under `qemu-exit`.
    #[cfg(feature = "qemu-exit")]
    pub wx_fault_requested: bool,
}

impl DirectControl {
    /// Schedules clean unikernel shutdown after pending egress responses flush.
    #[inline]
    pub fn request_shutdown(&mut self) {
        self.shutdown_requested = true;
    }

    /// Schedules an intentional W^X read-only page write fault (`#PF` / Data Abort)
    /// to verify hardware page-table enforcement and NVMe crash-sector persistence.
    #[cfg(feature = "qemu-exit")]
    #[inline]
    pub fn request_wx_fault(&mut self) {
        self.wx_fault_requested = true;
    }
}

/// Scheduling hint returned by [`DirectCoreHandler::on_core0_tick`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectTickResult {
    /// `true` if the application generated immediate work (yield instead of parking).
    pub had_work: bool,
    /// Optional milliseconds until the next periodic application timer deadline.
    pub next_wake_ms: Option<u64>,
}

/// Aggregated multi-core statistics delivered to [`MetalDirectNode::on_shutdown_summary`].
#[derive(Clone, Debug)]
pub struct DirectShutdownSummary {
    /// Online SMP core count.
    pub online_cores: usize,
    /// Compute shard count.
    pub compute_shards: usize,
    /// Distinct AP cores that initialized their local shards.
    pub distinct_ap_shards: usize,
    /// Selected I/O topology mode label.
    pub io_mode: &'static str,
    /// Hardware NIC queue count.
    pub net_queues: usize,
    /// NIC TX checksum offload state.
    pub tx_csum_on: bool,
    /// Application-defined summary metric (for example reports published).
    pub app_metric: u64,
    /// Total TLS 1.3 requests across all cores.
    pub total_tls_reqs: u64,
    /// Total HTTP/3 requests across all cores.
    pub total_h3_reqs: u64,
    /// Total raw UDP datagrams received across all cores.
    pub total_udp_rx: u64,
    /// Total idle/Slowloris connection timeouts across all cores.
    pub total_timeouts: u64,
    /// Total hardware watchdog pets on Core 0.
    pub wdt_pets: u64,
    /// `1` if a prior crash dump was recovered on boot, `0` otherwise.
    pub crash_recovered_flag: u64,
    /// Total RX Ethernet packets across all queues.
    pub total_rx_pkts: u64,
    /// Total TX Ethernet packets across all queues.
    pub total_tx_pkts: u64,
    /// Total NIC MMIO doorbell rings across all queues.
    pub total_doorbells: u64,
    /// Total PCIe MSI-X interrupts across all queues.
    pub total_msix_irqs: u64,
    /// Total cross-core wake IPIs.
    pub total_ipi_irqs: u64,
    /// Total NIC TX drops across all queues.
    pub total_tx_drops: u64,
    /// Per-queue RX packet counts (`[q0, q1, ...]`).
    pub per_queue_rx_pkts: Vec<u64>,
    /// Per-queue TX drop counts (`[q0, q1, ...]`).
    pub per_queue_tx_drops: Vec<u64>,
}

/// Lock-free per-core protocol handler invoked on Core 0 and every AP RSS core.
pub trait DirectCoreHandler {
    /// Called on Core 0 once before entering the poll loop.
    fn on_core0_startup(&mut self) -> impl Future<Output = ()> {
        async {}
    }

    /// Called whenever DHCPv4 configures, falls back, or deconfigures an IPv4 lease.
    fn on_ip_change(&mut self, _event: &DirectIpEvent) {}

    /// Handles one raw zero-copy UDP datagram on `DirectNodeConfig::udp_port`.
    ///
    /// Write reply bytes into `reply_out` and return `true` to transmit back to
    /// the sender, or return `false` to send no reply.
    fn on_udp(
        &mut self,
        _payload: &[u8],
        _stats: &DirectNetStats<'_>,
        _reply_out: &mut Vec<u8>,
    ) -> bool {
        false
    }

    /// Handles one HTTP/1.1 or TLS 1.3 HTTPS/WSS request.
    fn on_http(
        &mut self,
        req: HttpRequest<'_>,
        responder: &mut HttpResponder<'_>,
        stats: &DirectNetStats<'_>,
        ctrl: &mut DirectControl,
    );

    /// Handles one inbound RFC 6455 WebSocket text frame.
    fn on_ws_text(&mut self, _msg: &str, _reply: &mut WsReply<'_>) {}

    /// Handles one HTTP/3 (QUIC v1) request when `feature = "h3"` is enabled.
    #[cfg(feature = "h3")]
    fn on_h3(
        &mut self,
        _req: H3Request<'_>,
        responder: &mut H3Responder<'_>,
        _stats: &DirectNetStats<'_>,
        _h3_reqs_now: u64,
    ) {
        responder.respond(404, "text/plain", b"not found\n");
    }

    /// Periodic Core-0 application tick called after network ingress polling.
    ///
    /// Set `*ws_broadcast = Some(text)` to push a WebSocket text broadcast to
    /// all connected WS/WSS clients on Core 0.
    fn on_core0_tick(
        &mut self,
        _stats: &DirectNetStats<'_>,
        _ws_broadcast: &mut Option<String>,
    ) -> impl Future<Output = DirectTickResult> {
        async { DirectTickResult::default() }
    }

    /// Called on Core 0 during clean shutdown after stopping AP RSS workers,
    /// returning an optional application metric for [`DirectShutdownSummary::app_metric`].
    fn on_core0_shutdown(&mut self) -> impl Future<Output = u64> {
        async { 0 }
    }
}

/// Top-level factory describing a lock-free multi-core bare-metal direct node.
pub trait MetalDirectNode: Sized + 'static {
    /// Immutable cross-core shared state distributed via [`Arc`] to all AP cores.
    type Shared: Send + Sync + 'static;
    /// Core 0 protocol & application handler.
    type PrimaryHandler: DirectCoreHandler;
    /// Secondary AP RSS worker protocol handler (`1..rss_workers`).
    type ApHandler: DirectCoreHandler;

    /// Returns static boot, port, TLS, and timeout configuration.
    fn config(&self) -> DirectNodeConfig;

    /// Initializes shared state and Core 0's handler from probed hardware metadata.
    fn init(self, info: DirectBootInfo) -> (Arc<Self::Shared>, Self::PrimaryHandler);

    /// Constructs a lock-free AP RSS worker handler for core `shard_idx` (`>= 1`).
    fn build_ap_handler(
        shared: &Arc<Self::Shared>,
        shard_idx: usize,
        ap_slot: usize,
        queue_index: usize,
        driver_name: &'static str,
        tx_csum: bool,
        wal_dev: Option<DirectBlockDevice>,
    ) -> Self::ApHandler;

    /// Runs optional background compute work on AP core `shard_idx` (`>= 1`)
    /// concurrently alongside its RSS network worker (for example an `actor-core`
    /// shard actor loop).
    fn run_ap_background(
        _shared: Arc<Self::Shared>,
        _shard_idx: usize,
        _ap_slot: usize,
        _alloc_shard_ptr: usize,
    ) -> impl Future<Output = ()> {
        async {}
    }

    /// Optional hook to print final serial shutdown diagnostics / smoke markers
    /// before UEFI power-off / `qemu-exit`.
    fn on_shutdown_summary(
        _shared: &Arc<Self::Shared>,
        _summary: &DirectShutdownSummary,
        _serial: &mut MetalSerial,
    ) {
    }
}

struct RssWorkerStats {
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    doorbells: AtomicU64,
    msix_irqs: AtomicU64,
    tx_drops: AtomicU64,
    tls_reqs: AtomicU64,
    h3_reqs: AtomicU64,
    udp_rx: AtomicU64,
    timeouts: AtomicU64,
}

impl RssWorkerStats {
    fn new() -> Self {
        Self {
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            doorbells: AtomicU64::new(0),
            msix_irqs: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            tls_reqs: AtomicU64::new(0),
            h3_reqs: AtomicU64::new(0),
            udp_rx: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
        }
    }
}

struct DirectShared<N: MetalDirectNode> {
    cfg: DirectNodeConfig,
    app_shared: Arc<N::Shared>,
    tls_config: Option<Arc<ServerConfig>>,
    #[cfg(feature = "h3")]
    quic_cert_der: Option<Vec<u8>>,
    #[cfg(feature = "h3")]
    quic_key_der: Option<Vec<u8>>,
    stop_rss_workers: AtomicBool,
    shutdown_requested: AtomicBool,
    ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>>,
    ap_wal_devs: Vec<MetalTakeCell<DirectBlockDevice>>,
    rss_stats: Vec<RssWorkerStats>,
    ap_shard_ptrs: Vec<AtomicUsize>,
}

fn convert_ip_change(change: IpChange) -> DirectIpEvent {
    match change {
        IpChange::DhcpConfigured { cidr, router } => DirectIpEvent::DhcpConfigured {
            ip: format!("{}", cidr.address()),
            cidr: format!("{cidr}"),
            router: format!("{router:?}"),
        },
        IpChange::StaticFallback { cidr, .. } => DirectIpEvent::StaticFallback {
            ip: format!("{}", cidr.address()),
            cidr: format!("{cidr}"),
        },
        IpChange::DhcpDeconfigured => DirectIpEvent::DhcpDeconfigured,
    }
}

async fn ap_rss_net_worker<N: MetalDirectNode>(
    shard_idx: usize,
    ap_slot: usize,
    spec: MetalNetWorkerSpec,
    wal_dev: Option<DirectBlockDevice>,
    shared: Arc<DirectShared<N>>,
) {
    let mut stack = spec.into_stack();
    let driver = stack.driver_name();
    let queue_index = stack.queue_index();
    let tx_csum = stack.tx_csum_offload();

    let handler = core::cell::RefCell::new(N::build_ap_handler(
        &shared.app_shared,
        shard_idx,
        ap_slot,
        usize::from(queue_index),
        driver,
        tx_csum,
        wal_dev,
    ));

    let mut udp = shared.cfg.udp_port.map(|port| {
        MetalUdpSocket::bind(stack.sockets_mut(), port, 64, 64).expect("bind AP RSS UDP socket")
    });
    #[cfg(feature = "h3")]
    let mut h3_server = if shared.cfg.enable_h3
        && let (Some(cert), Some(key)) = (&shared.quic_cert_der, &shared.quic_key_der)
    {
        Some(
            MetalH3Server::bind(
                stack.sockets_mut(),
                shared.cfg.tls_port,
                64,
                128,
                shard_idx as u8,
                128,
                cert.clone(),
                key,
            )
            .expect("bind AP RSS HTTP/3 UDP socket"),
        )
    } else {
        None
    };

    let mut server = MetalHttpWsServer::new(
        stack.sockets_mut(),
        shared.tls_config.clone(),
        HttpServerConfig {
            http_port: shared.cfg.http_port,
            tls_port: shared.cfg.tls_port,
            http_slots: shared.cfg.http_slots_ap,
            tls_slots: shared.cfg.tls_slots_ap,
            timeouts: shared.cfg.timeouts,
            ..HttpServerConfig::default()
        },
    );

    let mut udp_replies: Vec<(IpEndpoint, Vec<u8>)> = Vec::with_capacity(32);
    let mut udp_buf_pool: Vec<Vec<u8>> = Vec::with_capacity(32);
    let mut leased_ip_str = stack
        .leased_ip()
        .map(|c| format!("{}", c.address()))
        .unwrap_or_else(|| String::from("pending"));

    while !shared.stop_rss_workers.load(Ordering::Acquire) {
        let rx_before = stack.rx_packets();
        let polled = stack.poll_ingress();
        let rx_delta = stack.rx_packets().saturating_sub(rx_before);
        let uptime_ms = polled.uptime_ms;
        let wall_ms = shared.cfg.base_epoch_ms.saturating_add(uptime_ms);

        if let Some(change) = polled.ip_change {
            let ev = convert_ip_change(change);
            match &ev {
                DirectIpEvent::DhcpConfigured { ip, .. }
                | DirectIpEvent::StaticFallback { ip, .. } => {
                    leased_ip_str.clear();
                    leased_ip_str.push_str(ip);
                }
                DirectIpEvent::DhcpDeconfigured => {
                    leased_ip_str.clear();
                    leased_ip_str.push_str("pending");
                }
            }
            handler.borrow_mut().on_ip_change(&ev);
        }

        let mut udp_rx_delta = 0u64;
        if let Some(ref mut udp_sock) = udp {
            let rx_pkts = stack.rx_packets();
            let tx_pkts = stack.tx_packets();
            let dbs = stack.doorbell_rings();
            let irqs = stack.irq_count();
            let drops = stack.tx_drops();
            let ipis = ipi_irq_count();
            let total_http = server.total_requests_served();
            let tls_reqs = server.tls_requests_served();
            let timeouts = server.timed_out_connections();
            let ws_clients = server.ws_client_count();
            #[cfg(feature = "h3")]
            let h3_reqs = h3_server.as_ref().map_or(0, MetalH3Server::requests_served);
            #[cfg(not(feature = "h3"))]
            let h3_reqs = 0u64;

            let udp_rx_total = udp_sock.rx_datagrams();
            let udp_tx_total = udp_sock.tx_datagrams();
            let udp_stats = DirectNetStats {
                ip: &leased_ip_str,
                uptime_ms,
                wall_ms,
                rx_packets: rx_pkts,
                tx_packets: tx_pkts,
                doorbell_rings: dbs,
                irq_count: irqs,
                ipi_irqs: ipis,
                tx_drops: drops,
                udp_rx: udp_rx_total,
                udp_tx: udp_tx_total,
                wdt_pets: 0,
                total_http_reqs: total_http,
                tls_reqs,
                h3_reqs,
                timeouts,
                ws_clients,
            };

            udp_replies.clear();
            while let Some((ep, maybe_buf)) =
                udp_sock.try_recv_in_place(stack.sockets_mut(), |data, ep| {
                    let mut buf = udp_buf_pool.pop().unwrap_or_else(|| Vec::with_capacity(256));
                    buf.clear();
                    if handler.borrow_mut().on_udp(data, &udp_stats, &mut buf) {
                        (ep, Some(buf))
                    } else {
                        udp_buf_pool.push(buf);
                        (ep, None)
                    }
                })
            {
                udp_rx_delta = udp_rx_delta.saturating_add(1);
                if let Some(buf) = maybe_buf {
                    udp_replies.push((ep, buf));
                }
            }
            for (ep, buf) in udp_replies.drain(..) {
                let _ = udp_sock.try_send(stack.sockets_mut(), ep, &buf);
                udp_buf_pool.push(buf);
            }
        }
        let had_udp = udp_rx_delta > 0;

        #[cfg(feature = "h3")]
        let (h3_rx, had_h3) = if let Some(ref mut h3) = h3_server {
            let mut h3_reqs_seen = h3.requests_served();
            let h3_stats = DirectNetStats {
                ip: &leased_ip_str,
                uptime_ms,
                wall_ms,
                rx_packets: stack.rx_packets(),
                tx_packets: stack.tx_packets(),
                doorbell_rings: stack.doorbell_rings(),
                irq_count: stack.irq_count(),
                ipi_irqs: ipi_irq_count(),
                tx_drops: stack.tx_drops(),
                udp_rx: udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
                udp_tx: udp.as_ref().map_or(0, MetalUdpSocket::tx_datagrams),
                wdt_pets: 0,
                total_http_reqs: server.total_requests_served(),
                tls_reqs: server.tls_requests_served(),
                h3_reqs: h3_reqs_seen,
                timeouts: server.timed_out_connections(),
                ws_clients: server.ws_client_count(),
            };
            let now_us = now().as_nanos() / 1_000;
            let (rx, tx) = h3.poll(stack.sockets_mut(), now_us, |req, responder| {
                h3_reqs_seen = h3_reqs_seen.saturating_add(1);
                handler.borrow_mut().on_h3(req, responder, &h3_stats, h3_reqs_seen);
            });
            (rx as u64, rx > 0 || tx > 0)
        } else {
            (0u64, false)
        };
        #[cfg(not(feature = "h3"))]
        let (h3_rx, had_h3) = (0u64, false);

        #[cfg(feature = "h3")]
        let h3_reqs_after = h3_server.as_ref().map_or(0, MetalH3Server::requests_served);
        #[cfg(not(feature = "h3"))]
        let h3_reqs_after = 0u64;

        let http_stats = DirectNetStats {
            ip: &leased_ip_str,
            uptime_ms,
            wall_ms,
            rx_packets: stack.rx_packets(),
            tx_packets: stack.tx_packets(),
            doorbell_rings: stack.doorbell_rings(),
            irq_count: stack.irq_count(),
            ipi_irqs: ipi_irq_count(),
            tx_drops: stack.tx_drops(),
            udp_rx: udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
            udp_tx: udp.as_ref().map_or(0, MetalUdpSocket::tx_datagrams),
            wdt_pets: 0,
            total_http_reqs: server.total_requests_served(),
            tls_reqs: server.tls_requests_served(),
            h3_reqs: h3_reqs_after,
            timeouts: server.timed_out_connections(),
            ws_clients: server.ws_client_count(),
        };

        let scan_listeners = rx_delta > udp_rx_delta + h3_rx;
        let mut ctrl = DirectControl::default();
        let outcome = server.poll(
            stack.sockets_mut(),
            wall_ms,
            scan_listeners,
            |req, responder| {
                handler
                    .borrow_mut()
                    .on_http(req, responder, &http_stats, &mut ctrl);
            },
            |msg, reply| handler.borrow_mut().on_ws_text(msg, reply),
        );
        if ctrl.shutdown_requested {
            shared.shutdown_requested.store(true, Ordering::Release);
        }

        let (_, flush_changed) = stack.flush_egress();
        if stack.has_rx_pending()
            || polled.socket_changed
            || flush_changed
            || had_udp
            || had_h3
            || outcome.has_pending_work
            || polled.ip_change.is_some()
        {
            yield_now().await;
        } else {
            #[allow(unused_mut)]
            let mut wait_budget = Duration::from_millis(5);
            #[cfg(feature = "h3")]
            if let Some(ref h3) = h3_server {
                let now_us = now().as_nanos() / 1_000;
                if let Some(dl) = h3.next_timeout_us(now_us) {
                    wait_budget = wait_budget.min(Duration::from_micros(dl.saturating_sub(now_us)));
                }
            }
            stack.wait_for_activity(wait_budget).await;
        }
    }

    if let Some(st) = shared.rss_stats.get(ap_slot) {
        st.rx_packets.store(stack.rx_packets(), Ordering::Release);
        st.tx_packets.store(stack.tx_packets(), Ordering::Release);
        st.doorbells.store(stack.doorbell_rings(), Ordering::Release);
        st.msix_irqs.store(stack.irq_count(), Ordering::Release);
        st.tx_drops.store(stack.tx_drops(), Ordering::Release);
        st.tls_reqs
            .store(server.tls_requests_served(), Ordering::Release);
        #[cfg(feature = "h3")]
        st.h3_reqs.store(
            h3_server.as_ref().map_or(0, MetalH3Server::requests_served),
            Ordering::Release,
        );
        st.udp_rx.store(
            udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
            Ordering::Release,
        );
        st.timeouts
            .store(server.timed_out_connections(), Ordering::Release);
    }
}

async fn ap_direct_entry<N: MetalDirectNode>(ctx: ShardContext, shared: Arc<DirectShared<N>>) {
    let shard_idx = ctx.shard_index();
    let ap_slot = shard_idx.saturating_sub(1);
    let alloc_ptr = ctx.alloc_shard_ptr();
    if let Some(slot) = shared.ap_shard_ptrs.get(ap_slot) {
        slot.store(alloc_ptr, Ordering::Release);
    }

    let wal_dev = shared.ap_wal_devs.get(ap_slot).and_then(|c| c.take());
    let rss_task = shared
        .ap_net_workers
        .get(ap_slot)
        .and_then(|cell| cell.take())
        .map(|spec| {
            spawn_local(ap_rss_net_worker::<N>(
                shard_idx,
                ap_slot,
                spec,
                wal_dev,
                Arc::clone(&shared),
            ))
        });

    N::run_ap_background(Arc::clone(&shared.app_shared), shard_idx, ap_slot, alloc_ptr).await;

    if let Some(task) = rss_task {
        task.await;
    }
}

static DIRECT_TLS_BASE_EPOCH_SECS: AtomicU64 = AtomicU64::new(1_766_000_000);

fn direct_tls_now_unix_secs() -> u64 {
    DIRECT_TLS_BASE_EPOCH_SECS
        .load(Ordering::Relaxed)
        .saturating_add(now().as_nanos() / 1_000_000_000)
}

/// Boots the bare-metal UEFI platform and runs `node` across Core 0 + all
/// discovered AP cores with lock-free per-core RSS networking, optional TLS 1.3,
/// optional HTTP/3 (`feature = "h3"`), optional raw UDP, per-core NVMe WAL,
/// crash-sector recovery, and hardware watchdog integration.
///
/// # Safety
/// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
pub unsafe fn run_uefi_direct<N: MetalDirectNode>(
    image_handle: Handle,
    system_table: *const SystemTable,
    node: N,
) -> Status {
    let cfg = node.config();
    let tag = cfg.log_tag;
    let boot_node_cfg = MetalNodeConfig {
        log_tag: tag,
        watchdog_secs: cfg.watchdog_secs,
        imds_retries: 0,
        io_policy: cfg.io_policy,
    };

    // SAFETY: Valid UEFI firmware handoff on BSP at CPL 0 / EL1.
    let mut platform = unsafe {
        MetalPlatformBoot::boot_uefi(
            image_handle,
            system_table,
            boot_node_cfg,
            cfg.use_default_fallback_ipv4,
            None,
            "",
        )
    };
    let mut serial = MetalSerial::new();

    // Ephemeral self-signed Ed25519 TLS 1.3 + QUIC/HTTP/3 credentials when enabled.
    DIRECT_TLS_BASE_EPOCH_SECS.store(cfg.base_epoch_ms / 1_000, Ordering::Release);
    let (tls_config, quic_creds) = if cfg.enable_tls {
        let tls_preferred = if HwAes128Gcm::is_hardware_supported() {
            "AES-128-GCM"
        } else {
            "ChaCha20-Poly1305"
        };
        let (cert_der, key_der) = generate_self_signed_ed25519(cfg.tls_hostname, cfg.tls_san_ipv4s);
        let quic_cert_der = cert_der.to_vec();
        let quic_key_der = key_der.secret_der().to_vec();
        let tls_cfg = build_tls13_server_config(
            vec![cert_der],
            key_der,
            Arc::new(MetalTimeProvider::new(direct_tls_now_unix_secs)),
        )
        .expect("build pure-Rust no_std TLS 1.3 ServerConfig");
        let _ = writeln!(
            serial,
            "[{tag}] TLS 1.3 + QUIC/HTTP3 ready on tcp+udp :{} (preferred={tls_preferred}, Ed25519 + X25519)",
            cfg.tls_port
        );
        (Some(tls_cfg), Some((quic_cert_der, quic_key_der)))
    } else {
        (None, None)
    };
    #[cfg(feature = "h3")]
    let (quic_cert_der, quic_key_der) = match quic_creds {
        Some((c, k)) => (Some(c), Some(k)),
        None => (None, None),
    };
    #[cfg(not(feature = "h3"))]
    let _ = quic_creds;

    // Recover any prior CRC32C crash dump from the reserved last 4 KiB sector before WAL scan.
    let recovered_crash = platform.block.as_mut().and_then(read_crash_sector);
    let crash_recovered = recovered_crash.is_some();
    let crash_recovered_flag = u64::from(crash_recovered);
    if let Some(ref rec) = recovered_crash {
        let _ = writeln!(
            serial,
            "[{tag}] RECOVERED PRIOR CRASH: kind={} vec={} err={:#x} apic={} rip={:#018x} cr2={:#018x} msg=\"{}\"",
            rec.kind.as_str(),
            rec.vector,
            rec.error_code,
            rec.apic_id,
            rec.rip,
            rec.cr2,
            rec.message()
        );
    }
    let last_crash_json = format_crash_record_json(recovered_crash.as_ref());

    let rss_workers_count = platform.pool.workers.len();
    let mut net = platform.pool.primary;
    let nic_driver = net.driver_name();
    let msix_on = net.msix_enabled();
    let io_mode = platform.io_mode;
    let net_queues = usize::from(platform.topology.net_queue_count);
    let nvme_queues = usize::from(platform.topology.nvme_queue_count);
    let dedicated_io_core = platform.topology.is_dedicated_io_core();
    let compute_shards = platform.topology.compute_core_indices.len().max(1);
    let online_cores = platform.online_cores;
    let aps_online = platform.aps_online;
    let tx_csum_on = platform.tx_csum_on;
    let all_apic_ids = platform.kernel.apic_ids().to_vec();
    let compute_apic_ids: Vec<u32> = platform
        .topology
        .compute_core_indices
        .iter()
        .map(|&core_idx| all_apic_ids.get(core_idx).copied().unwrap_or(core_idx as u32))
        .collect();

    // Wrap per-AP NVMe queues cleanly into DirectBlockDevice.
    let mut ap_wal_devs: Vec<MetalTakeCell<DirectBlockDevice>> = Vec::new();
    if rss_workers_count > 0 && !platform.extra_nvme_queues.is_empty() {
        let mut extra_qs = platform.extra_nvme_queues;
        platform.kernel.with_frame_provider(|pages| {
            for (idx, q) in extra_qs.drain(..).take(rss_workers_count).enumerate() {
                let lbl = format!("PCIe NVMe (AP-RSS-{idx})");
                if let Some(dev) =
                    MetalBlockDevice::from_nvme_queue(q, pages, DEFAULT_NVME_DMA_PAGES, lbl)
                {
                    ap_wal_devs.push(MetalTakeCell::new(DirectBlockDevice(dev)));
                }
            }
        });
    }

    let boot_info = DirectBootInfo {
        nic_driver,
        mac: platform.mac,
        io_mode,
        net_queues,
        nvme_queues,
        tx_csum_on,
        msix_on,
        tls_on: tls_config.is_some(),
        dedicated_io_core,
        online_cores,
        aps_online,
        compute_shards,
        rss_workers_count,
        free_ram_bytes: platform.free_ram_bytes,
        rng_seed: platform.rng_entropy,
        apic_ids: all_apic_ids,
        compute_apic_ids,
        crash_recovered,
        last_crash_json,
        primary_block: platform.block.take().map(DirectBlockDevice),
    };
    let (app_shared, mut primary_handler) = node.init(boot_info);

    // Bind Core 0 UDP, HTTP/TLS/WS, and optional HTTP/3 sockets.
    let mut udp = cfg.udp_port.map(|port| {
        MetalUdpSocket::bind(net.sockets_mut(), port, 64, 64).expect("bind Core 0 UDP socket")
    });
    let mut server = MetalHttpWsServer::new(
        net.sockets_mut(),
        tls_config.clone(),
        HttpServerConfig {
            http_port: cfg.http_port,
            tls_port: cfg.tls_port,
            http_slots: cfg.http_slots_primary,
            tls_slots: cfg.tls_slots_primary,
            timeouts: cfg.timeouts,
            ..HttpServerConfig::default()
        },
    );
    #[cfg(feature = "h3")]
    let mut h3_server = if cfg.enable_h3
        && let (Some(cert), Some(key)) = (&quic_cert_der, &quic_key_der)
    {
        Some(
            MetalH3Server::bind(
                net.sockets_mut(),
                cfg.tls_port,
                64,
                128,
                0,
                128,
                cert.clone(),
                key,
            )
            .expect("bind Core 0 HTTP/3 UDP socket"),
        )
    } else {
        None
    };

    let ap_net_workers: Vec<MetalTakeCell<MetalNetWorkerSpec>> = platform
        .pool
        .workers
        .into_iter()
        .map(MetalTakeCell::new)
        .collect();
    let rss_stats: Vec<RssWorkerStats> = (0..rss_workers_count)
        .map(|_| RssWorkerStats::new())
        .collect();
    let ap_shard_ptrs: Vec<AtomicUsize> = (0..aps_online).map(|_| AtomicUsize::new(0)).collect();

    let shared = Arc::new(DirectShared::<N> {
        cfg: cfg.clone(),
        app_shared,
        tls_config,
        #[cfg(feature = "h3")]
        quic_cert_der,
        #[cfg(feature = "h3")]
        quic_key_der,
        stop_rss_workers: AtomicBool::new(false),
        shutdown_requested: AtomicBool::new(false),
        ap_net_workers,
        ap_wal_devs,
        rss_stats,
        ap_shard_ptrs,
    });

    let mut watchdog = platform.watchdog;
    let pci = platform.pci;
    let base_epoch_ms = cfg.base_epoch_ms;
    let shutdown_delay_ms = cfg.shutdown_flush_delay_ms;
    #[cfg(feature = "qemu-exit")]
    let wx_fault_delay_ms = cfg.wx_fault_flush_delay_ms;

    let (
        app_metric,
        final_tx_drops,
        final_msix_irqs,
        final_tls_reqs,
        final_h3_reqs,
        final_timeouts,
        final_wdt_pets,
        final_udp_rx,
        final_rx_pkts,
        final_tx_pkts,
        final_doorbells,
        acpi_powered_off,
    ) = platform.kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_direct_entry::<N>,
        move |_ctx, bsp_shared| async move {
            primary_handler.on_core0_startup().await;

            let mut last_wdt_ms = 0u64;
            let mut shutdown_at_ms: Option<u64> = None;
            let mut acpi_shutdown = false;
            #[cfg(feature = "qemu-exit")]
            let mut wx_fault_at_ms: Option<u64> = None;
            let mut udp_replies: Vec<(IpEndpoint, Vec<u8>)> = Vec::with_capacity(64);
            let mut udp_buf_pool: Vec<Vec<u8>> = Vec::with_capacity(64);
            let mut leased_ip_str = String::from("pending");
            let mut primary_handler = core::cell::RefCell::new(primary_handler);

            loop {
                let rx_before = net.rx_packets();
                let polled = net.poll_ingress();
                let rx_delta = net.rx_packets().saturating_sub(rx_before);
                let uptime_ms = polled.uptime_ms;
                update_crash_uptime_ms(uptime_ms);
                let wall_ms = base_epoch_ms.saturating_add(uptime_ms);

                if let Some(ref mut wdt) = watchdog
                    && uptime_ms.saturating_sub(last_wdt_ms) >= 500
                {
                    last_wdt_ms = uptime_ms;
                    wdt.pet();
                }

                if glommio_metal_runtime::boot::power_button_pressed() && shutdown_at_ms.is_none() {
                    acpi_shutdown = true;
                    shutdown_at_ms = Some(uptime_ms);
                }

                if let Some(change) = polled.ip_change {
                    let ev = convert_ip_change(change);
                    match &ev {
                        DirectIpEvent::DhcpConfigured { ip, .. }
                        | DirectIpEvent::StaticFallback { ip, .. } => {
                            leased_ip_str.clear();
                            leased_ip_str.push_str(ip);
                        }
                        DirectIpEvent::DhcpDeconfigured => {
                            leased_ip_str.clear();
                            leased_ip_str.push_str("pending");
                        }
                    }
                    primary_handler.borrow_mut().on_ip_change(&ev);
                }

                let wdt_pets_now = watchdog.as_ref().map_or(0, |w| w.pet_count());

                // 2a. Zero-copy UDP fast path.
                let mut udp_rx_delta = 0u64;
                if let Some(ref mut udp_sock) = udp {
                    #[cfg(feature = "h3")]
                    let h3_reqs = h3_server.as_ref().map_or(0, MetalH3Server::requests_served);
                    #[cfg(not(feature = "h3"))]
                    let h3_reqs = 0u64;

                    let udp_stats = DirectNetStats {
                        ip: &leased_ip_str,
                        uptime_ms,
                        wall_ms,
                        rx_packets: net.rx_packets(),
                        tx_packets: net.tx_packets(),
                        doorbell_rings: net.doorbell_rings(),
                        irq_count: net.irq_count(),
                        ipi_irqs: ipi_irq_count(),
                        tx_drops: net.tx_drops(),
                        udp_rx: udp_sock.rx_datagrams(),
                        udp_tx: udp_sock.tx_datagrams(),
                        wdt_pets: wdt_pets_now,
                        total_http_reqs: server.total_requests_served(),
                        tls_reqs: server.tls_requests_served(),
                        h3_reqs,
                        timeouts: server.timed_out_connections(),
                        ws_clients: server.ws_client_count(),
                    };

                    udp_replies.clear();
                    while let Some((ep, maybe_buf)) =
                        udp_sock.try_recv_in_place(net.sockets_mut(), |data, ep| {
                            let mut buf =
                                udp_buf_pool.pop().unwrap_or_else(|| Vec::with_capacity(384));
                            buf.clear();
                            if primary_handler
                                .borrow_mut()
                                .on_udp(data, &udp_stats, &mut buf)
                            {
                                (ep, Some(buf))
                            } else {
                                udp_buf_pool.push(buf);
                                (ep, None)
                            }
                        })
                    {
                        udp_rx_delta = udp_rx_delta.saturating_add(1);
                        if let Some(buf) = maybe_buf {
                            udp_replies.push((ep, buf));
                        }
                    }
                    for (ep, buf) in udp_replies.drain(..) {
                        let _ = udp_sock.try_send(net.sockets_mut(), ep, &buf);
                        udp_buf_pool.push(buf);
                    }
                }

                // 2b. Optional HTTP/3 (QUIC v1) + HTTP/1.1 / TLS 1.3 / WS poll.
                #[cfg(feature = "h3")]
                let (h3_rx, had_h3) = if let Some(ref mut h3) = h3_server {
                    let mut h3_reqs_seen = h3.requests_served();
                    let h3_stats = DirectNetStats {
                        ip: &leased_ip_str,
                        uptime_ms,
                        wall_ms,
                        rx_packets: net.rx_packets(),
                        tx_packets: net.tx_packets(),
                        doorbell_rings: net.doorbell_rings(),
                        irq_count: net.irq_count(),
                        ipi_irqs: ipi_irq_count(),
                        tx_drops: net.tx_drops(),
                        udp_rx: udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
                        udp_tx: udp.as_ref().map_or(0, MetalUdpSocket::tx_datagrams),
                        wdt_pets: wdt_pets_now,
                        total_http_reqs: server.total_requests_served(),
                        tls_reqs: server.tls_requests_served(),
                        h3_reqs: h3_reqs_seen,
                        timeouts: server.timed_out_connections(),
                        ws_clients: server.ws_client_count(),
                    };
                    let now_us = now().as_nanos() / 1_000;
                    let (rx, tx) = h3.poll(net.sockets_mut(), now_us, |req, responder| {
                        h3_reqs_seen = h3_reqs_seen.saturating_add(1);
                        primary_handler
                            .borrow_mut()
                            .on_h3(req, responder, &h3_stats, h3_reqs_seen);
                    });
                    (rx as u64, rx > 0 || tx > 0)
                } else {
                    (0u64, false)
                };
                #[cfg(not(feature = "h3"))]
                let (h3_rx, had_h3) = (0u64, false);

                #[cfg(feature = "h3")]
                let h3_reqs_after = h3_server.as_ref().map_or(0, MetalH3Server::requests_served);
                #[cfg(not(feature = "h3"))]
                let h3_reqs_after = 0u64;

                let http_stats = DirectNetStats {
                    ip: &leased_ip_str,
                    uptime_ms,
                    wall_ms,
                    rx_packets: net.rx_packets(),
                    tx_packets: net.tx_packets(),
                    doorbell_rings: net.doorbell_rings(),
                    irq_count: net.irq_count(),
                    ipi_irqs: ipi_irq_count(),
                    tx_drops: net.tx_drops(),
                    udp_rx: udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
                    udp_tx: udp.as_ref().map_or(0, MetalUdpSocket::tx_datagrams),
                    wdt_pets: wdt_pets_now,
                    total_http_reqs: server.total_requests_served(),
                    tls_reqs: server.tls_requests_served(),
                    h3_reqs: h3_reqs_after,
                    timeouts: server.timed_out_connections(),
                    ws_clients: server.ws_client_count(),
                };

                let scan_listeners = rx_delta > udp_rx_delta + h3_rx;
                let mut ctrl = DirectControl::default();
                let outcome = server.poll(
                    net.sockets_mut(),
                    wall_ms,
                    scan_listeners,
                    |req, responder| {
                        primary_handler
                            .borrow_mut()
                            .on_http(req, responder, &http_stats, &mut ctrl);
                    },
                    |msg, reply| primary_handler.borrow_mut().on_ws_text(msg, reply),
                );
                if (ctrl.shutdown_requested
                    || bsp_shared.shutdown_requested.load(Ordering::Acquire))
                    && shutdown_at_ms.is_none()
                {
                    shutdown_at_ms = Some(uptime_ms);
                }
                #[cfg(feature = "qemu-exit")]
                if ctrl.wx_fault_requested && wx_fault_at_ms.is_none() {
                    wx_fault_at_ms = Some(uptime_ms);
                }

                // 3. Periodic Core 0 application hook + optional WS broadcast.
                let mut ws_broadcast: Option<String> = None;
                let tick_res = primary_handler
                    .get_mut()
                    .on_core0_tick(&http_stats, &mut ws_broadcast)
                    .await;
                if let Some(ref msg) = ws_broadcast {
                    server.broadcast_ws_text(msg);
                }

                // 4. Coalesced TX egress + shutdown/fault hooks + MSI-X/NAPI parking.
                let (flush_ms, flush_changed) = net.flush_egress();
                #[cfg(feature = "qemu-exit")]
                if let Some(fault_ms) = wx_fault_at_ms
                    && flush_ms.saturating_sub(fault_ms) >= wx_fault_delay_ms
                {
                    // SAFETY: Explicit `qemu-exit` W^X verification fault requested by route.
                    unsafe { glommio_metal_runtime::boot::trigger_wx_rodata_fault() }
                }
                if let Some(shut_ms) = shutdown_at_ms
                    && flush_ms.saturating_sub(shut_ms) >= shutdown_delay_ms
                {
                    let wdt_pets = watchdog.as_ref().map_or(0, |w| w.pet_count());
                    if let Some(ref mut wdt) = watchdog {
                        wdt.disable(&pci);
                    }
                    bsp_shared.stop_rss_workers.store(true, Ordering::Release);
                    let app_metric = primary_handler.get_mut().on_core0_shutdown().await;
                    #[cfg(feature = "h3")]
                    let h3_final = h3_server.as_ref().map_or(0, MetalH3Server::requests_served);
                    #[cfg(not(feature = "h3"))]
                    let h3_final = 0u64;
                    break (
                        app_metric,
                        net.tx_drops(),
                        net.irq_count(),
                        server.tls_requests_served(),
                        h3_final,
                        server.timed_out_connections(),
                        wdt_pets,
                        udp.as_ref().map_or(0, MetalUdpSocket::rx_datagrams),
                        net.rx_packets(),
                        net.tx_packets(),
                        net.doorbell_rings(),
                        acpi_shutdown,
                    );
                }

                if net.has_rx_pending()
                    || polled.socket_changed
                    || flush_changed
                    || had_h3
                    || tick_res.had_work
                    || outcome.has_pending_work
                    || polled.ip_change.is_some()
                {
                    yield_now().await;
                } else {
                    let mut budget =
                        Duration::from_millis(tick_res.next_wake_ms.unwrap_or(50).min(1_000));
                    #[cfg(feature = "h3")]
                    if let Some(ref h3) = h3_server {
                        let now_us = now().as_nanos() / 1_000;
                        if let Some(dl) = h3.next_timeout_us(now_us) {
                            budget = budget.min(Duration::from_micros(dl.saturating_sub(now_us)));
                        }
                    }
                    if shutdown_at_ms.is_some() {
                        budget = budget.min(Duration::from_millis(5));
                    }
                    #[cfg(feature = "qemu-exit")]
                    if wx_fault_at_ms.is_some() {
                        budget = budget.min(Duration::from_millis(5));
                    }
                    net.wait_for_activity(budget).await;
                }
            }
        },
    );

    let distinct_ap_shards = shared
        .ap_shard_ptrs
        .iter()
        .filter(|p| p.load(Ordering::Acquire) != 0)
        .count();

    let mut total_rx_pkts = final_rx_pkts;
    let mut total_tx_pkts = final_tx_pkts;
    let mut total_doorbells = final_doorbells;
    let mut total_msix_irqs = final_msix_irqs;
    let mut total_tx_drops = final_tx_drops;
    let mut total_tls_reqs = final_tls_reqs;
    let mut total_h3_reqs = final_h3_reqs;
    let mut total_udp_rx = final_udp_rx;
    let mut total_timeouts = final_timeouts;
    let mut per_queue_rx_pkts = vec![final_rx_pkts];
    let mut per_queue_tx_drops = vec![final_tx_drops];
    for st in &shared.rss_stats {
        let rx = st.rx_packets.load(Ordering::Acquire);
        let drops = st.tx_drops.load(Ordering::Acquire);
        per_queue_rx_pkts.push(rx);
        per_queue_tx_drops.push(drops);
        total_rx_pkts = total_rx_pkts.saturating_add(rx);
        total_tx_pkts = total_tx_pkts.saturating_add(st.tx_packets.load(Ordering::Acquire));
        total_doorbells = total_doorbells.saturating_add(st.doorbells.load(Ordering::Acquire));
        total_msix_irqs = total_msix_irqs.saturating_add(st.msix_irqs.load(Ordering::Acquire));
        total_tx_drops = total_tx_drops.saturating_add(drops);
        total_tls_reqs = total_tls_reqs.saturating_add(st.tls_reqs.load(Ordering::Acquire));
        total_h3_reqs = total_h3_reqs.saturating_add(st.h3_reqs.load(Ordering::Acquire));
        total_udp_rx = total_udp_rx.saturating_add(st.udp_rx.load(Ordering::Acquire));
        total_timeouts = total_timeouts.saturating_add(st.timeouts.load(Ordering::Acquire));
    }

    let summary = DirectShutdownSummary {
        online_cores,
        compute_shards,
        distinct_ap_shards,
        io_mode,
        net_queues,
        tx_csum_on,
        app_metric,
        total_tls_reqs,
        total_h3_reqs,
        total_udp_rx,
        total_timeouts,
        wdt_pets: final_wdt_pets,
        crash_recovered_flag,
        total_rx_pkts,
        total_tx_pkts,
        total_doorbells,
        total_msix_irqs,
        total_ipi_irqs: ipi_irq_count(),
        total_tx_drops,
        per_queue_rx_pkts,
        per_queue_tx_drops,
    };
    let mut shutdown_serial = MetalSerial::new();
    N::on_shutdown_summary(&shared.app_shared, &summary, &mut shutdown_serial);

    // SAFETY: All AP cores parked, hardware watchdog disabled, and durable state flushed.
    unsafe { finalize_power_off(acpi_powered_off, tag) }
}

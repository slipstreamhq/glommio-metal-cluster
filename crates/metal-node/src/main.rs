//! Bare-metal pure-Rust UEFI unikernel cluster node (`glommio-metal-cluster-node`).
//!
//! Boots identically on local QEMU/KVM OVMF bridges and AWS EC2 Nitro UEFI AMIs
//! with zero Linux kernel and zero `#[cfg]` divergence between local and cloud:
//!
//! - Layer 0/1: `glommio-metal-hal` + `ShardAlloc` + `glommio-metal-runtime` W^X SMP
//! - Layer 2: `glommio-metal-drivers` (AWS ENA / VirtIO-Net, PCIe NVMe / VirtIO-Blk,
//!   VirtIO-RNG, `i6300esb` watchdog, NVMe `CrashStore`)
//! - Layer 3: `glommio-metal-net` (`MetalNetPool` DHCPv4, `MetalUdpSocket` `:7946` SWIM
//!   & `:7947` Raft, `MetalHttpWsServer` app `:8080` & dedicated configurable admin `:9644`,
//!   `MetalHttpClient` + WebPKI TLS 1.3 for EC2 IMDSv2 & Amazon S3)
//! - Layer 4: `glommio-metal-cluster-core` (`ClusterEngine` wiring `swim-gossip`,
//!   `raft-fsm`, `tablet-topology`, `journal-core` CRC32C NVMe WAL, and S3 snapshots)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::{collections::BTreeMap, format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::RefCell,
    fmt::Write as _,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    panic::PanicInfo,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use glommio_cluster_inspect::{AdminMode, NvmeInspect};
use glommio_metal_cluster_core::{
    ClusterAction, ClusterBootConfig, ClusterEngine, NodeRuntimeInfo,
};
#[cfg(target_arch = "x86_64")]
use glommio_metal_drivers::PciIoPortAccess;
use glommio_metal_drivers::{
    EcamRegion, IoTopologyPolicy, MetalBlockDevice, MetalDevices, PciBusAccess, ProbeConfig,
    collect_pci_mmio_ranges, install_nvme_crash_hook, read_crash_sector, update_crash_uptime_ms,
};
use glommio_metal_hal::uefi_abi::{Handle, Status, SystemTable};
use glommio_metal_net::{
    ConnTimeoutConfig, HttpServerConfig, IpChange, MetalAwsTokenRefresher, MetalHttpClient,
    MetalHttpClientConfig, MetalHttpRequest, MetalHttpWsServer, MetalNetPool, MetalNetStack,
    MetalUdpSocket, MetalWallClock, NetStackConfig, aws_credentials_to_s3_provider,
    build_tls13_client_config_webpki, calibrate_clock_from_response_date,
    cloud_auth_core::{
        AwsAuthConfig, AwsCredentials, AwsCredentialsBackend, AwsCredentialsClient,
        DEFAULT_IMDS_ENDPOINT,
    },
    refresh_crypto_features,
    s3_core::{ObjectStore, PutCondition, S3Client, S3CoreConfig},
    seed_metal_rng,
    smoltcp::{
        socket::udp,
        wire::{IpAddress, IpEndpoint, Ipv4Address},
    },
};
use glommio_metal_runtime::{
    MetalReceiver, MetalTakeCell, ShardHeapHooks,
    boot::{MetalBootConfig, MetalEarlyBoot, MetalSerial, ShardContext},
    device_irq_vector,
    glommio_metal_shardheap::shardheap::ShardAlloc,
    metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, WAL_SEGMENT_HEADER_LEN, WalRecordKind, decode_segment_header,
    decode_single_frame, encode_event_frame, encode_segment_header,
};

#[global_allocator]
static GLOBAL_ALLOC: ShardAlloc = ShardAlloc::new();

/// Initial fallback UTC Unix timestamp before IMDSv2 HTTP `Date` calibration.
const FALLBACK_UNIX_SECS: u64 = 1_766_000_000;

/// Hardware watchdog heartbeat timeout in seconds (`i6300esb`).
const WATCHDOG_HEARTBEAT_SECS: u32 = 20;

/// Number of leading 4 KiB NVMe pages reserved for double-buffered Raft state.
const RAFT_STATE_PAGES: u64 = 2;

/// Maximum tablet WAL pages scanned on cold boot.
const TABLET_WAL_SCAN_MAX_PAGES: u64 = 256;

#[cfg(feature = "qemu-exit")]
fn qemu_exception_exit(code: u32) -> ! {
    // SAFETY: CPL 0 QEMU execution with `isa-debug-exit`.
    unsafe { glommio_metal_runtime::boot::qemu_exit(code) }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    #[cfg(feature = "qemu-exit")]
    // SAFETY: Privileged QEMU execution (`isa-debug-exit` on x86_64, PSCI `SYSTEM_OFF` on aarch64).
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_exit(info, "metal-cluster", 0x11)
    }
    #[cfg(not(feature = "qemu-exit"))]
    // SAFETY: Privileged bare-metal execution with serial console accessible.
    unsafe {
        glommio_metal_runtime::boot::panic_to_serial_and_halt(info, "metal-cluster")
    }
}

/// Persistent CRC32C NVMe / VirtIO-Blk WAL backing durable Raft metadata
/// (double-buffered pages `0..2`) and local tablet mutations (`2..limit`).
struct ClusterWalStore {
    disk: Option<MetalBlockDevice>,
    label: String,
    raft_seq: u64,
    next_tablet_page: u64,
    writes_total: u64,
    bytes_written: u64,
    recovered_frames: u64,
    last_fua_us: u64,
    max_fua_us: u64,
}

impl ClusterWalStore {
    #[inline]
    fn wal_page_limit(dev: &MetalBlockDevice) -> u64 {
        let total = dev.page_count();
        if total >= 2 { total - 1 } else { total }
    }

    fn open_and_recover(mut disk: Option<MetalBlockDevice>) -> (Self, Option<Vec<u8>>) {
        let label = match &disk {
            Some(d) => String::from(d.label()),
            None => String::from("in-memory (no NVMe WAL disk)"),
        };
        let mut best_raft_seq = 0u64;
        let mut best_raft_bytes: Option<Vec<u8>> = None;
        let mut recovered_frames = 0u64;
        let mut next_tablet_page = RAFT_STATE_PAGES;

        if let Some(dev) = &mut disk {
            let limit = Self::wal_page_limit(dev);
            let mut page_buf = [0u8; 4096];

            // 1. Recover latest valid CRC32C Raft PersistentState from pages 0..2.
            for page_idx in 0..RAFT_STATE_PAGES.min(limit) {
                if dev.read_page(page_idx, &mut page_buf).is_err() {
                    continue;
                }
                if decode_segment_header(&page_buf).is_err() {
                    continue;
                }
                if let Ok(frame) = decode_single_frame(
                    &page_buf[WAL_SEGMENT_HEADER_LEN..],
                    WAL_SEGMENT_HEADER_LEN,
                    DEFAULT_MAX_FRAME_BYTES,
                ) && frame.kind == WalRecordKind::Event
                    && frame.persistence_id == "raft-state"
                    && frame.seq_nr >= best_raft_seq
                {
                    best_raft_seq = frame.seq_nr;
                    best_raft_bytes = Some(frame.payload.to_vec());
                    recovered_frames += 1;
                }
            }

            // 2. Scan circular tablet WAL frames to compute resume page offset.
            let scan_end = limit.min(RAFT_STATE_PAGES + TABLET_WAL_SCAN_MAX_PAGES);
            let mut highest_tablet_seq = 0u64;
            let mut highest_tablet_page = RAFT_STATE_PAGES;
            for page_idx in RAFT_STATE_PAGES..scan_end {
                if dev.read_page(page_idx, &mut page_buf).is_err() {
                    break;
                }
                if decode_segment_header(&page_buf).is_err() {
                    break;
                }
                if let Ok(frame) = decode_single_frame(
                    &page_buf[WAL_SEGMENT_HEADER_LEN..],
                    WAL_SEGMENT_HEADER_LEN,
                    DEFAULT_MAX_FRAME_BYTES,
                ) && frame.kind == WalRecordKind::Event
                    && frame.persistence_id == "tablet-wal"
                {
                    recovered_frames += 1;
                    if frame.seq_nr >= highest_tablet_seq {
                        highest_tablet_seq = frame.seq_nr;
                        highest_tablet_page = page_idx;
                    }
                }
            }
            if highest_tablet_seq > 0 && limit > RAFT_STATE_PAGES {
                let usable = limit - RAFT_STATE_PAGES;
                next_tablet_page =
                    RAFT_STATE_PAGES + ((highest_tablet_page - RAFT_STATE_PAGES + 1) % usable);
            }
        }

        (
            Self {
                disk,
                label,
                raft_seq: best_raft_seq,
                next_tablet_page,
                writes_total: 0,
                bytes_written: 0,
                recovered_frames,
                last_fua_us: 0,
                max_fua_us: 0,
            },
            best_raft_bytes,
        )
    }

    fn persist_raft_state(&mut self, bytes: &[u8], now_ns: u64) -> bool {
        let Some(dev) = &mut self.disk else {
            return false;
        };
        let limit = Self::wal_page_limit(dev);
        if limit < RAFT_STATE_PAGES {
            return false;
        }
        let seq = self.raft_seq.saturating_add(1);
        let page_idx = seq % RAFT_STATE_PAGES;
        let mut frame = Vec::with_capacity(bytes.len() + 96);
        frame.extend_from_slice(&encode_segment_header());
        if encode_event_frame(
            "raft-state",
            seq,
            now_ns,
            bytes,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .is_err()
        {
            return false;
        }
        if frame.len() > 4096 {
            return false;
        }
        let t0 = now().as_nanos();
        if dev.write_page_and_flush(page_idx, &frame).is_ok() {
            let dt_us = now().as_nanos().saturating_sub(t0) / 1_000;
            self.raft_seq = seq;
            self.writes_total = self.writes_total.saturating_add(1);
            self.bytes_written = self.bytes_written.saturating_add(frame.len() as u64);
            self.last_fua_us = dt_us;
            self.max_fua_us = self.max_fua_us.max(dt_us);
            true
        } else {
            false
        }
    }

    fn persist_tablet_wal(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> bool {
        let Some(dev) = &mut self.disk else {
            return false;
        };
        let limit = Self::wal_page_limit(dev);
        if limit <= RAFT_STATE_PAGES {
            return false;
        }
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&tablet_id.to_le_bytes());
        body.extend_from_slice(payload);

        let mut frame = Vec::with_capacity(body.len() + 96);
        frame.extend_from_slice(&encode_segment_header());
        if encode_event_frame(
            "tablet-wal",
            lsn,
            now_ns,
            &body,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .is_err()
        {
            return false;
        }
        if frame.len() > 4096 {
            return false;
        }
        let usable = limit - RAFT_STATE_PAGES;
        let page_idx = self.next_tablet_page;
        let t0 = now().as_nanos();
        if dev.write_page_and_flush(page_idx, &frame).is_ok() {
            let dt_us = now().as_nanos().saturating_sub(t0) / 1_000;
            self.writes_total = self.writes_total.saturating_add(1);
            self.bytes_written = self.bytes_written.saturating_add(frame.len() as u64);
            self.last_fua_us = dt_us;
            self.max_fua_us = self.max_fua_us.max(dt_us);
            self.next_tablet_page = RAFT_STATE_PAGES + ((page_idx - RAFT_STATE_PAGES + 1) % usable);
            true
        } else {
            false
        }
    }

    fn inspect(&self) -> NvmeInspect {
        NvmeInspect {
            enabled: self.disk.is_some(),
            wal_frames: self.writes_total.saturating_add(self.recovered_frames),
            wal_bytes: self.bytes_written,
            last_fua_us: self.last_fua_us,
            max_fua_us: self.max_fua_us,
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
    ap_stop_rxs: Vec<MetalTakeCell<MetalReceiver<()>>>,
    shutdown_requested: AtomicBool,
}

async fn ap_idle_main(ctx: ShardContext, shared: Arc<ClusterShared>) {
    let ap_slot = ctx.shard_index().saturating_sub(1);
    if let Some(mut rx) = shared.ap_stop_rxs.get(ap_slot).and_then(|c| c.take()) {
        let _ = rx.recv().await;
    }
}

/// Fetches IMDSv2 session token (calibrating `clock` from the HTTP `Date` header),
/// reads `/latest/user-data`, and queries `/latest/meta-data/placement/availability-zone`.
/// Retries transient ARP / initial ENI attach races up to 5 times.
async fn fetch_imds_boot_config(
    http: &MetalHttpClient,
    clock: &MetalWallClock,
    watchdog: &mut Option<glommio_metal_drivers::I6300esbWatchdog>,
) -> (ClusterBootConfig, bool) {
    let timeout = Duration::from_secs(2);
    let mut tok = None;
    for attempt in 0..5u32 {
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
                let _ = writeln!(s, "[metal-cluster] IMDSv2 attempt {attempt} err: {err}");
                if attempt < 4 {
                    sleep(Duration::from_millis(250)).await;
                }
            }
            Ok(resp) => {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[metal-cluster] IMDSv2 attempt {attempt} status={}",
                    resp.status
                );
                if attempt < 4 {
                    sleep(Duration::from_millis(250)).await;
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
            "[metal-cluster] calibrated UTC clock from IMDSv2 Date header: unix={calibrated}"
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
    // Prefer EC2 IMDSv2 IAM instance-profile temporary credentials (works on both
    // real AWS EC2 Nitro and our local QEMU mock IMDSv2), retrying transient races.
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
            let _ = writeln!(s, "[metal-cluster] S3 credentials acquired via IMDSv2");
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
                            "[metal-cluster] S3 credentials initialized from static user-data fallback"
                        );
                        c
                    }
                    Err(err) => {
                        let mut s = MetalSerial::new();
                        let _ = writeln!(s, "[metal-cluster] S3 static creds failed: {err}");
                        return None;
                    }
                }
            } else {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[metal-cluster] S3 disabled (IMDSv2 creds unavailable: {imds_err})"
                );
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
            let _ = writeln!(s, "[metal-cluster] S3Client config error: {err}");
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
    done_tx: glommio_metal_runtime::MetalSender<S3Done>,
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

/// Guards `smoltcp`'s single-FIFO `udp::Socket` TX ring against ARP
/// head-of-line blocking when a peer IP is dead or unreachable.
struct ArpHolGuard {
    cooldown_until_ns: BTreeMap<Ipv4Addr, u64>,
}

impl ArpHolGuard {
    const COOLDOWN_NS: u64 = 500_000_000;

    const fn new() -> Self {
        Self {
            cooldown_until_ns: BTreeMap::new(),
        }
    }

    fn note_peer_alive(&mut self, addr: SocketAddr) {
        if let SocketAddr::V4(v4) = addr {
            self.cooldown_until_ns.remove(v4.ip());
        }
    }

    fn send_isolated(
        &mut self,
        net: &Rc<RefCell<MetalNetStack<'static>>>,
        sock: &mut MetalUdpSocket,
        to: SocketAddr,
        payload: &[u8],
        rx_spill: &mut Vec<(SocketAddr, Vec<u8>)>,
        now_ns: u64,
    ) {
        let SocketAddr::V4(v4) = to else {
            return;
        };
        let ip = *v4.ip();
        if self
            .cooldown_until_ns
            .get(&ip)
            .is_some_and(|&until| now_ns < until)
        {
            return;
        }
        let Some(ep) = to_smol_endpoint(to) else {
            return;
        };
        let mut st = net.borrow_mut();
        if sock.try_send(st.sockets_mut(), ep, payload).is_ok() {
            let _ = st.flush_egress();
            let handle = sock.handle();
            let port = sock.local_port();
            let stuck = st.sockets_mut().get::<udp::Socket<'_>>(handle).send_queue() > 0;
            if stuck {
                // Preserve any queued inbound datagrams before resetting the
                // stalled TX head so dead peers never HOL-block live peers.
                while let Some(pkt) = sock.try_recv_in_place(st.sockets_mut(), |data, remote| {
                    from_smol_endpoint(remote).map(|sa| (sa, data.to_vec()))
                }) {
                    if let Some(item) = pkt {
                        rx_spill.push(item);
                    }
                }
                let raw = st.sockets_mut().get_mut::<udp::Socket<'_>>(handle);
                raw.close();
                let _ = raw.bind(port);
                self.cooldown_until_ns
                    .insert(ip, now_ns.saturating_add(Self::COOLDOWN_NS));
            } else {
                self.cooldown_until_ns.remove(&ip);
            }
        }
    }
}

/// Parks Core 0 via `MetalNetStack::wait_for_activity` when `s3_inflight == 0`
/// (guaranteeing no sibling Core-0 task can borrow `net` while idle).
#[allow(clippy::await_holding_refcell_ref)]
async fn wait_idle_stack(net: &Rc<RefCell<MetalNetStack<'static>>>, budget: Duration) {
    net.borrow_mut().wait_for_activity(budget).await;
}

/// UEFI firmware entry point.
///
/// # Safety
/// Must only be invoked by UEFI firmware with valid `image_handle` and `system_table`.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *const SystemTable,
) -> Status {
    // 1. Exit UEFI Boot Services, parse ACPI (MADT/SRAT/MCFG), install `shardheap`.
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
    let _ = writeln!(serial, "[metal-cluster] entered efi_main");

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
        "[metal-cluster] W^X + SMP online: cores={online_cores}, ram={} MiB, pcie={}",
        kernel.free_bytes() / (1024 * 1024),
        pci_devices.len()
    );

    // 4. Auto-probe NIC (ENA / VirtIO-Net), NVMe / VirtIO-Blk, RNG, and watchdog.
    let probe_cfg = ProbeConfig::default()
        .with_initial_seed(kernel.boot_tsc())
        .with_watchdog_heartbeat_secs(WATCHDOG_HEARTBEAT_SECS);
    let mut devices = kernel.with_frame_provider(|pages| {
        // SAFETY: All PCIe BARs mapped UC MMIO by `harden_and_boot_smp`.
        // Pin NIC to a single Core-0 queue (`SingleQueueShared`) because the
        // cluster engine drives SWIM, Raft, S3, and HTTP on Core 0; multi-queue
        // hardware RSS on 2+ vCPU AWS ENA would hash flows onto unpolled queues.
        unsafe {
            MetalDevices::probe_with_policy(
                &pci,
                &pci_devices,
                kernel.direct_map(),
                pages,
                probe_cfg,
                IoTopologyPolicy::SingleQueueShared,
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
    let _ = writeln!(
        serial,
        "[metal-cluster] NIC={nic_driver} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} msix={} rss={}",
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
    let _ = writeln!(serial, "[metal-cluster] crypto_caps={crypto_caps}");

    // Recover prior crash record (if any) + Raft & tablet NVMe WAL.
    let mut block_dev = devices.block;
    if let Some(rec) = block_dev.as_mut().and_then(read_crash_sector) {
        let _ = writeln!(
            serial,
            "[metal-cluster] RECOVERED PRIOR CRASH: kind={} msg=\"{}\"",
            rec.kind.as_str(),
            rec.message()
        );
    }
    let (mut wal, recovered_raft) = ClusterWalStore::open_and_recover(block_dev);
    let _ = writeln!(
        serial,
        "[metal-cluster] WAL={} recovered_frames={} recovered_raft={}",
        wal.label,
        wal.recovered_frames,
        recovered_raft.is_some()
    );

    let primary_irq_slot = devices.topology.net_irq_slots.first().copied().unwrap_or(0);
    // Disable single-node QEMU SLIRP 10.0.2.15 static fallback so cluster nodes
    // always acquire their authoritative DHCPv4 IPv4 address (on local bridge or AWS VPC).
    let pool = MetalNetPool::from_devices(
        nic,
        devices.extra_nics,
        &devices.topology,
        NetStackConfig::new(devices.rng_entropy, primary_irq_slot).with_fallback_ipv4(None),
    );

    // Wire AP park channels and launch BSP + APs.
    let mut ap_stop_txs = Vec::with_capacity(aps_online);
    let mut ap_stop_rxs = Vec::with_capacity(aps_online);
    for _ in 0..aps_online {
        let (tx, rx) = metal_unbounded_channel::<()>();
        ap_stop_txs.push(tx);
        ap_stop_rxs.push(MetalTakeCell::new(rx));
    }
    let shared = Arc::new(ClusterShared {
        ap_stop_rxs,
        shutdown_requested: AtomicBool::new(false),
    });

    let arch_label = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };

    kernel.run_bsp_and_aps(
        Arc::clone(&shared),
        ap_idle_main,
        move |_ctx, bsp_shared| async move {
            let net: Rc<RefCell<MetalNetStack<'static>>> = Rc::new(RefCell::new(pool.primary));

            // Phase 1: Acquire DHCPv4 lease (or fallback IPv4).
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
                    let _ = writeln!(
                        s,
                        "[metal-cluster] DHCPv4 lease: {cidr} gw={router:?}"
                    );
                }
                if let Some(ip) = ip_opt {
                    break Ipv4Addr::from(ip.octets());
                }
                sleep(Duration::from_millis(5)).await;
            };

            // Phase 2: Build calibrated wall clock + WebPKI TLS 1.3 outbound HTTP client.
            let clock = MetalWallClock::from_unix_now_secs(FALLBACK_UNIX_SECS);
            let mut http_cfg = MetalHttpClientConfig::new();
            if let Ok(tls_cfg) = build_tls13_client_config_webpki(Arc::new(clock.clone())) {
                http_cfg = http_cfg.with_tls_config(tls_cfg);
            }
            let http_client = MetalHttpClient::new(Rc::clone(&net), http_cfg);

            // Phase 3: Fetch EC2 IMDSv2 user-data, AZ, and UTC clock calibration.
            let (cfg, imds_ok) =
                fetch_imds_boot_config(&http_client, &clock, &mut watchdog).await;
            let node_epoch = cfg
                .node_epoch
                .unwrap_or_else(|| clock.unix_now_secs().max(1));
            {
                let mut s = MetalSerial::new();
                let _ = writeln!(
                    s,
                    "[metal-cluster] config (imds={imds_ok}): cluster={} node_id={:?} az={} voters={:?} seeds={} s3_bucket={} admin={:?}",
                    cfg.cluster_name,
                    cfg.node_id,
                    cfg.az,
                    cfg.initial_voters,
                    cfg.seeds.len(),
                    cfg.s3_bucket,
                    cfg.admin
                );
            }

            // Phase 4: Connect S3 client (IMDSv2 IAM role or static user-data fallback)
            // and spawn Core-0 async S3 worker task.
            let s3_client = build_s3_client(&cfg, http_client, clock.clone()).await;
            let (s3_tx, s3_rx) = metal_unbounded_channel::<S3Job>();
            let (s3_done_tx, mut s3_done_rx) = metal_unbounded_channel::<S3Done>();
            let s3_enabled = s3_client.is_some();
            let s3_worker = s3_client.map(|client| {
                spawn_local(s3_worker_task(client, s3_rx, s3_done_tx))
            });
            let mut s3_inflight: usize = 0;

            // Phase 5: Initialize ClusterEngine and bind UDP (:7946/:7947) + HTTP (:8080 & admin).
            let mut engine = ClusterEngine::new(
                cfg.clone(),
                local_ip,
                node_epoch,
                recovered_raft.as_deref(),
                now().as_nanos(),
            );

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
                    "[metal-cluster] READY node={} ip={local_ip} swim=:{} raft=:{} app=:{} admin={:?} s3={s3_enabled}",
                    engine.node_id(),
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
            let mut arp_guard = ArpHolGuard::new();
            let mut pending_actions: Vec<ClusterAction> = Vec::with_capacity(64);
            let mut last_tick_ms = 0u64;
            let mut last_wdt_ms = 0u64;
            let mut app_requests: u64 = 0;
            let mut shutdown_at_ms: Option<u64> = None;

            loop {
                // 1. Poll NIC ingress and drain inbound SWIM + Raft UDP datagrams.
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

                // 2. Feed inbound SWIM & Raft datagrams into ClusterEngine.
                let udp_rx_count = (swim_rx_batch.len() + raft_rx_batch.len()) as u64;
                pending_actions.clear();
                for (from, raw) in swim_rx_batch.drain(..) {
                    arp_guard.note_peer_alive(from);
                    pending_actions.extend(engine.on_swim_udp(from, &raw, now_ns));
                }
                for (from, raw) in raft_rx_batch.drain(..) {
                    arp_guard.note_peer_alive(from);
                    pending_actions.extend(engine.on_raft_udp(from, &raw, now_ns));
                }

                // 3. Drain completed async S3 PUT/Hydrate operations.
                let mut had_s3_done = false;
                while let Ok(done) = s3_done_rx.try_recv() {
                    had_s3_done = true;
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
                            engine.on_s3_hydrate_complete(
                                tablet_id,
                                key,
                                etag,
                                snapshot_bytes.as_deref(),
                                latency_ms,
                                ok,
                                error,
                                cur_ns,
                            );
                        }
                    }
                }

                // 4. Advance periodic ClusterEngine timers every 20ms.
                if uptime_ms.saturating_sub(last_tick_ms) >= 20 {
                    last_tick_ms = uptime_ms;
                    pending_actions.extend(engine.tick(now().as_nanos()));
                }

                // 5. Execute ClusterActions (NVMe FUA durability strictly before UDP sends).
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
                    &mut engine,
                );

                // 6. Poll App HTTP (:8080) and Dedicated Admin HTTP (:9644) servers.
                let runtime_info = NodeRuntimeInfo {
                    arch: String::from(arch_label),
                    nic_driver: nic_driver.clone(),
                    uptime_ms,
                    unix_secs: clock.unix_now_secs(),
                    cores: online_cores as u16,
                    nvme: wal.inspect(),
                    net_rx_packets: net_rx,
                    net_tx_packets: net_tx,
                    net_tx_drops: net_drops,
                    app_requests,
                };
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
                            app_requests = app_requests.saturating_add(1);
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
                            let resp = engine.handle_app_http(
                                req.method,
                                req.path,
                                req.body.as_bytes(),
                                now().as_nanos(),
                            );
                            app_http_actions.extend(resp.actions);
                            responder.respond(
                                resp.status,
                                resp.content_type,
                                &resp.body,
                                req.keep_alive,
                            );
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
                        &mut engine,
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
                    let _ = s3_tx.try_send(S3Job::Stop);
                    if let Some(task) = s3_worker {
                        task.await;
                    }
                    for tx in &ap_stop_txs {
                        let _ = tx.try_send(());
                    }
                    break;
                }

                // 7. Cooperative yield or borrow-safe MSI-X idle sleep.
                let busy = rx_pending
                    || polled.socket_changed
                    || flush_changed
                    || udp_rx_count > 0
                    || had_s3_done
                    || had_actions
                    || app_outcome.has_pending_work
                    || admin_outcome.has_pending_work;

                if s3_inflight > 0 {
                    // Never hold a RefMut<MetalNetStack> across `.await` while the
                    // sibling S3 worker task is actively driving MetalHttpClient!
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
                    wait_idle_stack(&net, budget).await;
                }
            }
        },
    );

    #[cfg(feature = "qemu-exit")]
    {
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[metal-cluster] clean shutdown complete");
        // SAFETY: CPL 0 QEMU `isa-debug-exit`.
        unsafe { glommio_metal_runtime::boot::qemu_exit(0x10) }
    }

    #[cfg(not(feature = "qemu-exit"))]
    {
        Status::SUCCESS
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_actions(
    actions: &mut Vec<ClusterAction>,
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    swim_udp: &mut MetalUdpSocket,
    raft_udp: &mut MetalUdpSocket,
    arp_guard: &mut ArpHolGuard,
    swim_rx_spill: &mut Vec<(SocketAddr, Vec<u8>)>,
    raft_rx_spill: &mut Vec<(SocketAddr, Vec<u8>)>,
    wal: &mut ClusterWalStore,
    s3_enabled: bool,
    s3_tx: &glommio_metal_runtime::MetalSender<S3Job>,
    s3_inflight: &mut usize,
    engine: &mut ClusterEngine,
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
                arp_guard.send_isolated(
                    net,
                    swim_udp,
                    to,
                    &payload,
                    swim_rx_spill,
                    now().as_nanos(),
                );
            }
            ClusterAction::SendRaftUdp { to, payload } => {
                arp_guard.send_isolated(
                    net,
                    raft_udp,
                    to,
                    &payload,
                    raft_rx_spill,
                    now().as_nanos(),
                );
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
                    engine.on_s3_hydrate_complete(
                        tablet_id,
                        None,
                        None,
                        None,
                        0,
                        true,
                        None,
                        now().as_nanos(),
                    );
                }
            }
        }
    }
    if !deferred_followups.is_empty() {
        for act in deferred_followups {
            if let ClusterAction::SendRaftUdp { to, payload } = act {
                arp_guard.send_isolated(
                    net,
                    raft_udp,
                    to,
                    &payload,
                    raft_rx_spill,
                    now().as_nanos(),
                );
            }
        }
    }
}

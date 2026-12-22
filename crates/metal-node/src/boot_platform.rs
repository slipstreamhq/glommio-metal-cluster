//! Shared bare-metal UEFI platform bootstrap (`MetalPlatformBoot`) used by
//! both [`crate::run_uefi_app`] (clustered `MetalApp`) and
//! [`crate::run_uefi_service`] (standalone `MetalAsyncService`).
//!
//! Centralizes UEFI Boot Services exit, ACPI power discovery, PCIe ECAM /
//! Type-1 enumeration, hardened W^X SMP bootstrap, policy-driven hardware
//! probing (`IoTopologyPolicy::Auto`), NVMe crash sink installation, hardware
//! crypto probing & CSPRNG seeding, multi-queue RSS [`MetalNetPool`] creation,
//! DHCPv4 lease acquisition, IMDSv2 clock calibration + `user_data` fetch, and
//! fast ACPI S5 / PSCI / `qemu-exit` power-off.

use alloc::{format, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use core::{cell::RefCell, fmt::Write as _, net::Ipv4Addr, time::Duration};

#[cfg(target_arch = "x86_64")]
use glommio_metal_drivers::PciIoPortAccess;
use glommio_metal_drivers::{
    EcamRegion, I6300esbWatchdog, IoTopologyPlan, MetalBlockDevice, MetalDevices, NvmeIoQueue,
    PciBusAccess, ProbeConfig, collect_pci_mmio_ranges, install_nvme_crash_hook,
};
use glommio_metal_hal::uefi_abi::{Handle, SystemTable};
use glommio_metal_net::{
    IpChange, MetalDnsResolver, MetalHttpClient, MetalHttpClientConfig, MetalHttpRequest,
    MetalNetPool, MetalNetStack, MetalWallClock, NetStackConfig, RssSteerConfig,
    build_tls13_client_config_webpki, calibrate_clock_from_response_date,
    cloud_auth_core::DEFAULT_IMDS_ENDPOINT,
    refresh_crypto_features,
    rustls::ClientConfig,
    seed_metal_rng,
};
use glommio_metal_runtime::{
    ShardHeapHooks,
    boot::{
        MetalBootConfig, MetalEarlyBoot, MetalKernel, MetalSerial, acpi_power_info,
        system_power_off,
    },
    device_irq_vector, sleep,
};

use crate::{FALLBACK_UNIX_SECS, MetalNodeConfig};

/// Hardware, SMP kernel, and multi-queue RSS network pool initialized by
/// [`MetalPlatformBoot::boot_uefi`].
pub(crate) struct MetalPlatform {
    pub(crate) kernel: MetalKernel<ShardHeapHooks>,
    pub(crate) pci: PciBusAccess,
    pub(crate) watchdog: Option<I6300esbWatchdog>,
    pub(crate) block: Option<MetalBlockDevice>,
    pub(crate) extra_nvme_queues: Vec<NvmeIoQueue>,
    pub(crate) pool: MetalNetPool<'static>,
    pub(crate) topology: IoTopologyPlan,
    pub(crate) rng_entropy: u64,
    pub(crate) mac: [u8; 6],
    pub(crate) tx_csum_on: bool,
    pub(crate) nic_driver: String,
    pub(crate) io_mode: &'static str,
    pub(crate) online_cores: usize,
    pub(crate) aps_online: usize,
    pub(crate) local_shards: usize,
    pub(crate) free_ram_bytes: u64,
    pub(crate) arch_label: &'static str,
}

/// Core 0 calibrated wall clock, WebPKI TLS 1.3 config, HTTP client, and DNS
/// resolver sharing Core 0's RSS-steered network stack.
pub(crate) struct Core0HttpClients {
    pub(crate) clock: MetalWallClock,
    pub(crate) tls_config: Option<Arc<ClientConfig>>,
    pub(crate) http_client: MetalHttpClient,
    pub(crate) dns: MetalDnsResolver,
}

/// Raw EC2 IMDSv2 boot configuration and placement metadata.
pub(crate) struct ImdsBootMeta {
    pub(crate) user_data: String,
    pub(crate) az: Option<String>,
    pub(crate) imds_ok: bool,
}

/// Shared UEFI hardware and network bootstrapper for bare-metal Glommio nodes.
pub(crate) struct MetalPlatformBoot;

impl MetalPlatformBoot {
    /// Exits UEFI Boot Services, activates W^X SMP, probes PCIe devices with
    /// `node_cfg.io_policy`, seeds hardware crypto RNG, and constructs the
    /// multi-queue RSS [`MetalNetPool`] with `steer_cfg`.
    ///
    /// # Safety
    /// Must only be invoked once from `efi_main` with valid UEFI firmware pointers.
    pub(crate) unsafe fn boot_uefi(
        image_handle: Handle,
        system_table: *const SystemTable,
        node_cfg: MetalNodeConfig,
        use_default_fallback_ipv4: bool,
        steer_cfg: Option<RssSteerConfig>,
        banner_suffix: &str,
    ) -> MetalPlatform {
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
        let _ = writeln!(serial, "[{tag}] entered efi_main{banner_suffix}");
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
        let hardened = kernel.hardened_report();
        let online_cores = kernel.online_cores();
        let aps_online = kernel.aps_online();
        let free_ram_bytes = kernel.free_bytes();
        let _ = writeln!(
            serial,
            "[{tag}] Hardened W^X CR3 active ({:?}, nx={}): code={}p, rodata={}p, data={}p, guards={}",
            hardened.pml4_phys,
            kernel.nx_active(),
            hardened.wx_code_pages,
            hardened.wx_rodata_pages,
            hardened.wx_data_pages,
            hardened.guard_pages_unmapped
        );
        let _ = writeln!(
            serial,
            "[{tag}] W^X + SMP online: cores={online_cores}, ram={} MiB, pcie={}",
            free_ram_bytes / (1024 * 1024),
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

        let crash_sink_page = devices.crash_sink.as_ref().map(|s| s.crash_page_index());
        install_nvme_crash_hook(devices.crash_sink.take());
        #[cfg(feature = "qemu-exit")]
        glommio_metal_runtime::set_exception_exit_hook(crate::qemu_exception_exit);

        let mut watchdog = devices.watchdog.take();
        if let Some(ref mut wdt) = watchdog {
            wdt.pet();
            let _ = writeln!(
                serial,
                "[{tag}] Watchdog=i6300esb armed (heartbeat={}s)",
                wdt.heartbeat_secs()
            );
        }

        let nic = devices
            .nic
            .expect("no supported NIC (AWS ENA or virtio-net) found on PCIe bus");
        let nic_driver = String::from(nic.driver_name());
        let mac = nic.mac_address();
        let tx_csum_on = nic.tx_csum_offload();
        let io_mode = devices.topology.label();
        let net_q_count = devices.topology.net_queue_count;
        let nvme_q_count = devices.topology.nvme_queue_count;
        let compute_shards = devices.topology.compute_core_indices.len().max(1);
        let _ = writeln!(
            serial,
            "[{tag}] I/O topology: mode={io_mode}, net_q={net_q_count}, nvme_q={nvme_q_count}, compute_shards={compute_shards}, cores={online_cores}, nic={nic_driver}, mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, msix={}, tx_csum={tx_csum_on}, rss={}, crash_page={crash_sink_page:?}",
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            nic.msix_enabled(),
            devices.ena_rss_configured
        );

        // 5. Hardware crypto probe + CSPRNG seeding.
        let crypto_caps = refresh_crypto_features();
        let mut seed_buf = [0u8; 24];
        seed_buf[0..8].copy_from_slice(&devices.rng_entropy.to_le_bytes());
        seed_buf[8..16].copy_from_slice(&kernel.boot_tsc().to_le_bytes());
        seed_buf[16..22].copy_from_slice(&mac);
        seed_metal_rng(&seed_buf);
        let _ = writeln!(serial, "[{tag}] crypto_caps={crypto_caps}");

        // 6. Multi-queue RSS pool with optional per-core ephemeral port partitioning.
        let primary_irq_slot = devices.topology.net_irq_slots.first().copied().unwrap_or(0);
        let mut net_cfg = NetStackConfig::new(devices.rng_entropy, primary_irq_slot)
            .with_rss_steer(steer_cfg);
        if !use_default_fallback_ipv4 {
            net_cfg = net_cfg.with_fallback_ipv4(None);
        }
        let pool = MetalNetPool::from_devices(
            nic,
            devices.extra_nics,
            &devices.topology,
            net_cfg,
        );
        let local_shards = pool.queue_count().min(online_cores);
        if let Some(ref steer) = pool.shared_rss_steer {
            let mut ranges = String::new();
            for cid in 0..local_shards {
                let (s, e) = steer.ephemeral_range_for_core(cid);
                let _ = write!(ranges, " core{cid}={s}..={e}");
            }
            let _ = writeln!(serial, "[{tag}] RSS ephemeral port partitions:{ranges}");
        }

        let arch_label = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };

        MetalPlatform {
            kernel,
            pci,
            watchdog,
            block: devices.block,
            extra_nvme_queues: devices.extra_nvme_queues,
            pool,
            topology: devices.topology,
            rng_entropy: devices.rng_entropy,
            mac,
            tx_csum_on,
            nic_driver,
            io_mode,
            online_cores,
            aps_online,
            local_shards,
            free_ram_bytes,
            arch_label,
        }
    }
}

/// Acquires an authoritative DHCPv4 lease on Core 0 while petting the hardware watchdog.
pub(crate) async fn acquire_dhcpv4_lease(
    net: &Rc<RefCell<MetalNetStack<'static>>>,
    watchdog: &mut Option<I6300esbWatchdog>,
    tag: &str,
) -> Ipv4Addr {
    loop {
        let (ip_opt, change) = {
            let mut st = net.borrow_mut();
            let polled = st.poll_ingress();
            let _ = st.flush_egress();
            (st.leased_ip().map(|c| c.address()), polled.ip_change)
        };
        if let Some(wdt) = watchdog.as_mut() {
            wdt.pet();
        }
        if let Some(IpChange::DhcpConfigured { cidr, router }) = change {
            let mut s = MetalSerial::new();
            let _ = writeln!(s, "[{tag}] DHCPv4 lease: {cidr} gw={router:?}");
        }
        if let Some(ip) = ip_opt {
            return Ipv4Addr::from(ip.octets());
        }
        sleep(Duration::from_millis(5)).await;
    }
}

/// Builds Core 0's calibrated wall clock, WebPKI TLS 1.3 client config,
/// reusable [`MetalHttpClient`], and [`MetalDnsResolver`] (inheriting Core 0's
/// disjoint RSS ephemeral port partition automatically).
pub(crate) fn build_core0_http_clients(
    net: &Rc<RefCell<MetalNetStack<'static>>>,
) -> Core0HttpClients {
    let clock = MetalWallClock::from_unix_now_secs(FALLBACK_UNIX_SECS);
    let tls_config = build_tls13_client_config_webpki(Arc::new(clock.clone())).ok();
    let mut http_cfg = MetalHttpClientConfig::new();
    if let Some(ref tls) = tls_config {
        http_cfg = http_cfg.with_tls_config(Arc::clone(tls));
    }
    let http_client = MetalHttpClient::new(Rc::clone(net), http_cfg);
    let dns = MetalDnsResolver::new(Rc::clone(net), None);
    Core0HttpClients {
        clock,
        tls_config,
        http_client,
        dns,
    }
}

/// Fetches EC2 IMDSv2 token, calibrates UTC wall clock from the HTTP `Date`
/// header, and retrieves raw `/latest/user-data` and optional placement AZ.
pub(crate) async fn fetch_imds_boot_meta(
    http: &MetalHttpClient,
    clock: &MetalWallClock,
    watchdog: &mut Option<I6300esbWatchdog>,
    retries: u32,
    fetch_az: bool,
    tag: &str,
) -> ImdsBootMeta {
    if retries == 0 {
        return ImdsBootMeta {
            user_data: String::new(),
            az: None,
            imds_ok: false,
        };
    }
    let timeout = Duration::from_millis(1_600);
    let max_attempts = retries;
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
        return ImdsBootMeta {
            user_data: String::new(),
            az: None,
            imds_ok: false,
        };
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

    let user_data = match http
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
            String::from_utf8_lossy(&resp.body).into_owned()
        }
        _ => String::new(),
    };

    let az = if fetch_az {
        match http
            .send(MetalHttpRequest {
                method: String::from("GET"),
                url: format!("{DEFAULT_IMDS_ENDPOINT}/latest/meta-data/placement/availability-zone"),
                headers: token_hdr,
                body: Vec::new(),
                timeout,
                max_response_bytes: 1024,
            })
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let raw = String::from_utf8_lossy(&resp.body);
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| String::from(trimmed))
            }
            _ => None,
        }
    } else {
        None
    };

    ImdsBootMeta {
        user_data,
        az,
        imds_ok: true,
    }
}

/// Powers off the bare-metal unikernel via ACPI S5 / PSCI or QEMU `isa-debug-exit`.
///
/// # Safety
/// Must only be called after all AP cores have parked, watchdog is disabled,
/// and all durable state has been flushed.
pub(crate) unsafe fn finalize_power_off(acpi_powered_off: bool, tag: &str) -> ! {
    if acpi_powered_off {
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[{tag}] clean ACPI/PSCI shutdown complete -> power off");
        // SAFETY: All APs parked, watchdog disarmed, and durable state flushed.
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

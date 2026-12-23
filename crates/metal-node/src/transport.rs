//! Multi-transport bare-metal UEFI [`cluster_core::ControlTransport`] supporting:
//! - [`MetalTransportKind::Udp`]: split SWIM + Raft UDP sockets with [`MetalUdpArpGuard`]
//! - [`MetalTransportKind::TcpMux`]: single-port TCP priority mux over [`MetalStreamServer`]
//! - [`MetalTransportKind::MtlsMux`]: single-port TLS 1.3 mutual-TLS priority mux
//!   (zero UDP, passes `ClusterProfile::ZeroTrustMtls`)
//! - [`MetalTransportKind::QuicMux`]: single-port QUIC v1 encrypted priority mux over
//!   [`MetalQuicEndpoint`] with separate control/bulk unidirectional streams
//!   (passes `ClusterProfile::QuicMesh`)
//!
//! Shared identically by both actor-free partitioned apps ([`crate::run_uefi_app`])
//! and opt-in bare-metal actor clusters (`actor_host::MetalActorCluster`).

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    format,
    rc::Rc,
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    cell::RefCell,
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use cluster_core::{
    BootTransportMode, ClusterBootConfig, ClusterPolicy, ControlChannel, ControlEnvelope,
    ControlTransport, InboundControl, MuxFrame, MuxFrameDecoder, MuxOutboundQueue,
    TransportCapabilities, TransportError, encode_mux_frame,
};
use glommio_metal_net::{
    MetalDnsResolver, MetalNetStack, MetalQuicEndpoint, MetalStreamServer, MetalTcpStream,
    MetalTlsConfig, MetalUdpArpGuard, MetalUdpSocket, MetalWallClock, StreamServerConfig,
    parse_pem_or_der_certs, parse_pem_or_der_private_key,
    quic_core::{ConnId, PeerAddr, QuicEvent},
    rustls_pki_types::PrivateKeyDer,
    smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Address, Ipv6Address},
};
use glommio_metal_runtime::{
    MetalSender, metal_unbounded_channel, now, sleep, spawn_local, yield_now,
};

/// Default ALPN protocol negotiated by bare-metal 1-port mTLS & QUIC mux links.
pub const DEFAULT_METAL_MUX_ALPN: &[u8] = b"cluster-core-mux/1";

const MUX_OUTBOUND_QUEUE_CAP: usize = 256;
const MUX_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const MUX_RECONNECT_BACKOFF: Duration = Duration::from_millis(80);
const MAX_QUIC_STREAM_PENDING: usize = 512 * 1024;

#[inline]
pub(crate) fn to_smol_endpoint(sa: SocketAddr) -> Option<IpEndpoint> {
    match sa {
        SocketAddr::V4(v4) => Some(IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(v4.ip().octets())),
            v4.port(),
        )),
        SocketAddr::V6(v6) => Some(IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Address::from_octets(v6.ip().octets())),
            v6.port(),
        )),
    }
}

#[inline]
pub(crate) fn from_smol_endpoint(ep: IpEndpoint) -> Option<SocketAddr> {
    match ep.addr {
        IpAddress::Ipv4(v4) => Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(v4.octets()),
            ep.port,
        ))),
        IpAddress::Ipv6(v6) => Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(v6.octets()),
            ep.port,
            0,
            0,
        ))),
    }
}

#[inline]
fn to_quic_peer(sa: SocketAddr) -> Option<PeerAddr> {
    match sa {
        SocketAddr::V4(v4) => Some(PeerAddr::v4(v4.ip().octets(), v4.port())),
        SocketAddr::V6(v6) => Some(PeerAddr::v6(v6.ip().octets(), v6.port())),
    }
}

#[inline]
fn from_quic_peer(peer: PeerAddr) -> Option<SocketAddr> {
    if peer.is_v6 {
        Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(peer.ip),
            peer.port,
            0,
            0,
        )))
    } else {
        peer.as_v4()
            .map(|oct| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(oct), peer.port)))
    }
}

/// Configuration for bare-metal 1-port QUIC v1 peer-to-peer control mux
/// ([`MetalTransportKind::QuicMux`]).
#[derive(Clone)]
pub struct MetalQuicPeerConfig {
    /// X.509 DER certificate chain presented by this node (leaf first).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// PKCS#8 Ed25519 private key DER bytes (redacted from `Debug`).
    pub pkcs8_key_der: Vec<u8>,
    /// Optional pinned peer leaf certificate DER for strict leaf pinning.
    pub pinned_leaf_der: Option<Vec<u8>>,
    /// Verified server DNS SNI name for outbound QUIC peer dials.
    pub server_name: String,
    /// Negotiated QUIC ALPN protocols (defaults to `[DEFAULT_METAL_MUX_ALPN]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Maximum simultaneous QUIC peer connections (default `64`).
    pub max_connections: usize,
}

impl fmt::Debug for MetalQuicPeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetalQuicPeerConfig")
            .field("cert_count", &self.cert_chain_der.len())
            .field("pkcs8_key_der", &"<redacted>")
            .field("has_pinned_leaf", &self.pinned_leaf_der.is_some())
            .field("server_name", &self.server_name)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl MetalQuicPeerConfig {
    /// Builds a [`MetalQuicPeerConfig`] from PEM or DER certificate and Ed25519
    /// PKCS#8 private key material.
    pub fn from_pem_or_der(
        cert_bytes: &[u8],
        key_bytes: &[u8],
        server_name: impl Into<String>,
        pinned_leaf_der: Option<Vec<u8>>,
    ) -> Result<Self, TransportError> {
        let certs = parse_pem_or_der_certs(cert_bytes)
            .map_err(|e| TransportError::Io(format!("quic cert parse: {e}")))?;
        let key = parse_pem_or_der_private_key(key_bytes)
            .map_err(|e| TransportError::Io(format!("quic key parse: {e}")))?;
        let pkcs8 = match key {
            PrivateKeyDer::Pkcs8(p) => p.secret_pkcs8_der().to_vec(),
            _ => {
                return Err(TransportError::Io(String::from(
                    "bare-metal QUIC requires PKCS#8 Ed25519 private key",
                )));
            }
        };
        Ok(Self {
            cert_chain_der: certs.into_iter().map(|c| c.as_ref().to_vec()).collect(),
            pkcs8_key_der: pkcs8,
            pinned_leaf_der,
            server_name: server_name.into(),
            alpn_protocols: vec![DEFAULT_METAL_MUX_ALPN.to_vec()],
            max_connections: 64,
        })
    }
}

/// Ops-selectable bare-metal UEFI control-plane transport backend.
#[derive(Clone, Debug, Default)]
pub enum MetalTransportKind {
    /// Split IPv4 UDP sockets for SWIM/Handoff and Raft with `MetalUdpArpGuard`.
    #[default]
    Udp,
    /// Single-port plaintext TCP priority mux (`MuxFrameDecoder` + `MuxOutboundQueue`, zero UDP).
    TcpMux,
    /// Single-port TLS 1.3 mutual-TLS priority mux (zero UDP, passes `ZeroTrustMtls`).
    MtlsMux(MetalTlsConfig),
    /// Single-port QUIC v1 encrypted priority mux with separate control/bulk uni streams
    /// (passes `QuicMesh`).
    QuicMux(MetalQuicPeerConfig),
}

impl MetalTransportKind {
    /// Declared [`TransportCapabilities`] checked fail-closed against `ClusterPolicy`.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        let mut caps = match self {
            Self::Udp => TransportCapabilities::udp("metal-udp"),
            Self::TcpMux => TransportCapabilities::tcp_mux("metal-tcp-mux"),
            Self::MtlsMux(_) => TransportCapabilities::mtls_mux("metal-mtls-mux"),
            Self::QuicMux(_) => TransportCapabilities::quic_mux("metal-quic-mux", false),
        };
        caps.supports_ipv6 = true;
        caps
    }

    /// Resolves the active bare-metal transport purely from [`ClusterBootConfig`]
    /// and calibrated [`MetalWallClock`], failing closed if encrypted/mTLS/QUIC
    /// transport is requested without complete TLS material.
    pub fn from_boot_config(
        cfg: &ClusterBootConfig,
        clock: &MetalWallClock,
    ) -> Result<(Self, Option<MetalTlsConfig>), TransportError> {
        let tp: Arc<dyn glommio_metal_net::rustls::time_provider::TimeProvider> =
            Arc::new(clock.clone());
        let parsed_tls = match cfg.tls.as_ref() {
            Some(mat) if mat.is_complete() => {
                let mtls = MetalTlsConfig::from_pem_or_der_mtls(
                    &mat.ca_bytes,
                    &mat.cert_bytes,
                    &mat.key_bytes,
                    &mat.server_name,
                    vec![DEFAULT_METAL_MUX_ALPN.to_vec()],
                    tp,
                )
                .map_err(|e| TransportError::Io(format!("invalid TLS boot material: {e}")))?;
                Some(mtls)
            }
            _ => None,
        };

        let kind = match cfg.transport_mode {
            BootTransportMode::Udp => Self::Udp,
            BootTransportMode::TcpMux => Self::TcpMux,
            BootTransportMode::MtlsMux => {
                let mtls = parsed_tls.clone().ok_or_else(|| {
                    TransportError::Io(String::from(
                        "transport=mtls-mux requires complete tls_ca_b64/tls_cert_b64/tls_key_b64",
                    ))
                })?;
                Self::MtlsMux(mtls)
            }
            BootTransportMode::QuicMux => {
                let mat = cfg.tls.as_ref().filter(|m| !m.cert_bytes.is_empty() && !m.key_bytes.is_empty()).ok_or_else(|| {
                    TransportError::Io(String::from(
                        "transport=quic-mux requires tls_cert_b64 and tls_key_b64",
                    ))
                })?;
                let qcfg = MetalQuicPeerConfig::from_pem_or_der(
                    &mat.cert_bytes,
                    &mat.key_bytes,
                    &mat.server_name,
                    None,
                )?;
                Self::QuicMux(qcfg)
            }
        };

        Ok((kind, parsed_tls))
    }
}

struct TcpPeerLane {
    queue: RefCell<MuxOutboundQueue>,
    wake_tx: MetalSender<()>,
}

struct QuicPeerOut {
    conn_id: Option<ConnId>,
    queue: MuxOutboundQueue,
    prio_sid: Option<u64>,
    bulk_sid: Option<u64>,
    prio_buf: Vec<u8>,
    prio_off: usize,
    bulk_buf: Vec<u8>,
    bulk_off: usize,
}

impl QuicPeerOut {
    fn new(priority_reserved_pct: u8) -> Self {
        Self {
            conn_id: None,
            queue: MuxOutboundQueue::new(MUX_OUTBOUND_QUEUE_CAP, priority_reserved_pct),
            prio_sid: None,
            bulk_sid: None,
            prio_buf: Vec::new(),
            prio_off: 0,
            bulk_buf: Vec::new(),
            bulk_off: 0,
        }
    }
}

enum MetalBackend {
    Udp {
        swim_udp: RefCell<MetalUdpSocket>,
        raft_udp: RefCell<MetalUdpSocket>,
        arp_guard: RefCell<MetalUdpArpGuard>,
    },
    StreamMux {
        server: RefCell<MetalStreamServer>,
        slot_decoders: RefCell<Vec<MuxFrameDecoder>>,
        tls: Option<MetalTlsConfig>,
        resolver: MetalDnsResolver,
        peers: RefCell<BTreeMap<SocketAddr, Rc<TcpPeerLane>>>,
        priority_reserved_pct: u8,
        with_crc: bool,
        shutdown: Arc<AtomicBool>,
    },
    QuicMux {
        endpoint: RefCell<Box<MetalQuicEndpoint>>,
        server_name: String,
        rx_decoders: RefCell<BTreeMap<(ConnId, u64), MuxFrameDecoder>>,
        peers: RefCell<BTreeMap<SocketAddr, QuicPeerOut>>,
        priority_reserved_pct: u8,
        max_frame_bytes: usize,
        with_crc: bool,
        rx_tmp: RefCell<Vec<u8>>,
    },
}

/// Unified bare-metal UEFI [`ControlTransport`] supporting split UDP, 1-port TCP
/// priority mux, 1-port TLS 1.3 mTLS priority mux, and 1-port QUIC v1 priority mux.
pub struct MetalControlTransport {
    net: Rc<RefCell<MetalNetStack<'static>>>,
    caps: TransportCapabilities,
    local_addr: SocketAddr,
    policy: ClusterPolicy,
    backend: MetalBackend,
    inbound: RefCell<VecDeque<InboundControl>>,
}

impl fmt::Debug for MetalControlTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetalControlTransport")
            .field("name", &self.caps.name)
            .field("local_addr", &self.local_addr)
            .field("queued_inbound", &self.inbound.borrow().len())
            .finish()
    }
}

impl MetalControlTransport {
    /// Binds and validates `kind` fail-closed against `policy` on `net`.
    pub fn bind(
        net: Rc<RefCell<MetalNetStack<'static>>>,
        local_ip: Ipv4Addr,
        swim_port: u16,
        raft_port: u16,
        mux_port: Option<u16>,
        kind: MetalTransportKind,
        policy: ClusterPolicy,
    ) -> Result<Self, TransportError> {
        let caps = kind.capabilities();
        policy
            .validate_transport(&caps, None)
            .map_err(|v| TransportError::Io(format!("policy rejected transport: {v}")))?;

        let max_frame_bytes = policy.transport.max_frame_bytes;
        let priority_reserved_pct = policy.transport.control_priority_reserved_pct;
        let with_crc = policy.security.require_crc32c;

        let (local_addr, backend) = match kind {
            MetalTransportKind::Udp => {
                let (swim_udp, raft_udp) = {
                    let mut st = net.borrow_mut();
                    let swim_udp = MetalUdpSocket::bind(st.sockets_mut(), swim_port, 64, 64)
                        .map_err(|e| TransportError::Io(format!("bind SWIM UDP: {e:?}")))?;
                    let raft_udp = MetalUdpSocket::bind(st.sockets_mut(), raft_port, 64, 64)
                        .map_err(|e| TransportError::Io(format!("bind Raft UDP: {e:?}")))?;
                    (swim_udp, raft_udp)
                };
                (
                    SocketAddr::new(IpAddr::V4(local_ip), swim_port),
                    MetalBackend::Udp {
                        swim_udp: RefCell::new(swim_udp),
                        raft_udp: RefCell::new(raft_udp),
                        arp_guard: RefCell::new(MetalUdpArpGuard::new()),
                    },
                )
            }
            MetalTransportKind::TcpMux => {
                let port = mux_port.unwrap_or(swim_port);
                let slots = 16usize;
                let server = {
                    let mut st = net.borrow_mut();
                    MetalStreamServer::new(
                        st.sockets_mut(),
                        None,
                        StreamServerConfig {
                            port,
                            slots,
                            ..StreamServerConfig::default()
                        },
                    )
                };
                let decoders = (0..slots)
                    .map(|_| MuxFrameDecoder::new(max_frame_bytes, with_crc))
                    .collect();
                let resolver = MetalDnsResolver::new(Rc::clone(&net), None);
                (
                    SocketAddr::new(IpAddr::V4(local_ip), port),
                    MetalBackend::StreamMux {
                        server: RefCell::new(server),
                        slot_decoders: RefCell::new(decoders),
                        tls: None,
                        resolver,
                        peers: RefCell::new(BTreeMap::new()),
                        priority_reserved_pct,
                        with_crc,
                        shutdown: Arc::new(AtomicBool::new(false)),
                    },
                )
            }
            MetalTransportKind::MtlsMux(mtls_cfg) => {
                let port = mux_port.unwrap_or(swim_port);
                let slots = 16usize;
                let server = {
                    let mut st = net.borrow_mut();
                    MetalStreamServer::new(
                        st.sockets_mut(),
                        Some(Arc::clone(&mtls_cfg.server_config)),
                        StreamServerConfig {
                            port,
                            slots,
                            ..StreamServerConfig::default()
                        },
                    )
                };
                let decoders = (0..slots)
                    .map(|_| MuxFrameDecoder::new(max_frame_bytes, with_crc))
                    .collect();
                let resolver = MetalDnsResolver::new(Rc::clone(&net), None);
                (
                    SocketAddr::new(IpAddr::V4(local_ip), port),
                    MetalBackend::StreamMux {
                        server: RefCell::new(server),
                        slot_decoders: RefCell::new(decoders),
                        tls: Some(mtls_cfg),
                        resolver,
                        peers: RefCell::new(BTreeMap::new()),
                        priority_reserved_pct,
                        with_crc,
                        shutdown: Arc::new(AtomicBool::new(false)),
                    },
                )
            }
            MetalTransportKind::QuicMux(qcfg) => {
                let port = mux_port.unwrap_or(swim_port);
                let endpoint = {
                    let mut st = net.borrow_mut();
                    MetalQuicEndpoint::bind_peer_ed25519(
                        st.sockets_mut(),
                        port,
                        64,
                        64,
                        0,
                        qcfg.max_connections,
                        qcfg.cert_chain_der,
                        &qcfg.pkcs8_key_der,
                        qcfg.pinned_leaf_der,
                        qcfg.alpn_protocols,
                    )
                    .map_err(|e| TransportError::Io(format!("bind QUIC mux: {e:?}")))?
                };
                (
                    SocketAddr::new(IpAddr::V4(local_ip), port),
                    MetalBackend::QuicMux {
                        endpoint: RefCell::new(Box::new(endpoint)),
                        server_name: qcfg.server_name,
                        rx_decoders: RefCell::new(BTreeMap::new()),
                        peers: RefCell::new(BTreeMap::new()),
                        priority_reserved_pct,
                        max_frame_bytes,
                        with_crc,
                        rx_tmp: RefCell::new(vec![0u8; 8192]),
                    },
                )
            }
        };

        Ok(Self {
            net,
            caps,
            local_addr,
            policy,
            backend,
            inbound: RefCell::new(VecDeque::new()),
        })
    }

    /// Returns the declared [`TransportCapabilities`] for this active transport.
    #[inline]
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        self.caps
    }

    /// Signals background outbound peer stream tasks (if any) to exit cleanly.
    pub fn shutdown(&self) {
        if let MetalBackend::StreamMux { ref shutdown, .. } = self.backend {
            shutdown.store(true, Ordering::Release);
        }
    }

    /// Returns `true` when this transport spawns local async tasks that borrow
    /// `MetalNetStack` (so Core 0 must avoid holding `net.borrow_mut()` across `.await`).
    #[inline]
    #[must_use]
    pub const fn uses_async_net_tasks(&self) -> bool {
        matches!(self.backend, MetalBackend::StreamMux { .. })
    }

    /// Returns the single-port QUIC UDP port when [`MetalTransportKind::QuicMux`]
    /// is active so multi-queue RSS steering routes peer QUIC frames to Core 0.
    #[inline]
    #[must_use]
    pub const fn mux_udp_port(&self) -> Option<u16> {
        match self.backend {
            MetalBackend::QuicMux { .. } => Some(self.local_addr.port()),
            _ => None,
        }
    }

    /// Returns `true` if `addr` satisfies `policy`'s pre-handshake IP/CIDR allowlist.
    #[inline]
    fn allows_peer(&self, addr: SocketAddr) -> bool {
        self.policy.admit_source_addr(addr, None).is_ok()
    }

    /// Polls NIC ingress (without blocking), drains newly arrived frames into
    /// the inbound queue, and returns the count of newly queued messages.
    ///
    /// Callers that already polled `MetalNetStack::poll_ingress()` on this tick
    /// should call [`Self::drain_sockets`] instead to avoid double-polling NIC RX.
    pub fn poll_ingress(&self, now_ms: u64, now_us: u64) -> usize {
        {
            let mut st = self.net.borrow_mut();
            let _ = st.poll_ingress();
        }
        self.drain_sockets(now_ms, now_us, true)
    }

    /// Drains ready control packets/frames from already-polled `smoltcp` sockets
    /// and pumps QUIC egress/timers when in `QuicMux` mode.
    pub fn drain_sockets(&self, now_ms: u64, now_us: u64, scan_listeners: bool) -> usize {
        let mut added = 0usize;
        match &self.backend {
            MetalBackend::Udp {
                swim_udp,
                raft_udp,
                arp_guard,
            } => {
                let mut st = self.net.borrow_mut();
                let mut q = self.inbound.borrow_mut();
                let mut guard = arp_guard.borrow_mut();
                {
                    let mut swim = swim_udp.borrow_mut();
                    while let Some(pkt) = swim.try_recv_in_place(st.sockets_mut(), |data, ep| {
                        from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
                    }) {
                        if let Some((from_addr, payload)) = pkt {
                            if !self.allows_peer(from_addr) {
                                continue;
                            }
                            if let SocketAddr::V4(v4) = from_addr {
                                guard.note_peer_alive(v4.ip().octets());
                            }
                            let channel = if payload.len() >= 5 && (payload[4] == 20 || payload[4] == 21) {
                                ControlChannel::Handoff
                            } else {
                                ControlChannel::Swim
                            };
                            q.push_back(InboundControl {
                                from_addr,
                                channel,
                                payload,
                            });
                            added += 1;
                        }
                    }
                }
                {
                    let mut raft = raft_udp.borrow_mut();
                    while let Some(pkt) = raft.try_recv_in_place(st.sockets_mut(), |data, ep| {
                        from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
                    }) {
                        if let Some((from_addr, payload)) = pkt {
                            if !self.allows_peer(from_addr) {
                                continue;
                            }
                            if let SocketAddr::V4(v4) = from_addr {
                                guard.note_peer_alive(v4.ip().octets());
                            }
                            q.push_back(InboundControl {
                                from_addr,
                                channel: ControlChannel::Raft,
                                payload,
                            });
                            added += 1;
                        }
                    }
                }
            }
            MetalBackend::StreamMux {
                server,
                slot_decoders,
                ..
            } => {
                let mut st = self.net.borrow_mut();
                let mut srv = server.borrow_mut();
                let mut q = self.inbound.borrow_mut();
                let _ = srv.poll(
                    st.sockets_mut(),
                    now_ms,
                    scan_listeners,
                    |ep| from_smol_endpoint(ep).is_some_and(|sa| self.allows_peer(sa)),
                    |slot_idx, remote_ep, data| {
                        let Some(from_addr) = from_smol_endpoint(remote_ep) else {
                            return false;
                        };
                        let mut decoders = slot_decoders.borrow_mut();
                        let dec = &mut decoders[slot_idx];
                        dec.push_bytes(data);
                        loop {
                            match dec.try_decode() {
                                Ok(Some(frame)) => {
                                    q.push_back(InboundControl {
                                        from_addr,
                                        channel: frame.channel,
                                        payload: frame.payload,
                                    });
                                    added += 1;
                                }
                                Ok(None) => return true,
                                Err(_) => return false,
                            }
                        }
                    },
                    |slot_idx| {
                        slot_decoders.borrow_mut()[slot_idx] = MuxFrameDecoder::new(
                            self.policy.transport.max_frame_bytes,
                            self.policy.security.require_crc32c,
                        );
                    },
                );
            }
            MetalBackend::QuicMux {
                endpoint,
                rx_decoders,
                peers,
                max_frame_bytes,
                with_crc,
                rx_tmp,
                ..
            } => {
                let mut st = self.net.borrow_mut();
                let mut ep = endpoint.borrow_mut();
                let mut decs = rx_decoders.borrow_mut();
                let mut q = self.inbound.borrow_mut();
                let mut tmp = rx_tmp.borrow_mut();
                let mut decoded_frames: Vec<(ConnId, ControlChannel, Vec<u8>)> = Vec::new();

                ep.poll_ingress_filtered(
                    st.sockets_mut(),
                    now_us,
                    |remote_ep| from_smol_endpoint(remote_ep).is_some_and(|sa| self.allows_peer(sa)),
                    |cid, conn| {
                        while let Some(ev) = conn.poll_event() {
                            match ev {
                                QuicEvent::StreamReadable(sid) => {
                                    let dec = decs.entry((cid, sid)).or_insert_with(|| {
                                        MuxFrameDecoder::new(*max_frame_bytes, *with_crc)
                                    });
                                    loop {
                                        match conn.stream_recv(sid, &mut tmp) {
                                            Ok((0, _)) | Err(_) => break,
                                            Ok((n, fin)) => {
                                                dec.push_bytes(&tmp[..n]);
                                                loop {
                                                    match dec.try_decode() {
                                                        Ok(Some(frame)) => {
                                                            decoded_frames.push((
                                                                cid,
                                                                frame.channel,
                                                                frame.payload,
                                                            ));
                                                        }
                                                        Ok(None) => break,
                                                        Err(_) => {
                                                            conn.close(
                                                                true,
                                                                1,
                                                                b"mux_frame_err",
                                                                now_us,
                                                            );
                                                            break;
                                                        }
                                                    }
                                                }
                                                if fin {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                QuicEvent::StreamFinished(sid)
                                | QuicEvent::StreamReset { stream_id: sid, .. } => {
                                    decs.remove(&(cid, sid));
                                }
                                QuicEvent::Closed { .. } => {
                                    decs.retain(|&(c, _), _| c != cid);
                                }
                                _ => {}
                            }
                        }
                    },
                );

                // Resolve authentic peer SocketAddr for each decoded QUIC frame via the endpoint table.
                for (cid, channel, payload) in decoded_frames {
                    let Some(from_addr) = ep.endpoint().peer_addr(cid).and_then(from_quic_peer) else {
                        continue;
                    };
                    if !self.allows_peer(from_addr) {
                        continue;
                    }
                    q.push_back(InboundControl {
                        from_addr,
                        channel,
                        payload,
                    });
                    added += 1;
                }

                // Pump outbound QUIC streams + flush egress datagrams.
                let mut peer_map = peers.borrow_mut();
                pump_quic_outbound(&mut ep, &mut peer_map, *with_crc, now_us);
                let _ = ep.flush_egress(st.sockets_mut(), now_us);
            }
        }
        added
    }

    /// Pops one received [`InboundControl`] message without blocking.
    #[inline]
    pub fn try_pop_inbound(&self) -> Option<InboundControl> {
        self.inbound.borrow_mut().pop_front()
    }

    /// Enqueues or immediately transmits one outbound [`ControlEnvelope`].
    pub fn send_nonblocking(
        &self,
        envelope: ControlEnvelope,
        now_ms: u64,
        now_us: u64,
    ) -> Result<(), TransportError> {
        if !self.allows_peer(envelope.to_addr) {
            return Err(TransportError::Unreachable(envelope.to_addr));
        }
        match &self.backend {
            MetalBackend::Udp {
                swim_udp,
                raft_udp,
                arp_guard,
            } => {
                let Some(ep) = to_smol_endpoint(envelope.to_addr) else {
                    return Err(TransportError::Unreachable(envelope.to_addr));
                };
                let mut st = self.net.borrow_mut();
                let mut guard = arp_guard.borrow_mut();
                let mut spill = self.inbound.borrow_mut();
                match envelope.channel {
                    ControlChannel::Raft => {
                        let mut raft = raft_udp.borrow_mut();
                        guard.send_isolated(
                            &mut st,
                            &mut raft,
                            ep,
                            &envelope.payload,
                            now_ms,
                            |data, remote| {
                                if let Some(from_addr) = from_smol_endpoint(remote)
                                    && self.allows_peer(from_addr)
                                {
                                    spill.push_back(InboundControl {
                                        from_addr,
                                        channel: ControlChannel::Raft,
                                        payload: data.to_vec(),
                                    });
                                }
                            },
                        );
                    }
                    _ => {
                        let mut swim = swim_udp.borrow_mut();
                        guard.send_isolated(
                            &mut st,
                            &mut swim,
                            ep,
                            &envelope.payload,
                            now_ms,
                            |data, remote| {
                                if let Some(from_addr) = from_smol_endpoint(remote)
                                    && self.allows_peer(from_addr)
                                {
                                    let ch = if data.len() >= 5 && (data[4] == 20 || data[4] == 21)
                                    {
                                        ControlChannel::Handoff
                                    } else {
                                        ControlChannel::Swim
                                    };
                                    spill.push_back(InboundControl {
                                        from_addr,
                                        channel: ch,
                                        payload: data.to_vec(),
                                    });
                                }
                            },
                        );
                    }
                }
                Ok(())
            }
            MetalBackend::StreamMux {
                tls,
                resolver,
                peers,
                priority_reserved_pct,
                with_crc,
                shutdown,
                ..
            } => {
                let remote_ep = to_smol_endpoint(envelope.to_addr)
                    .ok_or(TransportError::Unreachable(envelope.to_addr))?;
                let lane = {
                    let mut map = peers.borrow_mut();
                    if let Some(existing) = map.get(&envelope.to_addr) {
                        Rc::clone(existing)
                    } else {
                        let (wake_tx, wake_rx) = metal_unbounded_channel::<()>();
                        let lane = Rc::new(TcpPeerLane {
                            queue: RefCell::new(MuxOutboundQueue::new(
                                MUX_OUTBOUND_QUEUE_CAP,
                                *priority_reserved_pct,
                            )),
                            wake_tx,
                        });
                        map.insert(envelope.to_addr, Rc::clone(&lane));
                        let lane_bg = Rc::clone(&lane);
                        let res_bg = resolver.clone();
                        let tls_bg = tls.clone();
                        let sh = Arc::clone(shutdown);
                        let crc = *with_crc;
                        let remote_ip = remote_ep.addr;
                        let remote_port = remote_ep.port;
                        spawn_local(metal_mux_peer_tx_loop(
                            res_bg,
                            remote_ip,
                            remote_port,
                            tls_bg,
                            lane_bg,
                            wake_rx,
                            crc,
                            sh,
                        ))
                        .detach();
                        lane
                    }
                };
                let pushed = lane.queue.borrow_mut().push(MuxFrame {
                    channel: envelope.channel,
                    priority: envelope.channel.is_priority(),
                    payload: envelope.payload,
                });
                if pushed {
                    let _ = lane.wake_tx.try_send(());
                }
                Ok(())
            }
            MetalBackend::QuicMux {
                endpoint,
                server_name,
                peers,
                priority_reserved_pct,
                with_crc,
                ..
            } => {
                let Some(peer_addr) = to_quic_peer(envelope.to_addr) else {
                    return Err(TransportError::Unreachable(envelope.to_addr));
                };
                let mut ep = endpoint.borrow_mut();
                let mut map = peers.borrow_mut();
                let entry = map
                    .entry(envelope.to_addr)
                    .or_insert_with(|| QuicPeerOut::new(*priority_reserved_pct));
                let need_connect = match entry.conn_id {
                    Some(cid) => ep.endpoint().get(cid).is_none_or(|c| c.is_closing_or_closed()),
                    None => true,
                };
                if need_connect {
                    entry.prio_sid = None;
                    entry.bulk_sid = None;
                    entry.prio_buf.clear();
                    entry.prio_off = 0;
                    entry.bulk_buf.clear();
                    entry.bulk_off = 0;
                    if let Ok(cid) = ep.connect(peer_addr, server_name.clone(), now_us) {
                        entry.conn_id = Some(cid);
                    }
                }
                let _ = entry.queue.push(MuxFrame {
                    channel: envelope.channel,
                    priority: envelope.channel.is_priority(),
                    payload: envelope.payload,
                });
                pump_quic_outbound(&mut ep, &mut map, *with_crc, now_us);
                let mut st = self.net.borrow_mut();
                let _ = ep.flush_egress(st.sockets_mut(), now_us);
                Ok(())
            }
        }
    }
}

fn pump_quic_outbound(
    ep: &mut MetalQuicEndpoint,
    peers: &mut BTreeMap<SocketAddr, QuicPeerOut>,
    with_crc: bool,
    _now_us: u64,
) {
    for entry in peers.values_mut() {
        let Some(cid) = entry.conn_id else {
            continue;
        };
        let Some(conn) = ep.endpoint_mut().get_mut(cid) else {
            entry.conn_id = None;
            continue;
        };
        if !conn.is_established() {
            continue;
        }
        // Flush any buffered priority/bulk bytes first.
        if let Some(sid) = entry.prio_sid
            && entry.prio_off < entry.prio_buf.len()
            && let Ok(n) = conn.stream_send(sid, &entry.prio_buf[entry.prio_off..], false)
        {
            entry.prio_off += n;
            if entry.prio_off >= entry.prio_buf.len() {
                entry.prio_buf.clear();
                entry.prio_off = 0;
            }
        }
        if let Some(sid) = entry.bulk_sid
            && entry.bulk_off < entry.bulk_buf.len()
            && let Ok(n) = conn.stream_send(sid, &entry.bulk_buf[entry.bulk_off..], false)
        {
            entry.bulk_off += n;
            if entry.bulk_off >= entry.bulk_buf.len() {
                entry.bulk_buf.clear();
                entry.bulk_off = 0;
            }
        }

        while !entry.queue.is_empty() {
            if entry.prio_buf.len() >= MAX_QUIC_STREAM_PENDING
                && entry.bulk_buf.len() >= MAX_QUIC_STREAM_PENDING
            {
                break;
            }
            let Some(frame) = entry.queue.pop() else {
                break;
            };
            let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
            if frame.priority {
                if entry.prio_sid.is_none() {
                    entry.prio_sid = conn.open_uni_stream().ok();
                }
                if let Some(sid) = entry.prio_sid {
                    entry.prio_buf.extend_from_slice(&wire);
                    if let Ok(n) = conn.stream_send(sid, &entry.prio_buf[entry.prio_off..], false) {
                        entry.prio_off += n;
                        if entry.prio_off >= entry.prio_buf.len() {
                            entry.prio_buf.clear();
                            entry.prio_off = 0;
                        }
                    }
                }
            } else {
                if entry.bulk_sid.is_none() {
                    entry.bulk_sid = conn.open_uni_stream().ok();
                }
                if let Some(sid) = entry.bulk_sid {
                    entry.bulk_buf.extend_from_slice(&wire);
                    if let Ok(n) = conn.stream_send(sid, &entry.bulk_buf[entry.bulk_off..], false) {
                        entry.bulk_off += n;
                        if entry.bulk_off >= entry.bulk_buf.len() {
                            entry.bulk_buf.clear();
                            entry.bulk_off = 0;
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn metal_mux_peer_tx_loop(
    resolver: MetalDnsResolver,
    remote_ip: IpAddress,
    remote_port: u16,
    tls: Option<MetalTlsConfig>,
    lane: Rc<TcpPeerLane>,
    mut wake_rx: glommio_metal_runtime::MetalReceiver<()>,
    with_crc: bool,
    shutdown: Arc<AtomicBool>,
) {
    use glommio_metal_net::MetalClientStream;

    let mut conn: Option<MetalClientStream> = None;
    while !shutdown.load(Ordering::Acquire) {
        let maybe_frame = lane.queue.borrow_mut().pop();
        let Some(frame) = maybe_frame else {
            if wake_rx.recv().await.is_none() {
                break;
            }
            continue;
        };
        let wire = encode_mux_frame(frame.channel, &frame.payload, with_crc);
        if let Some(ref mut s) = conn {
            if s.write_all(&wire, Some(MUX_DIAL_TIMEOUT)).await.is_ok() {
                continue;
            }
            conn = None;
        }
        let local_port = resolver.alloc_ephemeral_port();
        if let Ok(tcp) = MetalTcpStream::connect_ip(
            Rc::clone(resolver.stack()),
            remote_ip,
            remote_port,
            local_port,
            32 * 1024,
            32 * 1024,
            MUX_DIAL_TIMEOUT,
        )
        .await
        {
            let stream_res = if let Some(ref tls_cfg) = tls {
                MetalClientStream::Plain(tcp)
                    .upgrade_tls(
                        Arc::clone(&tls_cfg.client_config),
                        tls_cfg.server_name.clone(),
                        MUX_DIAL_TIMEOUT,
                    )
                    .await
            } else {
                Ok(MetalClientStream::Plain(tcp))
            };
            if let Ok(mut stream) = stream_res
                && stream.write_all(&wire, Some(MUX_DIAL_TIMEOUT)).await.is_ok()
            {
                conn = Some(stream);
                continue;
            }
        }
        sleep(MUX_RECONNECT_BACKOFF).await;
    }
}

impl ControlTransport for MetalControlTransport {
    fn capabilities(&self) -> TransportCapabilities {
        self.caps
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn send_control<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>> {
        Box::pin(async move {
            let ns = now().as_nanos();
            self.send_nonblocking(envelope, ns / 1_000_000, ns / 1_000)
        })
    }

    fn recv_control<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<InboundControl, TransportError>> + 'a>> {
        Box::pin(async move {
            loop {
                if let Some(msg) = self.try_pop_inbound() {
                    return Ok(msg);
                }
                let ns = now().as_nanos();
                let _ = self.poll_ingress(ns / 1_000_000, ns / 1_000);
                if let Some(msg) = self.try_pop_inbound() {
                    return Ok(msg);
                }
                yield_now().await;
            }
        })
    }
}


//! Opt-in bare-metal [`actor_core`] + [`actor_store_s3`] + [`cluster_core`]
//! runtime and cluster hosting bridge (`feature = "actor"`).
//!
//! Pure Layer 4 SDK bridge with zero dependency on any example or leaf
//! application crate. Leaf UEFI apps compose [`MetalActorSystem`],
//! [`MetalActorRuntime`], [`MetalActorCluster`], [`actor_core`], and
//! [`actor_store_s3`] directly over [`crate::MetalS3Client`] and
//! [`MetalUdpControlTransport`].

use alloc::{boxed::Box, collections::VecDeque, rc::Rc, sync::Arc, vec::Vec};
use core::{
    cell::RefCell,
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
};

pub use crate::transport::{
    DEFAULT_METAL_MUX_ALPN, MetalControlTransport, MetalQuicPeerConfig, MetalTransportKind,
};
pub use actor_core;
pub use actor_core::cluster::{
    ClusterBootConfig, ClusterControlPlane, ClusterPolicy, ClusterProfile, ControlPlaneDriver,
    ControlPlaneTopologyProvider, ControlTransport, PolicyHook, PolicyViolation, SbrPolicy,
    SharedTopologyHandle, TabletLifecycleAction, TransportCapabilities, TransportError,
};
pub use actor_store_s3;
use cluster_core::{
    ControlChannel, ControlEnvelope, DriverError, InboundControl, RaftStatePersistence,
};
use glommio_metal_net::{
    MetalNetStack, MetalUdpArpGuard, MetalUdpSocket,
    smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Address, Ipv6Address},
};
pub use glommio_metal_runtime::actor::{
    MetalActorRef, MetalActorRuntime, MetalActorSystem, MetalAmbient, MetalEventBus,
    MetalGroupRouter, MetalPoolRouter, MetalReceptionist, MetalRecipient, MetalShardRegion,
    MetalShardedCore, MetalSleep, MetalSystemRuntime, spawn_local_actor,
};
use glommio_metal_runtime::{now, yield_now};

fn to_smol_endpoint(sa: SocketAddr) -> Option<IpEndpoint> {
    match sa.ip() {
        IpAddr::V4(v4) => Some(IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
            sa.port(),
        )),
        IpAddr::V6(v6) => Some(IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
            sa.port(),
        )),
    }
}

fn from_smol_endpoint(ep: IpEndpoint) -> Option<SocketAddr> {
    match ep.addr {
        IpAddress::Ipv4(v4) => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(v4.octets())),
            ep.port,
        )),
        IpAddress::Ipv6(v6) => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(v6.octets())),
            ep.port,
        )),
    }
}

/// Bare-metal UEFI [`ControlTransport`] bridging [`cluster_core::ClusterControlPlane`]
/// directly onto [`MetalNetStack`] + [`MetalUdpSocket`] (SWIM + Raft) with
/// [`MetalUdpArpGuard`] isolation.
///
/// Declares IPv4-only UDP capabilities so fail-closed Ops policies such as
/// [`ClusterProfile::ZeroTrustMtls`] reject unencrypted bare-metal UDP at boot.
pub struct MetalUdpControlTransport {
    net: Rc<RefCell<MetalNetStack<'static>>>,
    local_addr: SocketAddr,
    swim_udp: RefCell<MetalUdpSocket>,
    raft_udp: RefCell<MetalUdpSocket>,
    arp_guard: RefCell<MetalUdpArpGuard>,
    inbound: RefCell<VecDeque<InboundControl>>,
}

impl fmt::Debug for MetalUdpControlTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetalUdpControlTransport")
            .field("local_addr", &self.local_addr)
            .field("queued_inbound", &self.inbound.borrow().len())
            .finish()
    }
}

impl MetalUdpControlTransport {
    /// Binds bare-metal SWIM and Raft UDP sockets on `net` for `local_ip`.
    pub fn bind(
        net: Rc<RefCell<MetalNetStack<'static>>>,
        local_ip: Ipv4Addr,
        swim_port: u16,
        raft_port: u16,
    ) -> Result<Self, TransportError> {
        let (swim_udp, raft_udp) = {
            let mut st = net.borrow_mut();
            let swim_udp = MetalUdpSocket::bind(st.sockets_mut(), swim_port, 64, 64)
                .map_err(|e| TransportError::Io(alloc::format!("bind SWIM UDP: {e:?}")))?;
            let raft_udp = MetalUdpSocket::bind(st.sockets_mut(), raft_port, 64, 64)
                .map_err(|e| TransportError::Io(alloc::format!("bind Raft UDP: {e:?}")))?;
            (swim_udp, raft_udp)
        };
        Ok(Self {
            net,
            local_addr: SocketAddr::new(IpAddr::V4(local_ip), swim_port),
            swim_udp: RefCell::new(swim_udp),
            raft_udp: RefCell::new(raft_udp),
            arp_guard: RefCell::new(MetalUdpArpGuard::new()),
            inbound: RefCell::new(VecDeque::new()),
        })
    }

    /// Polls NIC ingress once and drains all ready SWIM and Raft UDP datagrams
    /// into the internal [`InboundControl`] queue without blocking.
    pub fn poll_ingress(&self) -> usize {
        let mut st = self.net.borrow_mut();
        let _ = st.poll_ingress();
        let mut added = 0usize;
        let mut q = self.inbound.borrow_mut();

        {
            let mut swim = self.swim_udp.borrow_mut();
            while let Some(pkt) = swim.try_recv_in_place(st.sockets_mut(), |data, ep| {
                from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
            }) {
                if let Some((from_addr, payload)) = pkt {
                    q.push_back(InboundControl {
                        from_addr,
                        channel: ControlChannel::Swim,
                        payload,
                    });
                    added += 1;
                }
            }
        }
        {
            let mut raft = self.raft_udp.borrow_mut();
            while let Some(pkt) = raft.try_recv_in_place(st.sockets_mut(), |data, ep| {
                from_smol_endpoint(ep).map(|sa| (sa, data.to_vec()))
            }) {
                if let Some((from_addr, payload)) = pkt {
                    q.push_back(InboundControl {
                        from_addr,
                        channel: ControlChannel::Raft,
                        payload,
                    });
                    added += 1;
                }
            }
        }
        added
    }

    /// Pops one already-received [`InboundControl`] message without blocking.
    pub fn try_pop_inbound(&self) -> Option<InboundControl> {
        self.inbound.borrow_mut().pop_front()
    }
}

impl ControlTransport for MetalUdpControlTransport {
    fn capabilities(&self) -> TransportCapabilities {
        let mut caps = TransportCapabilities::udp("metal-udp");
        caps.supports_ipv6 = true;
        caps
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn send_control<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + 'a>> {
        Box::pin(async move {
            let Some(ep) = to_smol_endpoint(envelope.to_addr) else {
                return Err(TransportError::Unreachable(envelope.to_addr));
            };
            let now_ms = now().as_nanos() / 1_000_000;
            let mut st = self.net.borrow_mut();
            let mut guard = self.arp_guard.borrow_mut();
            let mut spill = self.inbound.borrow_mut();

            match envelope.channel {
                ControlChannel::Raft => {
                    let mut raft = self.raft_udp.borrow_mut();
                    guard.send_isolated(
                        &mut st,
                        &mut raft,
                        ep,
                        &envelope.payload,
                        now_ms,
                        |data, remote| {
                            if let Some(from_addr) = from_smol_endpoint(remote) {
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
                    let mut swim = self.swim_udp.borrow_mut();
                    guard.send_isolated(
                        &mut st,
                        &mut swim,
                        ep,
                        &envelope.payload,
                        now_ms,
                        |data, remote| {
                            if let Some(from_addr) = from_smol_endpoint(remote) {
                                spill.push_back(InboundControl {
                                    from_addr,
                                    channel: ControlChannel::Swim,
                                    payload: data.to_vec(),
                                });
                            }
                        },
                    );
                }
            }
            Ok(())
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
                let _ = self.poll_ingress();
                if let Some(msg) = self.try_pop_inbound() {
                    return Ok(msg);
                }
                yield_now().await;
            }
        })
    }
}

/// Bare-metal polling extension for [`ControlTransport`] backends driven inside
/// [`MetalActorCluster::poll_and_step`] (implemented by [`MetalControlTransport`]
/// and [`MetalUdpControlTransport`]).
pub trait MetalPollableTransport: ControlTransport {
    /// Polls NIC ingress and drains ready control frames into the internal queue.
    fn poll_metal_ingress(&self, now_ms: u64, now_us: u64) -> usize;

    /// Pops one buffered inbound control message without blocking.
    fn pop_metal_inbound(&self) -> Option<InboundControl>;
}

impl MetalPollableTransport for MetalUdpControlTransport {
    fn poll_metal_ingress(&self, _now_ms: u64, _now_us: u64) -> usize {
        self.poll_ingress()
    }

    fn pop_metal_inbound(&self) -> Option<InboundControl> {
        self.try_pop_inbound()
    }
}

impl MetalPollableTransport for MetalControlTransport {
    fn poll_metal_ingress(&self, now_ms: u64, now_us: u64) -> usize {
        self.poll_ingress(now_ms, now_us)
    }

    fn pop_metal_inbound(&self) -> Option<InboundControl> {
        self.try_pop_inbound()
    }
}

/// Bare-metal UEFI cluster control-plane host binding [`cluster_core::ClusterControlPlane`]
/// and any bare-metal [`ControlTransport`] ([`MetalControlTransport`] for UDP /
/// TCP Mux / mTLS Mux / QUIC Mux, or [`MetalUdpControlTransport`]) directly to
/// an [`actor_core::cluster::ControlPlaneTopologyProvider`].
///
/// Enables [`MetalActorSystem`] and [`MetalShardRegion`] workloads on bare-metal
/// UEFI to observe live SWIM/Raft/SBR virtual-tablet ownership over the exact
/// same `cluster-core` state machine used on Tokio and Linux `io_uring` Glommio.
pub struct MetalActorCluster<
    P: RaftStatePersistence,
    T: ControlTransport = MetalControlTransport,
> {
    driver: ControlPlaneDriver<T, P>,
    topology: Arc<ControlPlaneTopologyProvider>,
}

impl<P: RaftStatePersistence, T: ControlTransport> fmt::Debug for MetalActorCluster<P, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetalActorCluster")
            .field("topology", &self.topology)
            .finish()
    }
}

impl<P: RaftStatePersistence, T: ControlTransport> MetalActorCluster<P, T> {
    /// Validates `transport` and `persistence` fail-closed against `plane.policy()`
    /// and binds an [`actor_core::cluster::ControlPlaneTopologyProvider`] to live
    /// topology updates.
    pub fn try_new(
        plane: ClusterControlPlane,
        transport: T,
        persistence: P,
    ) -> Result<Self, DriverError> {
        let driver = ControlPlaneDriver::try_new(plane, transport, persistence)?;
        let topology = Arc::new(ControlPlaneTopologyProvider::new(driver.topology_handle()));
        Ok(Self { driver, topology })
    }

    /// Returns the live [`actor_core::TopologyProvider`] mirrored from `cluster-core`.
    #[inline]
    #[must_use]
    pub fn topology(&self) -> Arc<ControlPlaneTopologyProvider> {
        Arc::clone(&self.topology)
    }

    /// Returns the raw [`SharedTopologyHandle`] published by [`ControlPlaneDriver`].
    #[inline]
    #[must_use]
    pub fn topology_handle(&self) -> SharedTopologyHandle {
        self.driver.topology_handle()
    }

    /// Borrows the underlying sans-IO [`ClusterControlPlane`].
    #[inline]
    #[must_use]
    pub const fn plane(&self) -> &ClusterControlPlane {
        self.driver.plane()
    }

    /// Mutably borrows the underlying sans-IO [`ClusterControlPlane`].
    #[inline]
    pub fn plane_mut(&mut self) -> &mut ClusterControlPlane {
        self.driver.plane_mut()
    }

    /// Borrows the underlying bare-metal [`ControlTransport`].
    #[inline]
    #[must_use]
    pub const fn transport(&self) -> &T {
        self.driver.transport()
    }
}

impl<P: RaftStatePersistence, T: MetalPollableTransport> MetalActorCluster<P, T> {
    /// Polls NIC ingress, feeds all received SWIM/Raft/Handoff frames into
    /// `cluster-core`, steps one periodic control tick at `now_ns`, persists
    /// Raft state strictly before emitting wire replies, and returns any
    /// [`TabletLifecycleAction`]s.
    pub async fn poll_and_step(
        &mut self,
        now_ns: u64,
    ) -> Result<Vec<TabletLifecycleAction>, DriverError> {
        let _ = self
            .driver
            .transport()
            .poll_metal_ingress(now_ns / 1_000_000, now_ns / 1_000);
        let mut lifecycle = Vec::new();
        while let Some(msg) = self.driver.transport().pop_metal_inbound() {
            lifecycle.extend(self.driver.step_inbound(msg, now_ns).await?);
        }
        lifecycle.extend(self.driver.step_tick(now_ns).await?);
        Ok(lifecycle)
    }
}

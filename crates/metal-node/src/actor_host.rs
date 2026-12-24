//! Opt-in bare-metal [`actor_core`] + [`actor_store_s3`] + [`cluster_core`]
//! runtime and cluster hosting bridge (`feature = "actor"`).
//!
//! Pure Layer 4 SDK bridge with zero dependency on any example or leaf
//! application crate. Leaf UEFI apps compose [`MetalActorSystem`],
//! [`MetalActorRuntime`], [`MetalActorCluster`], [`actor_core`], and
//! [`actor_store_s3`] directly over [`crate::MetalS3Client`] and
//! [`MetalControlTransport`].

use alloc::{sync::Arc, vec::Vec};
use core::fmt;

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
use cluster_core::{DriverError, InboundControl, RaftStatePersistence};
pub use glommio_metal_runtime::actor::{
    MetalActorRef, MetalActorRuntime, MetalActorSystem, MetalAmbient, MetalEventBus,
    MetalGroupRouter, MetalPoolRouter, MetalReceptionist, MetalRecipient, MetalShardRegion,
    MetalShardedCore, MetalSleep, MetalSystemRuntime, spawn_local_actor,
};

/// Bare-metal polling extension for [`ControlTransport`] backends driven inside
/// [`MetalActorCluster::poll_and_step`] (implemented by [`MetalControlTransport`]).
pub trait MetalPollableTransport: ControlTransport {
    /// Polls NIC ingress and drains ready control frames into the internal queue.
    fn poll_metal_ingress(&self, now_ms: u64, now_us: u64) -> usize;

    /// Pops one buffered inbound control message without blocking.
    fn pop_metal_inbound(&self) -> Option<InboundControl>;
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
/// TCP Mux / mTLS Mux / QUIC Mux) directly to an
/// [`actor_core::cluster::ControlPlaneTopologyProvider`].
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

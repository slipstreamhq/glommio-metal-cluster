//! Actor-agnostic bare-metal application trait ([`MetalApp`]), routing context
//! ([`AppContext`], [`KeyRoute`], [`PartitionHandle`]), transparent cross-node
//! forwarding ([`AppOutcome::Forward`]), and the built-in [`KvApp`] workload.
//!
//! Implementing [`MetalApp`] lets any pure `#![no_std]` Rust service run
//! unchanged as a single-node standalone server OR as a multi-AZ Raft + SWIM +
//! S3 cluster purely via `ClusterBootConfig` / IMDSv2 `user_data`.

use alloc::{format, string::String, vec::Vec};
use core::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
};

use tablet_topology::TabletId;

use crate::{
    engine::{ClusterAction, ClusterEngine},
    shard::{LocalShardEngine, ShardEffect},
    tablet_store::{KvPartition, PartitionState},
};

/// Incoming application-plane HTTP request delivered to [`MetalApp::handle_http`].
#[derive(Clone, Copy, Debug)]
pub struct AppRequest<'a> {
    /// HTTP method (`"GET"`, `"PUT"`, `"POST"`, `"DELETE"`, etc.).
    pub method: &'a str,
    /// Path component before `?`.
    pub path: &'a str,
    /// Full request target including optional query string.
    pub raw_path: &'a str,
    /// Request body bytes.
    pub body: &'a [u8],
    /// `true` if this request was already forwarded by another cluster node
    /// (prevents forwarding loops during rapid migrations).
    pub forwarded: bool,
    /// `true` if the caller explicitly opted out of transparent forwarding
    /// (for example via `X-Glommio-No-Forward: 1` or `?no_forward=1`), asking
    /// for a `409 Conflict` owner hint instead.
    pub no_forward: bool,
}

impl<'a> AppRequest<'a> {
    /// Constructs a local, directly-received request with forwarding enabled.
    #[must_use]
    pub fn new(method: &'a str, path: &'a str, raw_path: &'a str, body: &'a [u8]) -> Self {
        let no_forward = raw_path
            .split_once('?')
            .is_some_and(|(_, qs)| qs.split('&').any(|p| p == "no_forward=1" || p == "no_forward=true"));
        Self {
            method,
            path,
            raw_path,
            body,
            forwarded: false,
            no_forward,
        }
    }
}

/// Immediate HTTP response returned by [`MetalApp::handle_http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppResponse {
    /// HTTP status line token (for example `"200 OK"`, `"404 Not Found"`).
    pub status: &'static str,
    /// HTTP `Content-Type` header value.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl AppResponse {
    /// Builds an arbitrary HTTP response.
    #[must_use]
    pub fn new(status: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
        }
    }

    /// `200 OK` JSON response.
    #[must_use]
    pub fn ok_json(body: impl Into<Vec<u8>>) -> Self {
        Self::new("200 OK", "application/json", body.into())
    }

    /// `200 OK` HTML response.
    #[must_use]
    pub fn ok_html(body: impl Into<Vec<u8>>) -> Self {
        Self::new("200 OK", "text/html; charset=utf-8", body.into())
    }

    /// `200 OK` binary response.
    #[must_use]
    pub fn ok_bytes(body: Vec<u8>) -> Self {
        Self::new("200 OK", "application/octet-stream", body)
    }

    /// `400 Bad Request` JSON error.
    #[must_use]
    pub fn bad_request(msg: &str) -> Self {
        Self::new(
            "400 Bad Request",
            "application/json",
            format!("{{\"error\":\"{msg}\"}}\n").into_bytes(),
        )
    }

    /// `404 Not Found` JSON error.
    #[must_use]
    pub fn not_found(msg: &str) -> Self {
        Self::new(
            "404 Not Found",
            "application/json",
            format!("{{\"error\":\"{msg}\"}}\n").into_bytes(),
        )
    }

    /// `405 Method Not Allowed` JSON error.
    #[must_use]
    pub fn method_not_allowed() -> Self {
        Self::new(
            "405 Method Not Allowed",
            "application/json",
            b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
        )
    }

    /// `503 Service Unavailable` JSON error.
    #[must_use]
    pub fn service_unavailable(msg: &str) -> Self {
        Self::new(
            "503 Service Unavailable",
            "application/json",
            format!("{{\"error\":\"{msg}\"}}\n").into_bytes(),
        )
    }
}

/// Outcome of handling one HTTP request inside [`MetalApp::handle_http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppOutcome {
    /// Reply directly from this node.
    Respond(AppResponse),
    /// Transparently forward the HTTP request over the private cluster network
    /// to the tablet's owning node (`owner_http_addr`), returning the owner's
    /// HTTP response seamlessly to the caller.
    Forward {
        /// Owning cluster node ID.
        owner_node: u32,
        /// Owning node's private cluster HTTP `ip:app_port`.
        owner_http_addr: SocketAddr,
        /// Routed virtual tablet ID.
        tablet_id: u32,
        /// Current Raft-committed ownership epoch.
        epoch: u64,
    },
    /// Transparently hand off the HTTP request lock-free inside this node to
    /// sibling RSS core `target_core` (`0..num_shards`), which owns `tablet_id`.
    ForwardLocalCore {
        /// Owning local core / RSS shard index (`0..num_shards`).
        target_core: usize,
        /// Routed virtual tablet ID.
        tablet_id: u32,
    },
}

enum PartitionBackend<'a, P: PartitionState> {
    Engine {
        engine: &'a mut ClusterEngine<P>,
        actions: &'a mut Vec<ClusterAction>,
    },
    Shard {
        shard: &'a mut LocalShardEngine<P>,
        effects: &'a mut Vec<ShardEffect>,
    },
}

/// Scoped mutable access to one locally owned virtual tablet's [`PartitionState`].
pub struct PartitionHandle<'a, P: PartitionState> {
    tablet_id: u32,
    epoch: u64,
    backend: PartitionBackend<'a, P>,
}

impl<P: PartitionState> fmt::Debug for PartitionHandle<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionHandle")
            .field("tablet_id", &self.tablet_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl<P: PartitionState> PartitionHandle<'_, P> {
    /// Virtual tablet ID (`0..num_tablets`).
    #[inline]
    #[must_use]
    pub const fn tablet_id(&self) -> u32 {
        self.tablet_id
    }

    /// Raft-committed ownership epoch for this tablet.
    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current monotonic tablet LSN (`0` if never mutated).
    #[inline]
    #[must_use]
    pub fn lsn(&self) -> u64 {
        match &self.backend {
            PartitionBackend::Engine { engine, .. } => engine
                .store()
                .get_tablet(self.tablet_id)
                .map_or(0, |t| t.lsn),
            PartitionBackend::Shard { shard, .. } => shard
                .store()
                .get_tablet(self.tablet_id)
                .map_or(0, |t| t.lsn),
        }
    }

    /// Immutably borrows the hosted [`PartitionState`] (if initialized).
    #[inline]
    #[must_use]
    pub fn state(&self) -> Option<&P> {
        match &self.backend {
            PartitionBackend::Engine { engine, .. } => engine
                .store()
                .get_tablet(self.tablet_id)
                .map(|t| &t.state),
            PartitionBackend::Shard { shard, .. } => shard
                .store()
                .get_tablet(self.tablet_id)
                .map(|t| &t.state),
        }
    }

    /// Mutates this tablet's [`PartitionState`], bumps its monotonic `lsn`,
    /// marks it dirty for S3 checkpointing, and optionally emits a durable
    /// WAL frame when `wal_payload` is `Some`.
    pub fn mutate<R>(&mut self, wal_payload: Option<Vec<u8>>, f: impl FnOnce(&mut P) -> R) -> (u64, R) {
        match &mut self.backend {
            PartitionBackend::Engine { engine, actions } => {
                let (lsn, res) = engine.store_mut().mutate(self.tablet_id, f);
                if let Some(payload) = wal_payload {
                    actions.push(ClusterAction::PersistTabletWal {
                        tablet_id: self.tablet_id,
                        lsn,
                        payload,
                    });
                }
                (lsn, res)
            }
            PartitionBackend::Shard { shard, effects } => {
                let (lsn, res) = shard.store_mut().mutate(self.tablet_id, f);
                let item_count = shard
                    .store()
                    .get_tablet(self.tablet_id)
                    .map_or(0, |t| t.state.item_count());
                if let Some(payload) = wal_payload {
                    effects.push(ShardEffect::PersistTabletWal {
                        tablet_id: self.tablet_id,
                        lsn,
                        payload,
                    });
                }
                effects.push(ShardEffect::ReportTabletMeta {
                    tablet_id: self.tablet_id,
                    lsn,
                    dirty: true,
                    item_count,
                });
                (lsn, res)
            }
        }
    }
}

/// Resolution of a logical routing key against the Raft-committed tablet table.
pub enum KeyRoute<'a, P: PartitionState> {
    /// This node and local core own the tablet and it is hydrated and ready.
    Local(PartitionHandle<'a, P>),
    /// This node owns the tablet, but sibling local RSS core `target_core`
    /// owns its mutable partition state.
    OtherCore {
        /// Owning local core / RSS shard index (`0..num_shards`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
    },
    /// This node owns the tablet but is currently hydrating its S3 snapshot.
    Hydrating {
        /// Virtual tablet ID currently hydrating.
        tablet_id: u32,
    },
    /// Another cluster node owns the tablet.
    Remote {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Current ownership epoch.
        epoch: u64,
        /// Owning peer node ID (if known).
        owner_node: Option<u32>,
        /// Owning peer's private HTTP address (`ip:app_port`), if known.
        owner_http_addr: Option<SocketAddr>,
    },
    /// Cluster topology is not yet initialized.
    Unavailable,
}

impl<P: PartitionState> fmt::Debug for KeyRoute<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(h) => f.debug_tuple("Local").field(h).finish(),
            Self::OtherCore {
                target_core,
                tablet_id,
            } => f
                .debug_struct("OtherCore")
                .field("target_core", target_core)
                .field("tablet_id", tablet_id)
                .finish(),
            Self::Hydrating { tablet_id } => {
                f.debug_struct("Hydrating").field("tablet_id", tablet_id).finish()
            }
            Self::Remote {
                tablet_id,
                epoch,
                owner_node,
                owner_http_addr,
            } => f
                .debug_struct("Remote")
                .field("tablet_id", tablet_id)
                .field("epoch", epoch)
                .field("owner_node", owner_node)
                .field("owner_http_addr", owner_http_addr)
                .finish(),
            Self::Unavailable => f.write_str("Unavailable"),
        }
    }
}

enum AppContextBackend<'a, P: PartitionState> {
    Engine {
        engine: &'a mut ClusterEngine<P>,
        actions: Vec<ClusterAction>,
    },
    Shard {
        shard: &'a mut LocalShardEngine<P>,
        effects: Vec<ShardEffect>,
    },
}

/// Execution context passed to [`MetalApp::handle_http`] and [`MetalApp::on_tick`].
pub struct AppContext<'a, P: PartitionState> {
    backend: AppContextBackend<'a, P>,
    now_ns: u64,
}

impl<P: PartitionState> fmt::Debug for AppContext<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = match &self.backend {
            AppContextBackend::Engine { actions, .. } => actions.len(),
            AppContextBackend::Shard { effects, .. } => effects.len(),
        };
        f.debug_struct("AppContext")
            .field("node_id", &self.node_id())
            .field("local_core", &self.local_core())
            .field("pending_actions", &pending)
            .finish_non_exhaustive()
    }
}

impl<'a, P: PartitionState> AppContext<'a, P> {
    pub(crate) fn new(engine: &'a mut ClusterEngine<P>, now_ns: u64) -> Self {
        Self {
            backend: AppContextBackend::Engine {
                engine,
                actions: Vec::new(),
            },
            now_ns,
        }
    }

    pub(crate) fn new_shard(shard: &'a mut LocalShardEngine<P>, now_ns: u64) -> Self {
        Self {
            backend: AppContextBackend::Shard {
                shard,
                effects: Vec::new(),
            },
            now_ns,
        }
    }

    pub(crate) fn into_actions(self) -> Vec<ClusterAction> {
        match self.backend {
            AppContextBackend::Engine { actions, .. } => actions,
            AppContextBackend::Shard { .. } => Vec::new(),
        }
    }

    pub(crate) fn into_shard_effects(self) -> Vec<ShardEffect> {
        match self.backend {
            AppContextBackend::Shard { effects, .. } => effects,
            AppContextBackend::Engine { .. } => Vec::new(),
        }
    }

    /// 0-based local CPU core / RSS shard index handling this request (`0..local_shards`).
    #[inline]
    #[must_use]
    pub fn local_core(&self) -> usize {
        match &self.backend {
            AppContextBackend::Engine { .. } => 0,
            AppContextBackend::Shard { shard, .. } => shard.shard_id(),
        }
    }

    /// Total number of active local RSS shards on this node (`>= 1`).
    #[inline]
    #[must_use]
    pub fn local_shards(&self) -> usize {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.local_shards(),
            AppContextBackend::Shard { shard, .. } => shard.num_shards(),
        }
    }

    /// Logical cluster name.
    #[inline]
    #[must_use]
    pub fn cluster_name(&self) -> &str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => &engine.config().cluster_name,
            AppContextBackend::Shard { shard, .. } => &shard.topology().cluster_name,
        }
    }

    /// Local cluster node ID.
    #[inline]
    #[must_use]
    pub fn node_id(&self) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.node_id(),
            AppContextBackend::Shard { shard, .. } => shard.topology().node_id,
        }
    }

    /// Local availability zone label.
    #[inline]
    #[must_use]
    pub fn az(&self) -> &str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => &engine.config().az,
            AppContextBackend::Shard { shard, .. } => &shard.topology().az,
        }
    }

    /// Local IPv4 address.
    #[inline]
    #[must_use]
    pub fn local_ip(&self) -> Ipv4Addr {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.local_ip(),
            AppContextBackend::Shard { shard, .. } => shard.topology().local_ip,
        }
    }

    /// Current Raft role string (`"Leader"`, `"Candidate"`, `"Follower"`).
    #[inline]
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.raft_role_str(),
            AppContextBackend::Shard { shard, .. } => shard.topology().raft_role,
        }
    }

    /// `true` if this node is currently the Raft leader.
    #[inline]
    #[must_use]
    pub fn is_leader(&self) -> bool {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.raft().is_leader(),
            AppContextBackend::Shard { shard, .. } => shard.topology().is_leader,
        }
    }

    /// Current Raft-committed topology epoch.
    #[inline]
    #[must_use]
    pub fn topology_epoch(&self) -> u64 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine
                .raft()
                .state_machine()
                .topology()
                .table()
                .topology_epoch()
                .as_u64(),
            AppContextBackend::Shard { shard, .. } => {
                shard.topology().table.topology_epoch().as_u64()
            }
        }
    }

    /// Total number of virtual tablets in the cluster.
    #[inline]
    #[must_use]
    pub fn num_tablets(&self) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine
                .raft()
                .state_machine()
                .topology()
                .table()
                .num_tablets() as u32,
            AppContextBackend::Shard { shard, .. } => shard.topology().table.num_tablets() as u32,
        }
    }

    /// Monotonic node timestamp in nanoseconds.
    #[inline]
    #[must_use]
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Resolves `node_id`'s private HTTP `ip:app_port` address if known.
    #[inline]
    #[must_use]
    pub fn peer_http_addr(&self, node_id: u32) -> Option<SocketAddr> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine.peer_http_addr(node_id),
            AppContextBackend::Shard { shard, .. } => shard.topology().peer_http_addr(node_id),
        }
    }

    /// Computes the virtual tablet ID for logical routing `key`.
    #[inline]
    #[must_use]
    pub fn tablet_for_key(&self, key: &str) -> u32 {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => engine
                .raft()
                .state_machine()
                .topology()
                .table()
                .tablet_for_key(key)
                .as_u32(),
            AppContextBackend::Shard { shard, .. } => {
                shard.topology().table.tablet_for_key(key).as_u32()
            }
        }
    }

    /// Routes `key` through the Raft-committed `tablet-topology` ownership table
    /// and local per-core RSS shard map.
    pub fn route_key(&mut self, key: &str) -> KeyRoute<'_, P> {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                let local_node = engine.node_id();
                let (tid, owner_epoch, rejection) = {
                    let topo = engine.raft().state_machine().topology();
                    let tid = topo.table().tablet_for_key(key);
                    let Some(owner) = topo.owner(tid) else {
                        return KeyRoute::Unavailable;
                    };
                    let rej = topo
                        .validate_ownership(tid, owner.epoch, local_node, None)
                        .err();
                    (tid.as_u32(), owner.epoch.as_u64(), rej)
                };

                if let Some(rej) = rejection {
                    let owner_node = match rej {
                        tablet_topology::RouteRejection::NotOwner {
                            owner_hint: Some(h),
                            ..
                        } => Some(h.node),
                        _ => None,
                    };
                    let owner_http_addr = owner_node.and_then(|n| engine.peer_http_addr(n));
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node,
                        owner_http_addr,
                    };
                }

                if engine.is_tablet_hydrating(tid) {
                    return KeyRoute::Hydrating { tablet_id: tid };
                }

                let target_core = engine.core_for_tablet(tid);
                if target_core != 0 {
                    return KeyRoute::OtherCore {
                        target_core,
                        tablet_id: tid,
                    };
                }

                KeyRoute::Local(PartitionHandle {
                    tablet_id: tid,
                    epoch: owner_epoch,
                    backend: PartitionBackend::Engine { engine, actions },
                })
            }
            AppContextBackend::Shard { shard, effects } => {
                let local_node = shard.topology().node_id;
                let tid = shard.topology().table.tablet_for_key(key).as_u32();
                let Some(owner) = shard.topology().owner(tid) else {
                    return KeyRoute::Unavailable;
                };
                let owner_epoch = owner.epoch.as_u64();
                if owner.node != local_node {
                    let owner_http_addr = shard.topology().peer_http_addr(owner.node);
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node: Some(owner.node),
                        owner_http_addr,
                    };
                }
                if shard.topology().is_draining(tid) {
                    return KeyRoute::Remote {
                        tablet_id: tid,
                        epoch: owner_epoch,
                        owner_node: None,
                        owner_http_addr: None,
                    };
                }
                if shard.topology().is_hydrating(tid)
                    || shard.store().get_tablet(tid).is_some_and(|t| t.hydrating)
                {
                    return KeyRoute::Hydrating { tablet_id: tid };
                }
                let target_core = shard.core_for_tablet(tid);
                if target_core != shard.shard_id() {
                    return KeyRoute::OtherCore {
                        target_core,
                        tablet_id: tid,
                    };
                }
                KeyRoute::Local(PartitionHandle {
                    tablet_id: tid,
                    epoch: owner_epoch,
                    backend: PartitionBackend::Shard { shard, effects },
                })
            }
        }
    }

    /// Returns either [`AppOutcome::Forward`] (when transparent forwarding is
    /// allowed and the owner's private HTTP address is known) or a `409 Conflict`
    /// JSON response carrying the `owner_node` hint.
    #[must_use]
    pub fn forward_or_conflict(
        &self,
        req: &AppRequest<'_>,
        tablet_id: u32,
        epoch: u64,
        owner_node: Option<u32>,
        owner_http_addr: Option<SocketAddr>,
    ) -> AppOutcome {
        if !req.forwarded
            && !req.no_forward
            && let (Some(node), Some(addr)) = (owner_node, owner_http_addr)
            && node != self.node_id()
        {
            return AppOutcome::Forward {
                owner_node: node,
                owner_http_addr: addr,
                tablet_id,
                epoch,
            };
        }
        let hint_str = match owner_node {
            Some(n) => format!("{n}"),
            None => String::from("null"),
        };
        AppOutcome::Respond(AppResponse::new(
            "409 Conflict",
            "application/json",
            format!(
                "{{\"error\":\"not_owner\",\"tablet\":{tablet_id},\"owner_node\":{hint_str},\"epoch\":{epoch}}}\n"
            )
            .into_bytes(),
        ))
    }

    /// Returns all `(tablet_id, epoch)` pairs currently owned and ready (not
    /// hydrating or draining) on this local core.
    #[must_use]
    pub fn owned_active_tablets(&self) -> Vec<(u32, u64)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                let local_node = engine.node_id();
                let topo = engine.raft().state_machine().topology();
                let mut out = Vec::new();
                for (idx, owner) in topo.table().owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && engine.core_for_tablet(tid) == 0
                        && topo.migration(TabletId(tid)).is_none()
                        && !engine.is_tablet_hydrating(tid)
                    {
                        out.push((tid, owner.epoch.as_u64()));
                    }
                }
                out
            }
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                let mut out = Vec::new();
                for (idx, owner) in topo.table.owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == topo.node_id
                        && shard.owns_tablet_slot(tid)
                        && !topo.is_draining(tid)
                        && !topo.is_hydrating(tid)
                        && !shard.store().get_tablet(tid).is_some_and(|t| t.hydrating)
                    {
                        out.push((tid, owner.epoch.as_u64()));
                    }
                }
                out
            }
        }
    }

    /// Immutably inspects all active `(tablet_id, epoch, &P)` partitions owned
    /// by this local core that have been initialized.
    #[must_use]
    pub fn local_partitions(&self) -> Vec<(u32, u64, &P)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                let local_node = engine.node_id();
                let topo = engine.raft().state_machine().topology();
                let mut out = Vec::new();
                for (idx, owner) in topo.table().owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == local_node
                        && engine.core_for_tablet(tid) == 0
                        && let Some(t) = engine.store().get_tablet(tid)
                        && !t.hydrating
                    {
                        out.push((tid, owner.epoch.as_u64(), &t.state));
                    }
                }
                out
            }
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                let mut out = Vec::new();
                for (idx, owner) in topo.table.owners().iter().enumerate() {
                    let tid = idx as u32;
                    if owner.node == topo.node_id
                        && shard.owns_tablet_slot(tid)
                        && !topo.is_hydrating(tid)
                        && let Some(t) = shard.store().get_tablet(tid)
                        && !t.hydrating
                    {
                        out.push((tid, owner.epoch.as_u64(), &t.state));
                    }
                }
                out
            }
        }
    }

    /// Opens mutable access to locally owned active `tablet_id` on this core
    /// (useful inside [`MetalApp::on_tick`] for background generators or TTL expiry).
    pub fn local_tablet_mut(&mut self, tablet_id: u32) -> Option<PartitionHandle<'_, P>> {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                if engine.core_for_tablet(tablet_id) != 0 {
                    return None;
                }
                let local_node = engine.node_id();
                let epoch = {
                    let topo = engine.raft().state_machine().topology();
                    let owner = topo.owner(TabletId(tablet_id))?;
                    if owner.node != local_node || topo.migration(TabletId(tablet_id)).is_some() {
                        return None;
                    }
                    owner.epoch.as_u64()
                };
                if engine.is_tablet_hydrating(tablet_id) {
                    return None;
                }
                Some(PartitionHandle {
                    tablet_id,
                    epoch,
                    backend: PartitionBackend::Engine { engine, actions },
                })
            }
            AppContextBackend::Shard { shard, effects } => {
                if !shard.owns_tablet_slot(tablet_id) {
                    return None;
                }
                let epoch = {
                    let topo = shard.topology();
                    let owner = topo.owner(tablet_id)?;
                    if owner.node != topo.node_id
                        || topo.is_draining(tablet_id)
                        || topo.is_hydrating(tablet_id)
                    {
                        return None;
                    }
                    owner.epoch.as_u64()
                };
                if shard
                    .store()
                    .get_tablet(tablet_id)
                    .is_some_and(|t| t.hydrating)
                {
                    return None;
                }
                Some(PartitionHandle {
                    tablet_id,
                    epoch,
                    backend: PartitionBackend::Shard { shard, effects },
                })
            }
        }
    }

    /// Returns `(tablet_id, owner_node, owner_http_addr)` for every virtual
    /// tablet in the cluster topology.
    #[must_use]
    pub fn all_tablet_owners(&self) -> Vec<(u32, u32, Option<SocketAddr>)> {
        match &self.backend {
            AppContextBackend::Engine { engine, .. } => {
                let topo = engine.raft().state_machine().topology();
                topo.table()
                    .owners()
                    .iter()
                    .enumerate()
                    .map(|(idx, o)| (idx as u32, o.node, engine.peer_http_addr(o.node)))
                    .collect()
            }
            AppContextBackend::Shard { shard, .. } => {
                let topo = shard.topology();
                topo.table
                    .owners()
                    .iter()
                    .enumerate()
                    .map(|(idx, o)| (idx as u32, o.node, topo.peer_http_addr(o.node)))
                    .collect()
            }
        }
    }

    /// Triggers immediate S3 checkpoint uploads for all dirty local tablets
    /// across all local cores, returning the number of checkpoint requests scheduled.
    pub fn trigger_checkpoints(&mut self) -> usize {
        match &mut self.backend {
            AppContextBackend::Engine { engine, actions } => {
                let before = actions.len();
                if engine.config().s3_enabled() {
                    engine.force_s3_checkpoints(self.now_ns, actions);
                }
                actions.len().saturating_sub(before)
            }
            AppContextBackend::Shard { shard, effects } => {
                if !shard.topology().s3_enabled {
                    return 0;
                }
                effects.push(ShardEffect::TriggerAllCheckpoints);
                let local_dirty = shard
                    .store()
                    .iter()
                    .filter(|(_, d)| d.dirty && !d.hydrating)
                    .count();
                local_dirty.max(1)
            }
        }
    }
}

/// Pure `#![no_std]` application workload hosted by `glommio-metal-node` (or
/// tested in-memory via `SimAppCluster`).
///
/// Write your service once against [`MetalApp`]; running on 1 standalone node
/// versus a 3-AZ AWS Raft + SWIM + S3 cluster is purely a matter of
/// configuration (`ClusterBootConfig` / IMDSv2 `user_data`).
pub trait MetalApp: Default + fmt::Debug + 'static {
    /// Per-tablet durable state snapshotted to S3 and hydrated on failover.
    type Partition: PartitionState;

    /// Short service label reported in telemetry and `GET /` responses.
    fn service_name(&self) -> &'static str {
        "glommio-metal-app"
    }

    /// Handles an incoming application-plane HTTP request (`:8080`).
    fn handle_http(
        &mut self,
        req: &AppRequest<'_>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome;

    /// Optional periodic timer hook invoked on Core 0 (~50 Hz / every 20 ms).
    fn on_tick(&mut self, _now_ms: u64, _ctx: &mut AppContext<'_, Self::Partition>) {}
}

/// Built-in partitioned key-value [`MetalApp`] (`GET /`, `GET/PUT /kv/<key>`,
/// `POST /checkpoint`) with transparent cross-node forwarding.
#[derive(Clone, Debug, Default)]
pub struct KvApp;

impl MetalApp for KvApp {
    type Partition = KvPartition;

    fn service_name(&self) -> &'static str {
        "glommio-metal-cluster"
    }

    fn handle_http(
        &mut self,
        req: &AppRequest<'_>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome {
        if req.method == "GET" && req.path == "/" {
            return AppOutcome::Respond(AppResponse::ok_json(
                format!(
                    "{{\"service\":\"{}\",\"cluster\":\"{}\",\"node_id\":{},\"az\":\"{}\",\"raft_role\":\"{}\",\"topology_epoch\":{},\"num_tablets\":{},\"endpoints\":{{\"kv\":\"GET/PUT /kv/<key>\",\"checkpoint\":\"POST /checkpoint\"}}}}\n",
                    self.service_name(),
                    ctx.cluster_name(),
                    ctx.node_id(),
                    ctx.az(),
                    ctx.raft_role_str(),
                    ctx.topology_epoch(),
                    ctx.num_tablets()
                )
                .into_bytes(),
            ));
        }

        if req.method == "POST" && req.path == "/checkpoint" {
            let count = ctx.trigger_checkpoints();
            return AppOutcome::Respond(AppResponse::ok_json(
                format!("{{\"triggered_checkpoints\":{count}}}\n").into_bytes(),
            ));
        }

        if let Some(key) = req.path.strip_prefix("/kv/") {
            if key.is_empty() || key.len() > 256 {
                return AppOutcome::Respond(AppResponse::bad_request("invalid key"));
            }
            let node_id = ctx.node_id();
            match ctx.route_key(key) {
                KeyRoute::Unavailable => {
                    return AppOutcome::Respond(AppResponse::service_unavailable(
                        "topology unavailable",
                    ));
                }
                KeyRoute::Hydrating { tablet_id } => {
                    return AppOutcome::Respond(AppResponse::new(
                        "503 Service Unavailable",
                        "application/json",
                        format!("{{\"error\":\"hydrating\",\"tablet\":{tablet_id}}}\n").into_bytes(),
                    ));
                }
                KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => {
                    return AppOutcome::ForwardLocalCore {
                        target_core,
                        tablet_id,
                    };
                }
                KeyRoute::Remote {
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                } => {
                    return ctx.forward_or_conflict(
                        req,
                        tablet_id,
                        epoch,
                        owner_node,
                        owner_http_addr,
                    );
                }
                KeyRoute::Local(mut part) => {
                    let tid = part.tablet_id();
                    let epoch = part.epoch();
                    return match req.method {
                        "GET" => match part.state().and_then(|kv| kv.get(key)) {
                            Some(val) => AppOutcome::Respond(AppResponse::ok_bytes(val.to_vec())),
                            None => AppOutcome::Respond(AppResponse::new(
                                "404 Not Found",
                                "application/json",
                                format!(
                                    "{{\"error\":\"not_found\",\"tablet\":{tid},\"node\":{node_id}}}\n"
                                )
                                .into_bytes(),
                            )),
                        },
                        "PUT" | "POST" => {
                            let mut wal_payload = Vec::with_capacity(key.len() + 1 + req.body.len());
                            wal_payload.extend_from_slice(key.as_bytes());
                            wal_payload.push(b'=');
                            wal_payload.extend_from_slice(req.body);
                            let (lsn, ()) = part.mutate(Some(wal_payload), |kv| {
                                kv.put(String::from(key), req.body.to_vec());
                            });
                            AppOutcome::Respond(AppResponse::ok_json(
                                format!(
                                    "{{\"ok\":true,\"node\":{node_id},\"tablet\":{tid},\"epoch\":{epoch},\"lsn\":{lsn}}}\n"
                                )
                                .into_bytes(),
                            ))
                        }
                        _ => AppOutcome::Respond(AppResponse::method_not_allowed()),
                    };
                }
            }
        }

        AppOutcome::Respond(AppResponse::not_found("not_found"))
    }
}

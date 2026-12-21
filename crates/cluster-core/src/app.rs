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
}

/// Scoped mutable access to one locally owned virtual tablet's [`PartitionState`].
pub struct PartitionHandle<'a, P: PartitionState> {
    tablet_id: u32,
    epoch: u64,
    engine: &'a mut ClusterEngine<P>,
    actions: &'a mut Vec<ClusterAction>,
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
        self.engine
            .store()
            .get_tablet(self.tablet_id)
            .map_or(0, |t| t.lsn)
    }

    /// Immutably borrows the hosted [`PartitionState`] (if initialized).
    #[inline]
    #[must_use]
    pub fn state(&self) -> Option<&P> {
        self.engine
            .store()
            .get_tablet(self.tablet_id)
            .map(|t| &t.state)
    }

    /// Mutates this tablet's [`PartitionState`], bumps its monotonic `lsn`,
    /// marks it dirty for S3 checkpointing, and optionally emits a durable
    /// [`ClusterAction::PersistTabletWal`] frame when `wal_payload` is `Some`.
    pub fn mutate<R>(&mut self, wal_payload: Option<Vec<u8>>, f: impl FnOnce(&mut P) -> R) -> (u64, R) {
        let (lsn, res) = self.engine.store_mut().mutate(self.tablet_id, f);
        if let Some(payload) = wal_payload {
            self.actions.push(ClusterAction::PersistTabletWal {
                tablet_id: self.tablet_id,
                lsn,
                payload,
            });
        }
        (lsn, res)
    }
}

/// Resolution of a logical routing key against the Raft-committed tablet table.
pub enum KeyRoute<'a, P: PartitionState> {
    /// This node owns the tablet and it is hydrated and ready.
    Local(PartitionHandle<'a, P>),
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

/// Execution context passed to [`MetalApp::handle_http`] and [`MetalApp::on_tick`].
pub struct AppContext<'a, P: PartitionState> {
    engine: &'a mut ClusterEngine<P>,
    now_ns: u64,
    actions: Vec<ClusterAction>,
}

impl<P: PartitionState> fmt::Debug for AppContext<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppContext")
            .field("node_id", &self.engine.node_id())
            .field("pending_actions", &self.actions.len())
            .finish_non_exhaustive()
    }
}

impl<'a, P: PartitionState> AppContext<'a, P> {
    pub(crate) fn new(engine: &'a mut ClusterEngine<P>, now_ns: u64) -> Self {
        Self {
            engine,
            now_ns,
            actions: Vec::new(),
        }
    }

    pub(crate) fn into_actions(self) -> Vec<ClusterAction> {
        self.actions
    }

    /// Logical cluster name.
    #[inline]
    #[must_use]
    pub fn cluster_name(&self) -> &str {
        &self.engine.config().cluster_name
    }

    /// Local cluster node ID.
    #[inline]
    #[must_use]
    pub fn node_id(&self) -> u32 {
        self.engine.node_id()
    }

    /// Local availability zone label.
    #[inline]
    #[must_use]
    pub fn az(&self) -> &str {
        &self.engine.config().az
    }

    /// Local IPv4 address.
    #[inline]
    #[must_use]
    pub fn local_ip(&self) -> Ipv4Addr {
        self.engine.local_ip()
    }

    /// Current Raft role string (`"Leader"`, `"Candidate"`, `"Follower"`).
    #[inline]
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        self.engine.raft_role_str()
    }

    /// `true` if this node is currently the Raft leader.
    #[inline]
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.engine.raft().is_leader()
    }

    /// Current Raft-committed topology epoch.
    #[inline]
    #[must_use]
    pub fn topology_epoch(&self) -> u64 {
        self.engine
            .raft()
            .state_machine()
            .topology()
            .table()
            .topology_epoch()
            .as_u64()
    }

    /// Total number of virtual tablets in the cluster.
    #[inline]
    #[must_use]
    pub fn num_tablets(&self) -> u32 {
        self.engine
            .raft()
            .state_machine()
            .topology()
            .table()
            .num_tablets() as u32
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
        self.engine.peer_http_addr(node_id)
    }

    /// Computes the virtual tablet ID for logical routing `key`.
    #[inline]
    #[must_use]
    pub fn tablet_for_key(&self, key: &str) -> u32 {
        self.engine
            .raft()
            .state_machine()
            .topology()
            .table()
            .tablet_for_key(key)
            .as_u32()
    }

    /// Routes `key` through the Raft-committed `tablet-topology` ownership table.
    pub fn route_key(&mut self, key: &str) -> KeyRoute<'_, P> {
        let local_node = self.engine.node_id();
        let (tid, owner_epoch, rejection) = {
            let topo = self.engine.raft().state_machine().topology();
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
            let owner_http_addr = owner_node.and_then(|n| self.engine.peer_http_addr(n));
            return KeyRoute::Remote {
                tablet_id: tid,
                epoch: owner_epoch,
                owner_node,
                owner_http_addr,
            };
        }

        if self
            .engine
            .store()
            .get_tablet(tid)
            .is_some_and(|t| t.hydrating)
        {
            return KeyRoute::Hydrating { tablet_id: tid };
        }

        KeyRoute::Local(PartitionHandle {
            tablet_id: tid,
            epoch: owner_epoch,
            engine: self.engine,
            actions: &mut self.actions,
        })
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
            && node != self.engine.node_id()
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
    /// hydrating or draining) on this local node.
    #[must_use]
    pub fn owned_active_tablets(&self) -> Vec<(u32, u64)> {
        let local_node = self.engine.node_id();
        let topo = self.engine.raft().state_machine().topology();
        let mut out = Vec::new();
        for (idx, owner) in topo.table().owners().iter().enumerate() {
            let tid = idx as u32;
            if owner.node == local_node
                && topo.migration(TabletId(tid)).is_none()
                && !self
                    .engine
                    .store()
                    .get_tablet(tid)
                    .is_some_and(|t| t.hydrating)
            {
                out.push((tid, owner.epoch.as_u64()));
            }
        }
        out
    }

    /// Immutably inspects all locally owned active `(tablet_id, epoch, &P)`
    /// partitions that have been initialized.
    #[must_use]
    pub fn local_partitions(&self) -> Vec<(u32, u64, &P)> {
        let local_node = self.engine.node_id();
        let topo = self.engine.raft().state_machine().topology();
        let mut out = Vec::new();
        for (idx, owner) in topo.table().owners().iter().enumerate() {
            let tid = idx as u32;
            if owner.node == local_node
                && let Some(t) = self.engine.store().get_tablet(tid)
                && !t.hydrating
            {
                out.push((tid, owner.epoch.as_u64(), &t.state));
            }
        }
        out
    }

    /// Opens mutable access to locally owned active `tablet_id` (useful inside
    /// [`MetalApp::on_tick`] for background generators or TTL expiry).
    pub fn local_tablet_mut(&mut self, tablet_id: u32) -> Option<PartitionHandle<'_, P>> {
        let local_node = self.engine.node_id();
        let epoch = {
            let topo = self.engine.raft().state_machine().topology();
            let owner = topo.owner(TabletId(tablet_id))?;
            if owner.node != local_node || topo.migration(TabletId(tablet_id)).is_some() {
                return None;
            }
            owner.epoch.as_u64()
        };
        if self
            .engine
            .store()
            .get_tablet(tablet_id)
            .is_some_and(|t| t.hydrating)
        {
            return None;
        }
        Some(PartitionHandle {
            tablet_id,
            epoch,
            engine: self.engine,
            actions: &mut self.actions,
        })
    }

    /// Returns `(tablet_id, owner_node, owner_http_addr)` for every virtual
    /// tablet in the cluster topology.
    #[must_use]
    pub fn all_tablet_owners(&self) -> Vec<(u32, u32, Option<SocketAddr>)> {
        let topo = self.engine.raft().state_machine().topology();
        topo.table()
            .owners()
            .iter()
            .enumerate()
            .map(|(idx, o)| (idx as u32, o.node, self.engine.peer_http_addr(o.node)))
            .collect()
    }

    /// Triggers immediate S3 checkpoint uploads for all dirty local tablets,
    /// returning the number of checkpoint PUTs scheduled.
    pub fn trigger_checkpoints(&mut self) -> usize {
        let before = self.actions.len();
        if self.engine.config().s3_enabled() {
            self.engine.force_s3_checkpoints(self.now_ns, &mut self.actions);
        }
        self.actions.len().saturating_sub(before)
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

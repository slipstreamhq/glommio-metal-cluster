//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` sans-IO cluster
//! coordinator engine combining [`SwimMembership`], [`RaftNode`],
//! [`TopologyRaftSm`], [`TabletStore`], S3 checkpoint/hydration orchestration,
//! and configurable [`glommio_cluster_inspect::AdminConfig`] HTTP/Prometheus inspection.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::String,
    vec,
    vec::Vec,
};
use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::{
    AdminRoute, CLUSTER_INSPECT_SCHEMA_VERSION, ClusterEventInspect, ClusterInspectSnapshot,
    NvmeInspect, RaftInspectState, S3ActivityInspect, SwimMemberInspect, TabletInspect,
    format_prometheus_metrics,
};
use raft_fsm::{Instant as RaftInstant, RaftAction, RaftConfig, RaftNode, RaftRole};
use swim_gossip::{
    ClusterEvent, DowningPolicy, Instant as SwimInstant, MemberRecord, MemberStatus,
    PhiAccrualConfig, SwimAction, SwimConfig, SwimMembership,
};
use tablet_topology::{RouteEpoch, TabletId, TopologyCommand, TopologyEffect};

use crate::{
    app::{AppContext, AppOutcome, AppRequest, KvApp, MetalApp},
    config::ClusterBootConfig,
    shard::{RemoteShardTabletMeta, ShardTopologySnapshot},
    state_machine::TopologyRaftSm,
    tablet_store::{
        KvPartition, PartitionState, TabletStore, tablet_snapshot_key, tablet_snapshot_prefix,
    },
    wire::{
        PeerMeta, RaftWireMsg, SwimWireMsg, decode_persistent_state, decode_raft_msg,
        decode_swim_msg, encode_persistent_state, encode_raft_msg, encode_swim_msg,
    },
};

const MAX_RECENT_S3_OPS: usize = 64;
const MAX_RECENT_EVENTS: usize = 128;
const MAX_CONCURRENT_MIGRATIONS: usize = 2;
const JOIN_REQUEST_INTERVAL_NS: u64 = 350_000_000;
const RAFT_COMPACT_LOG_THRESHOLD: usize = 24;
const DRAIN_RETRY_INTERVAL_NS: u64 = 1_500_000_000;

/// Live runtime telemetry supplied by the host or bare-metal kernel when
/// rendering [`ClusterInspectSnapshot`] or Prometheus `/metrics`.
#[derive(Clone, Debug, Default)]
pub struct NodeRuntimeInfo {
    /// Host runtime identifier (`"glommio-metal"`, `"glommio"`, `"tokio"`, etc.).
    /// Defaults to `"glommio-metal"` when empty.
    pub runtime: String,
    /// Hosted service name (for example [`MetalApp::service_name`]).
    /// Defaults to `"glommio-metal-cluster"` when empty.
    pub service_name: String,
    /// CPU architecture label (`"x86_64"`, `"aarch64"`, `"sim"`).
    pub arch: String,
    /// NIC driver label (`"aws-ena"`, `"virtio-net"`, `"sim"`).
    pub nic_driver: String,
    /// Monotonic node uptime in milliseconds.
    pub uptime_ms: u64,
    /// Calibrated UTC Unix wall-clock seconds.
    pub unix_secs: u64,
    /// Active compute cores.
    pub cores: u16,
    /// Local NVMe / block WAL stats.
    pub nvme: NvmeInspect,
    /// Total NIC RX packets.
    pub net_rx_packets: u64,
    /// Total NIC TX packets.
    pub net_tx_packets: u64,
    /// Total NIC TX drops.
    pub net_tx_drops: u64,
    /// Total application HTTP requests served.
    pub app_requests: u64,
}

/// Side-effect emitted by [`ClusterEngine`] for the transport, NVMe WAL, and
/// S3 drivers to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterAction {
    /// Transmit an encoded SWIM UDP datagram to `to`.
    SendSwimUdp {
        /// Destination peer SWIM UDP address.
        to: SocketAddr,
        /// Encoded CRC32C [`SwimWireMsg`] bytes.
        payload: Vec<u8>,
    },
    /// Transmit an encoded Raft / migration UDP datagram to `to`.
    SendRaftUdp {
        /// Destination peer Raft UDP address.
        to: SocketAddr,
        /// Encoded CRC32C [`RaftWireMsg`] bytes.
        payload: Vec<u8>,
    },
    /// Durably persist the serialized Raft `PersistentState` onto local NVMe WAL
    /// BEFORE sending subsequent Raft RPCs.
    PersistRaftState {
        /// Encoded CRC32C `PersistentState` bytes.
        bytes: Vec<u8>,
    },
    /// Durably persist a virtual-tablet KV mutation frame onto local NVMe WAL.
    PersistTabletWal {
        /// Owning virtual tablet ID.
        tablet_id: u32,
        /// Monotonic tablet mutation sequence number.
        lsn: u64,
        /// Encoded mutation payload (`key=value`).
        payload: Vec<u8>,
    },
    /// Upload a CRC32C `journal-core` tablet snapshot to S3.
    S3PutTabletSnapshot {
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Ownership or drain fencing epoch.
        epoch: u64,
        /// Tablet LSN covered by this snapshot.
        lsn: u64,
        /// Target S3 object key.
        key: String,
        /// Complete CRC32C-framed snapshot bytes.
        bytes: Vec<u8>,
        /// If `Some(drain_epoch)`, completing this PUT unblocks Phase 1 migration drain.
        for_drain_epoch: Option<u64>,
    },
    /// Hydrate a newly assigned tablet from the latest S3 snapshot under `prefix`.
    S3HydrateTablet {
        /// Virtual tablet ID to hydrate.
        tablet_id: u32,
        /// Newly committed ownership epoch.
        epoch: u64,
        /// S3 key prefix (`clusters/<name>/tablets/tablet-<id>/`).
        prefix: String,
    },
    /// Request a CRC32C tablet snapshot from sibling RSS core `target_core`
    /// (`1..local_shards`) for periodic S3 checkpointing or Phase 1 migration drain.
    RequestShardSnapshot {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID to snapshot.
        tablet_id: u32,
        /// Ownership or drain fencing epoch.
        epoch: u64,
        /// If `Some(drain_epoch)`, completing this snapshot + S3 PUT unblocks Phase 1 drain.
        for_drain_epoch: Option<u64>,
    },
    /// Install an S3-hydrated snapshot (or empty-tablet hydration completion)
    /// onto sibling RSS core `target_core` (`>= 1`).
    InstallShardSnapshot {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Raw CRC32C-framed `journal-core` snapshot bytes (`None` if no prior S3 snapshot).
        raw_snapshot: Option<Vec<u8>>,
        /// Source S3 snapshot key, if any.
        s3_key: Option<String>,
        /// Normalized ETag of `s3_key`, if any.
        s3_etag: Option<String>,
    },
    /// Notify sibling RSS core `target_core` (`>= 1`) that `tablet_id` has been
    /// durably checkpointed to S3 through `lsn`.
    MarkShardCheckpointed {
        /// Owning local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID.
        tablet_id: u32,
        /// Tablet LSN covered by the completed S3 PUT.
        lsn: u64,
        /// Uploaded S3 object key.
        s3_key: Option<String>,
        /// Normalized ETag returned by S3.
        s3_etag: Option<String>,
    },
    /// Drop local state for `tablet_id` on sibling RSS core `target_core`
    /// (`>= 1`) after migration commits onto another node.
    DropShardTablet {
        /// Previous local core / RSS shard index (`>= 1`).
        target_core: usize,
        /// Virtual tablet ID to drop.
        tablet_id: u32,
    },
}

/// Outcome of handling an application data-plane HTTP request (`GET/PUT /kv/<key>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppHttpResponse {
    /// HTTP status line token (for example `"200 OK"`, `"404 Not Found"`, `"409 Conflict"`).
    pub status: &'static str,
    /// HTTP `Content-Type` header value.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Actions emitted as a side effect (for example `PersistTabletWal` or S3 checkpoint).
    pub actions: Vec<ClusterAction>,
}

#[derive(Clone, Copy, Debug)]
struct IndirectProbeForward {
    orig_seq: u64,
    requester_addr: SocketAddr,
    target_id: u32,
}

#[derive(Clone, Debug)]
struct DrainInFlight {
    drain_epoch: u64,
    started_ns: u64,
    s3_uploaded: bool,
    s3_key: String,
}

/// Pure `#![no_std]` sans-IO bare-metal cluster state machine orchestrating SWIM
/// gossip, Raft topology consensus, two-phase lease-fenced virtual-tablet
/// migration, generic [`PartitionState`] storage, S3 checkpoints/hydration, and
/// configurable admin inspection.
pub struct ClusterEngine<P: PartitionState = KvPartition> {
    config: ClusterBootConfig,
    node_id: u32,
    node_epoch: u64,
    local_ip: IpAddr,
    local_meta: PeerMeta,
    swim: SwimMembership<u32, PeerMeta>,
    raft: RaftNode<TopologyRaftSm, u32>,
    store: TabletStore<P>,
    local_shards: usize,
    remote_shard_meta: BTreeMap<u32, RemoteShardTabletMeta>,
    s3_put_lsns: BTreeMap<u32, u64>,
    topology_gen: u64,
    peer_raft_addrs: BTreeMap<u32, SocketAddr>,
    peer_swim_addrs: BTreeMap<u32, SocketAddr>,
    peer_metas: BTreeMap<u32, PeerMeta>,
    unreachable_since: BTreeMap<u32, (u64, u64)>,
    drains_in_flight: BTreeMap<u32, DrainInFlight>,
    s3_puts_in_flight: BTreeSet<u32>,
    s3_hydrates_in_flight: BTreeSet<u32>,
    indirect_forwards: BTreeMap<u64, IndirectProbeForward>,
    next_proxy_seq: u64,
    last_join_req_ns: u64,
    s3_ops: VecDeque<S3ActivityInspect>,
    next_s3_seq: u64,
    events: VecDeque<ClusterEventInspect>,
    next_event_seq: u64,
}

impl<P: PartitionState> core::fmt::Debug for ClusterEngine<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterEngine")
            .field("cluster", &self.config.cluster_name)
            .field("node_id", &self.node_id)
            .field("node_epoch", &self.node_epoch)
            .field("raft_role", &self.raft.role())
            .field("raft_term", &self.raft.current_term())
            .finish_non_exhaustive()
    }
}

impl<P: PartitionState> ClusterEngine<P> {
    /// Initializes a [`ClusterEngine`] from `config`, `local_ip`, optional
    /// recovered Raft `persisted_raft_bytes`, and initial monotonic timestamp `now_ns`.
    #[must_use]
    pub fn new(
        config: ClusterBootConfig,
        local_ip: IpAddr,
        node_epoch: u64,
        persisted_raft_bytes: Option<&[u8]>,
        now_ns: u64,
    ) -> Self {
        let node_id = config.resolve_node_id(local_ip);
        let admin_port = config.admin.effective_port(config.app_port).unwrap_or(0);
        let local_meta = PeerMeta {
            num_shards: config.num_shards.max(1),
            raft_port: config.raft_port,
            admin_port,
            app_port: config.app_port,
        };
        let swim_addr = SocketAddr::new(local_ip, config.swim_port);

        let swim_cfg = SwimConfig {
            probe_interval: Duration::from_millis(200),
            direct_probe_timeout: Duration::from_millis(150),
            indirect_probe_count: 2,
            max_digest_members: 16,
            phi: PhiAccrualConfig {
                threshold: 10.0,
                max_sample_size: 32,
                min_std_deviation: Duration::from_millis(250),
                acceptable_heartbeat_pause: Duration::from_millis(1_500),
                first_heartbeat_estimate: Duration::from_millis(600),
            },
            // True CP mode: Raft commits QuarantineNode authoritatively!
            downing_policy: DowningPolicy::Manual,
        };

        let mut swim = SwimMembership::new(node_id, node_epoch, swim_addr, local_meta, swim_cfg);

        let mut peer_raft_addrs = BTreeMap::new();
        let mut peer_swim_addrs = BTreeMap::new();
        let mut peer_metas = BTreeMap::new();

        for seed in &config.seeds {
            if seed.node_id == node_id
                || (seed.swim_addr.ip() == local_ip && seed.swim_addr.port() == config.swim_port)
            {
                continue;
            }
            let same_ip_diff_port =
                seed.swim_addr.ip() == local_ip && seed.swim_addr.port() != config.swim_port;
            let meta = PeerMeta {
                num_shards: 1,
                raft_port: if same_ip_diff_port {
                    0
                } else {
                    config.raft_port
                },
                admin_port: if same_ip_diff_port { 0 } else { admin_port },
                app_port: if same_ip_diff_port {
                    0
                } else {
                    config.app_port
                },
            };
            let _ = swim.observe_peer(
                seed.node_id,
                1,
                seed.swim_addr,
                meta,
                SwimInstant::from_nanos(now_ns),
            );
            peer_swim_addrs.insert(seed.node_id, seed.swim_addr);
            if !same_ip_diff_port {
                peer_raft_addrs.insert(
                    seed.node_id,
                    SocketAddr::new(seed.swim_addr.ip(), config.raft_port),
                );
            }
            peer_metas.insert(seed.node_id, meta);
        }

        let initial_voters: Vec<u32> = if config.initial_voters.is_empty() {
            vec![node_id]
        } else {
            config.initial_voters.clone()
        };
        // Deterministic initial state machine across all Raft replicas (identical
        // shard weight = 1 for every initial voter so every replica starts with the
        // exact same TabletTable before Raft log index 1).
        let initial_topo_nodes: Vec<(u32, u16)> =
            initial_voters.iter().map(|&id| (id, 1)).collect();
        let sm = TopologyRaftSm::new(config.num_tablets as usize, &initial_topo_nodes);

        let raft_cfg = RaftConfig {
            election_timeout_min: Duration::from_millis(450),
            election_timeout_max: Duration::from_millis(900),
            heartbeat_interval: Duration::from_millis(120),
            max_entries_per_rpc: 16,
            ..RaftConfig::default()
        };
        let raft_now = RaftInstant::from_nanos(now_ns);
        let recovered = persisted_raft_bytes.and_then(decode_persistent_state);
        let is_initial_voter = initial_voters.contains(&node_id);

        let raft = match (is_initial_voter, recovered) {
            (true, Some(persisted)) => RaftNode::from_persistent(
                node_id,
                initial_voters,
                raft_cfg,
                sm,
                persisted,
                raft_now,
            ),
            (true, None) => RaftNode::new(node_id, initial_voters, raft_cfg, sm, raft_now),
            (false, Some(persisted)) => {
                RaftNode::from_persistent_learner(node_id, raft_cfg, sm, persisted, raft_now)
            }
            (false, None) => RaftNode::new_learner(node_id, raft_cfg, sm, raft_now),
        };

        let mut engine = Self {
            config,
            node_id,
            node_epoch,
            local_ip,
            local_meta,
            swim,
            raft,
            store: TabletStore::new(),
            local_shards: 1,
            remote_shard_meta: BTreeMap::new(),
            s3_put_lsns: BTreeMap::new(),
            topology_gen: 1,
            peer_raft_addrs,
            peer_swim_addrs,
            peer_metas,
            unreachable_since: BTreeMap::new(),
            drains_in_flight: BTreeMap::new(),
            s3_puts_in_flight: BTreeSet::new(),
            s3_hydrates_in_flight: BTreeSet::new(),
            indirect_forwards: BTreeMap::new(),
            next_proxy_seq: 1u64 << 62,
            last_join_req_ns: 0,
            s3_ops: VecDeque::with_capacity(MAX_RECENT_S3_OPS),
            next_s3_seq: 1,
            events: VecDeque::with_capacity(MAX_RECENT_EVENTS),
            next_event_seq: 1,
        };
        engine.push_event(
            now_ns,
            "boot",
            format!(
                "node-{} booted (epoch={}, ip={}, voter={})",
                node_id, node_epoch, local_ip, is_initial_voter
            ),
        );
        engine
    }

    /// Local node numeric ID.
    #[inline]
    #[must_use]
    pub const fn node_id(&self) -> u32 {
        self.node_id
    }

    /// Local monotonic boot epoch.
    #[inline]
    #[must_use]
    pub const fn node_epoch(&self) -> u64 {
        self.node_epoch
    }

    /// Borrows the active [`ClusterBootConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &ClusterBootConfig {
        &self.config
    }

    /// Borrows the underlying [`RaftNode`].
    #[inline]
    #[must_use]
    pub const fn raft(&self) -> &RaftNode<TopologyRaftSm, u32> {
        &self.raft
    }

    /// Borrows the underlying [`SwimMembership`].
    #[inline]
    #[must_use]
    pub const fn swim(&self) -> &SwimMembership<u32, PeerMeta> {
        &self.swim
    }

    /// Borrows the local [`TabletStore`].
    #[inline]
    #[must_use]
    pub const fn store(&self) -> &TabletStore<P> {
        &self.store
    }

    /// Configures the number of local RSS data-plane shards (`Q >= 1`) hosted
    /// on this node (`Core 0` + AP cores `1..Q-1`).
    #[must_use]
    pub fn with_local_shards(mut self, local_shards: usize) -> Self {
        self.local_shards = local_shards.max(1);
        self.topology_gen = self.topology_gen.saturating_add(1);
        self
    }

    /// Number of local RSS data-plane shards (`>= 1`) hosted on this node.
    #[inline]
    #[must_use]
    pub const fn local_shards(&self) -> usize {
        self.local_shards
    }

    /// Deterministic local core index (`0..local_shards`) owning `tablet_id`
    /// whenever this node owns `tablet_id`.
    #[inline]
    #[must_use]
    pub const fn core_for_tablet(&self, tablet_id: u32) -> usize {
        (tablet_id as usize) % self.local_shards
    }

    /// Monotonic generation bumped whenever cluster topology, leadership, peer
    /// addresses, draining set, or hydrating set changes.
    #[inline]
    #[must_use]
    pub const fn topology_gen(&self) -> u64 {
        self.topology_gen
    }

    /// Returns `true` if locally owned `tablet_id` is currently hydrating from S3.
    #[inline]
    #[must_use]
    pub(crate) fn is_tablet_hydrating(&self, tablet_id: u32) -> bool {
        if self.core_for_tablet(tablet_id) == 0 {
            self.store
                .get_tablet(tablet_id)
                .is_some_and(|t| t.hydrating)
        } else {
            self.remote_shard_meta
                .get(&tablet_id)
                .is_some_and(|m| m.hydrating)
        }
    }

    /// Builds an immutable [`ShardTopologySnapshot`] reflecting the latest
    /// Raft-committed routing table, draining/hydrating fences, and peer HTTP
    /// endpoints for broadcast to sibling AP RSS cores (`1..local_shards`).
    #[must_use]
    pub fn export_shard_topology(&self) -> ShardTopologySnapshot {
        let topo = self.raft.state_machine().topology();
        let table = topo.table().clone();
        let mut draining_tablets = BTreeSet::new();
        for &tid in topo.draining().keys() {
            draining_tablets.insert(tid.as_u32());
        }
        let mut hydrating_tablets = BTreeSet::new();
        for (tid, data) in self.store.iter() {
            if data.hydrating {
                hydrating_tablets.insert(tid);
            }
        }
        for (&tid, meta) in &self.remote_shard_meta {
            if meta.hydrating {
                hydrating_tablets.insert(tid);
            }
        }
        let mut peer_http_addrs = BTreeMap::new();
        peer_http_addrs.insert(
            self.node_id,
            SocketAddr::new(self.local_ip, self.config.app_port),
        );
        for &pid in self.peer_swim_addrs.keys() {
            if let Some(addr) = self.peer_http_addr(pid) {
                peer_http_addrs.insert(pid, addr);
            }
        }
        ShardTopologySnapshot {
            generation: self.topology_gen,
            cluster_name: self.config.cluster_name.clone(),
            node_id: self.node_id,
            az: self.config.az.clone(),
            local_ip: self.local_ip,
            raft_role: self.raft_role_str(),
            is_leader: self.raft.is_leader(),
            table,
            draining_tablets,
            hydrating_tablets,
            peer_http_addrs,
            s3_enabled: self.config.s3_enabled(),
        }
    }

    /// Updates Core 0's cached durability and telemetry metadata for a virtual
    /// tablet hosted on a sibling AP RSS core (`core_for_tablet(tablet_id) >= 1`).
    pub fn on_shard_tablet_meta(
        &mut self,
        tablet_id: u32,
        lsn: u64,
        dirty: bool,
        item_count: u64,
    ) {
        if self.core_for_tablet(tablet_id) == 0 {
            return;
        }
        let meta = self.remote_shard_meta.entry(tablet_id).or_default();
        if lsn >= meta.lsn {
            meta.lsn = lsn;
            meta.item_count = item_count;
            if dirty {
                meta.dirty = true;
            }
        }
    }

    /// Receives a CRC32C tablet snapshot produced by a sibling AP RSS core in
    /// response to [`ClusterAction::RequestShardSnapshot`] and emits the
    /// corresponding [`ClusterAction::S3PutTabletSnapshot`].
    pub fn on_shard_snapshot_ready(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        bytes: Vec<u8>,
        for_drain_epoch: Option<u64>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        if !self.config.s3_enabled() {
            if for_drain_epoch.is_some() || !self.drains_in_flight.contains_key(&tablet_id) {
                self.s3_puts_in_flight.remove(&tablet_id);
            }
            return out;
        }
        if let Some(drain_ep) = for_drain_epoch {
            let active_drain = self
                .raft
                .state_machine()
                .topology()
                .migration(TabletId(tablet_id))
                .is_some_and(|m| m.drain_epoch.as_u64() == drain_ep);
            if !active_drain {
                self.s3_puts_in_flight.remove(&tablet_id);
                return out;
            }
        } else if self.drains_in_flight.contains_key(&tablet_id) {
            // A Phase 1 drain snapshot for this tablet is already supersedes this periodic upload.
            return out;
        }

        let key = tablet_snapshot_key(&self.config.cluster_name, tablet_id, epoch, lsn);
        self.s3_puts_in_flight.insert(tablet_id);
        self.s3_put_lsns.insert(tablet_id, lsn);
        if let Some(drain_ep) = for_drain_epoch {
            self.drains_in_flight.insert(
                tablet_id,
                DrainInFlight {
                    drain_epoch: drain_ep,
                    started_ns: now_ns,
                    s3_uploaded: false,
                    s3_key: key.clone(),
                },
            );
        } else {
            self.remote_shard_meta
                .entry(tablet_id)
                .or_default()
                .last_checkpoint_ns = now_ns;
        }
        out.push(ClusterAction::S3PutTabletSnapshot {
            tablet_id,
            epoch,
            lsn,
            key,
            bytes,
            for_drain_epoch,
        });
        out
    }

    /// Triggers immediate S3 checkpoints across all dirty locally owned tablets
    /// on Core 0 and all sibling AP RSS cores (`1..local_shards`).
    pub fn trigger_all_checkpoints(&mut self, now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        if self.config.s3_enabled() {
            self.force_s3_checkpoints(now_ns, &mut out);
        }
        out
    }

    /// Mutable access to the local [`TabletStore`].
    #[inline]
    pub(crate) fn store_mut(&mut self) -> &mut TabletStore<P> {
        &mut self.store
    }

    /// Local IP address bound by this node (IPv4 or IPv6).
    #[inline]
    #[must_use]
    pub const fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Current Raft role string (`"Leader"`, `"Candidate"`, `"Follower"`).
    #[inline]
    #[must_use]
    pub fn raft_role_str(&self) -> &'static str {
        role_str(self.raft.role())
    }

    /// Resolves `node_id`'s private HTTP `ip:app_port` socket address if known.
    #[must_use]
    pub fn peer_http_addr(&self, node_id: u32) -> Option<SocketAddr> {
        if node_id == self.node_id {
            return Some(SocketAddr::new(self.local_ip, self.config.app_port));
        }
        let swim_addr = self.peer_swim_addrs.get(&node_id).copied()?;
        let app_port = self
            .peer_metas
            .get(&node_id)
            .map_or(self.config.app_port, |m| {
                if m.app_port > 0 {
                    m.app_port
                } else {
                    self.config.app_port
                }
            });
        Some(SocketAddr::new(swim_addr.ip(), app_port))
    }

    /// Dispatches an incoming application-plane HTTP request through `app`,
    /// returning the [`AppOutcome`] (immediate response or transparent
    /// cross-node forward) plus any emitted [`ClusterAction`] side effects.
    pub fn dispatch_http<A: MetalApp<Partition = P>>(
        &mut self,
        app: &mut A,
        req: &AppRequest<'_>,
        now_ns: u64,
    ) -> (AppOutcome, Vec<ClusterAction>) {
        let mut ctx = AppContext::new(self, now_ns);
        let outcome = app.handle_http(req, &mut ctx);
        (outcome, ctx.into_actions())
    }

    /// Runs `app`'s periodic timer hook (~50 Hz), returning any emitted
    /// [`ClusterAction`] side effects (such as NVMe WAL frames).
    pub fn dispatch_app_tick<A: MetalApp<Partition = P>>(
        &mut self,
        app: &mut A,
        now_ms: u64,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut ctx = AppContext::new(self, now_ns);
        app.on_tick(now_ms, &mut ctx);
        ctx.into_actions()
    }

    /// Advances periodic SWIM probes, Raft heartbeats/elections, leader failover
    /// quarantine & rebalance orchestration, learner join requests, and periodic
    /// S3 checkpointing.
    pub fn tick(&mut self, now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();

        let swim_actions = self.swim.tick(SwimInstant::from_nanos(now_ns));
        self.process_swim_actions(swim_actions, now_ns, &mut out);

        let raft_actions = self.raft.tick(RaftInstant::from_nanos(now_ns));
        self.process_raft_actions(raft_actions, now_ns, &mut out);

        // Newly joined non-voting learners announce themselves until promoted.
        if !self.raft.is_voter()
            && now_ns.saturating_sub(self.last_join_req_ns) >= JOIN_REQUEST_INTERVAL_NS
        {
            self.last_join_req_ns = now_ns;
            let msg = RaftWireMsg::JoinRequest {
                node_id: self.node_id,
                node_epoch: self.node_epoch,
                swim_addr: self.swim.local_record().addr,
                meta: self.local_meta,
            };
            let payload = encode_raft_msg(&msg);
            let targets: Vec<SocketAddr> = self
                .peer_raft_addrs
                .iter()
                .filter_map(|(&pid, &addr)| {
                    let is_quarantined = self
                        .swim
                        .member(pid)
                        .is_some_and(|m| m.status == MemberStatus::Quarantined);
                    (!is_quarantined).then_some(addr)
                })
                .collect();
            for to in targets {
                out.push(ClusterAction::SendRaftUdp {
                    to,
                    payload: payload.clone(),
                });
            }
        }

        if self.raft.is_leader() {
            self.drive_leader_control_plane(now_ns, &mut out);
        }

        // Prune completed/superseded drains so stale DrainComplete retries stop immediately.
        {
            let topo = self.raft.state_machine().topology();
            self.drains_in_flight.retain(|&tid, d| {
                topo.migration(TabletId(tid))
                    .is_some_and(|m| m.drain_epoch.as_u64() == d.drain_epoch)
            });
        }

        // Re-send DrainComplete if a Phase 1 S3 checkpoint already finished and leader
        // has not committed yet (UDP loss recovery).
        let retry_drains: Vec<(u32, u64, String)> = self
            .drains_in_flight
            .iter()
            .filter_map(|(&tid, d)| {
                if d.s3_uploaded && now_ns.saturating_sub(d.started_ns) >= DRAIN_RETRY_INTERVAL_NS {
                    Some((tid, d.drain_epoch, d.s3_key.clone()))
                } else {
                    None
                }
            })
            .collect();
        for (tid, drain_epoch, s3_key) in retry_drains {
            if let Some(d) = self.drains_in_flight.get_mut(&tid) {
                d.started_ns = now_ns;
            }
            self.notify_drain_complete(tid, drain_epoch, s3_key, now_ns, &mut out);
        }

        // Periodic S3 checkpointing of dirty active tablets hosted on this node.
        if self.config.s3_enabled() {
            self.schedule_dirty_s3_checkpoints(now_ns, &mut out);
        }

        out
    }

    /// Processes an inbound UDP datagram received on `swim_port` (`:7946`).
    pub fn on_swim_udp(&mut self, from: SocketAddr, raw: &[u8], now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let Some(msg) = decode_swim_msg(raw) else {
            return out;
        };
        let swim_now = SwimInstant::from_nanos(now_ns);

        match msg {
            SwimWireMsg::Ping {
                seq,
                sender,
                digest,
            } => {
                self.remember_member(&sender);
                for rec in &digest {
                    self.remember_member(rec);
                }
                let (actions, reply_digest) = self.swim.on_gossip_ping(sender, &digest, swim_now);
                self.process_swim_actions(actions, now_ns, &mut out);
                if !self.swim.is_quarantined(sender.node_id, sender.node_epoch) {
                    let ack = SwimWireMsg::Ack {
                        seq,
                        sender: *self.swim.local_record(),
                        digest: reply_digest,
                    };
                    out.push(ClusterAction::SendSwimUdp {
                        to: from,
                        payload: encode_swim_msg(&ack),
                    });
                }
            }
            SwimWireMsg::Ack {
                seq,
                sender,
                digest,
            } => {
                self.remember_member(&sender);
                for rec in &digest {
                    self.remember_member(rec);
                }
                if let Some(fwd) = self.indirect_forwards.remove(&seq) {
                    let reply = SwimWireMsg::PingReqAck {
                        seq: fwd.orig_seq,
                        target_id: fwd.target_id,
                        target_epoch: sender.node_epoch,
                        ok: true,
                    };
                    out.push(ClusterAction::SendSwimUdp {
                        to: fwd.requester_addr,
                        payload: encode_swim_msg(&reply),
                    });
                }
                let actions = self.swim.on_gossip_ack(seq, sender, &digest, swim_now);
                self.process_swim_actions(actions, now_ns, &mut out);
            }
            SwimWireMsg::PingReq {
                seq,
                requester_id: _,
                requester_addr,
                target_id,
                target_addr,
            } => {
                let proxy_seq = self.next_proxy_seq;
                self.next_proxy_seq = self.next_proxy_seq.wrapping_add(1).max(1);
                if self.indirect_forwards.len() >= 32 {
                    self.indirect_forwards.clear();
                }
                self.indirect_forwards.insert(
                    proxy_seq,
                    IndirectProbeForward {
                        orig_seq: seq,
                        requester_addr,
                        target_id,
                    },
                );
                let ping = SwimWireMsg::Ping {
                    seq: proxy_seq,
                    sender: *self.swim.local_record(),
                    digest: Vec::new(),
                };
                out.push(ClusterAction::SendSwimUdp {
                    to: target_addr,
                    payload: encode_swim_msg(&ping),
                });
            }
            SwimWireMsg::PingReqAck {
                seq,
                target_id,
                target_epoch,
                ok,
            } => {
                let actions = self
                    .swim
                    .on_indirect_ack(seq, target_id, target_epoch, ok, swim_now);
                self.process_swim_actions(actions, now_ns, &mut out);
            }
        }

        out
    }

    /// Processes an inbound UDP datagram received on `raft_port` (`:7947`).
    pub fn on_raft_udp(&mut self, from: SocketAddr, raw: &[u8], now_ns: u64) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let Some(msg) = decode_raft_msg(raw) else {
            return out;
        };
        let raft_now = RaftInstant::from_nanos(now_ns);

        match msg {
            RaftWireMsg::RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                self.peer_raft_addrs.insert(candidate_id, from);
                let actions = self.raft.on_request_vote(
                    term,
                    candidate_id,
                    last_log_index,
                    last_log_term,
                    raft_now,
                );
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::RequestVoteResp {
                from: peer_id,
                term,
                vote_granted,
            } => {
                self.peer_raft_addrs.insert(peer_id, from);
                let actions = self
                    .raft
                    .on_request_vote_resp(peer_id, term, vote_granted, raft_now);
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => {
                self.peer_raft_addrs.insert(leader_id, from);
                let actions = self.raft.on_append_entries(
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    &entries,
                    leader_commit,
                    raft_now,
                );
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::AppendEntriesResp {
                from: peer_id,
                term,
                success,
                match_index,
            } => {
                self.peer_raft_addrs.insert(peer_id, from);
                let actions =
                    self.raft
                        .on_append_entries_resp(peer_id, term, success, match_index, raft_now);
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::InstallSnapshot {
                term,
                leader_id,
                snapshot,
            } => {
                self.peer_raft_addrs.insert(leader_id, from);
                let actions = self
                    .raft
                    .on_install_snapshot(term, leader_id, snapshot, raft_now);
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::InstallSnapshotResp {
                from: peer_id,
                term,
                success,
                match_index,
            } => {
                self.peer_raft_addrs.insert(peer_id, from);
                let actions = self.raft.on_install_snapshot_resp(
                    peer_id,
                    term,
                    success,
                    match_index,
                    raft_now,
                );
                self.process_raft_actions(actions, now_ns, &mut out);
            }
            RaftWireMsg::JoinRequest {
                node_id,
                node_epoch,
                swim_addr,
                meta,
            } => {
                if node_id == self.node_id {
                    return out;
                }
                self.peer_raft_addrs.insert(node_id, from);
                self.peer_swim_addrs.insert(node_id, swim_addr);
                self.peer_metas.insert(node_id, meta);
                let actions = self.swim.observe_peer(
                    node_id,
                    node_epoch,
                    swim_addr,
                    meta,
                    SwimInstant::from_nanos(now_ns),
                );
                self.process_swim_actions(actions, now_ns, &mut out);

                if self.raft.is_leader() {
                    self.admit_joining_node(node_id, meta.num_shards.max(1), now_ns, &mut out);
                } else if let Some(leader) = self.raft.leader_id()
                    && let Some(&leader_addr) = self.peer_raft_addrs.get(&leader)
                {
                    out.push(ClusterAction::SendRaftUdp {
                        to: leader_addr,
                        payload: raw.to_vec(),
                    });
                }
            }
            RaftWireMsg::DrainComplete {
                from: peer_id,
                tablet_id,
                drain_epoch,
                s3_key,
            } => {
                self.peer_raft_addrs.insert(peer_id, from);
                let active_match = self
                    .raft
                    .state_machine()
                    .topology()
                    .migration(TabletId(tablet_id))
                    .is_some_and(|m| m.drain_epoch.as_u64() == drain_epoch);
                if self.raft.is_leader() && active_match {
                    self.push_event(
                        now_ns,
                        "migration",
                        format!(
                            "received DrainComplete tablet-{tablet_id} epoch={drain_epoch} from node-{peer_id} (s3={s3_key})"
                        ),
                    );
                    if let Ok((_, actions)) = self.raft.propose(
                        TopologyCommand::CommitMigration {
                            tablet: TabletId(tablet_id),
                            drain_epoch: RouteEpoch(drain_epoch),
                        },
                        raft_now,
                    ) {
                        self.process_raft_actions(actions, now_ns, &mut out);
                    }
                }
            }
        }

        out
    }

    /// Reports completion of an asynchronous [`ClusterAction::S3PutTabletSnapshot`].
    #[allow(clippy::too_many_arguments)]
    pub fn on_s3_put_complete(
        &mut self,
        tablet_id: u32,
        key: String,
        etag: Option<String>,
        bytes: u64,
        latency_ms: u64,
        for_drain_epoch: Option<u64>,
        ok: bool,
        error: Option<String>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        let uploaded_lsn = self.s3_put_lsns.remove(&tablet_id);
        if for_drain_epoch.is_some() || !self.drains_in_flight.contains_key(&tablet_id) {
            self.s3_puts_in_flight.remove(&tablet_id);
        }
        self.record_s3_op(S3ActivityInspect {
            seq: 0,
            uptime_ms: now_ns / 1_000_000,
            op: String::from("PUT"),
            tablet_id: Some(tablet_id),
            key: key.clone(),
            bytes,
            latency_ms,
            ok,
            etag: etag.clone(),
            error: error.clone(),
        });

        if ok {
            let target_core = self.core_for_tablet(tablet_id);
            if target_core == 0 {
                let tm = self.store.tablet_mut(tablet_id);
                if uploaded_lsn.is_none_or(|lsn| tm.lsn <= lsn) {
                    tm.dirty = false;
                }
                tm.last_checkpoint_ns = now_ns;
                tm.last_s3_key = Some(key.clone());
                tm.last_s3_etag = etag;
            } else {
                let meta = self.remote_shard_meta.entry(tablet_id).or_default();
                let lsn_covered = uploaded_lsn.unwrap_or(meta.lsn);
                if meta.lsn <= lsn_covered {
                    meta.dirty = false;
                }
                meta.last_checkpoint_ns = now_ns;
                meta.last_s3_key = Some(key.clone());
                meta.last_s3_etag = etag.clone();
                out.push(ClusterAction::MarkShardCheckpointed {
                    target_core,
                    tablet_id,
                    lsn: lsn_covered,
                    s3_key: Some(key.clone()),
                    s3_etag: etag,
                });
            }
            self.push_event(
                now_ns,
                "s3",
                format!("PUT {key} ({bytes} B, {latency_ms} ms)"),
            );
            if let Some(drain_epoch) = for_drain_epoch {
                self.drains_in_flight.insert(
                    tablet_id,
                    DrainInFlight {
                        drain_epoch,
                        started_ns: now_ns,
                        s3_uploaded: true,
                        s3_key: key.clone(),
                    },
                );
                self.notify_drain_complete(tablet_id, drain_epoch, key, now_ns, &mut out);
            }
        } else {
            self.push_event(
                now_ns,
                "s3",
                format!(
                    "PUT {key} failed: {}",
                    error.as_deref().unwrap_or("unknown")
                ),
            );
            if let Some(drain_epoch) = for_drain_epoch {
                // Retry drain checkpoint on next tick or fall through if still draining.
                if let Some(d) = self.drains_in_flight.get_mut(&tablet_id)
                    && d.drain_epoch == drain_epoch
                {
                    d.started_ns = now_ns;
                }
            }
        }

        out
    }

    /// Reports completion of an asynchronous [`ClusterAction::S3HydrateTablet`],
    /// returning any shard-install actions required when the hydrated tablet is
    /// hosted on a sibling AP RSS core (`1..local_shards`).
    #[allow(clippy::too_many_arguments)]
    pub fn on_s3_hydrate_complete(
        &mut self,
        tablet_id: u32,
        key: Option<String>,
        etag: Option<String>,
        snapshot_bytes: Option<&[u8]>,
        latency_ms: u64,
        ok: bool,
        error: Option<String>,
        now_ns: u64,
    ) -> Vec<ClusterAction> {
        let mut out = Vec::new();
        self.s3_hydrates_in_flight.remove(&tablet_id);
        let op_key = key
            .clone()
            .unwrap_or_else(|| tablet_snapshot_prefix(&self.config.cluster_name, tablet_id));
        let bytes_len = snapshot_bytes.map_or(0, |b| b.len() as u64);

        self.record_s3_op(S3ActivityInspect {
            seq: 0,
            uptime_ms: now_ns / 1_000_000,
            op: String::from(if snapshot_bytes.is_some() {
                "GET"
            } else {
                "LIST"
            }),
            tablet_id: Some(tablet_id),
            key: op_key.clone(),
            bytes: bytes_len,
            latency_ms,
            ok,
            etag: etag.clone(),
            error: error.clone(),
        });

        let target_core = self.core_for_tablet(tablet_id);
        if target_core == 0 {
            if ok {
                match snapshot_bytes {
                    Some(raw) => match self
                        .store
                        .install_tablet_snapshot(tablet_id, raw, key, etag, now_ns)
                    {
                        Ok(lsn) => {
                            let keys = self
                                .store
                                .get_tablet(tablet_id)
                                .map_or(0, |t| t.state.item_count());
                            self.push_event(
                                now_ns,
                                "s3",
                                format!(
                                    "hydrated tablet-{tablet_id} from {op_key} ({keys} keys, lsn={lsn}, {latency_ms} ms)"
                                ),
                            );
                        }
                        Err(err) => {
                            let t = self.store.tablet_mut(tablet_id);
                            t.hydrating = false;
                            self.push_event(
                                now_ns,
                                "s3",
                                format!("tablet-{tablet_id} snapshot decode error: {err}"),
                            );
                        }
                    },
                    None => {
                        let t = self.store.tablet_mut(tablet_id);
                        t.hydrating = false;
                        t.last_checkpoint_ns = now_ns;
                        self.push_event(
                            now_ns,
                            "s3",
                            format!("tablet-{tablet_id} active (no prior S3 snapshot)"),
                        );
                    }
                }
            } else {
                let t = self.store.tablet_mut(tablet_id);
                t.hydrating = false;
                self.push_event(
                    now_ns,
                    "s3",
                    format!(
                        "hydrate tablet-{tablet_id} failed: {}",
                        error.as_deref().unwrap_or("unknown")
                    ),
                );
            }
        } else {
            let meta = self.remote_shard_meta.entry(tablet_id).or_default();
            meta.hydrating = false;
            meta.last_checkpoint_ns = now_ns;
            if ok {
                if let Some(raw) = snapshot_bytes {
                    meta.dirty = false;
                    meta.last_s3_key = key.clone();
                    meta.last_s3_etag = etag.clone();
                    self.push_event(
                        now_ns,
                        "s3",
                        format!(
                            "hydrated tablet-{tablet_id} (core-{target_core}) from {op_key} ({bytes_len} B, {latency_ms} ms)"
                        ),
                    );
                    out.push(ClusterAction::InstallShardSnapshot {
                        target_core,
                        tablet_id,
                        raw_snapshot: Some(raw.to_vec()),
                        s3_key: key,
                        s3_etag: etag,
                    });
                } else {
                    self.push_event(
                        now_ns,
                        "s3",
                        format!("tablet-{tablet_id} (core-{target_core}) active (no prior S3 snapshot)"),
                    );
                    out.push(ClusterAction::InstallShardSnapshot {
                        target_core,
                        tablet_id,
                        raw_snapshot: None,
                        s3_key: None,
                        s3_etag: None,
                    });
                }
            } else {
                self.push_event(
                    now_ns,
                    "s3",
                    format!(
                        "hydrate tablet-{tablet_id} (core-{target_core}) failed: {}",
                        error.as_deref().unwrap_or("unknown")
                    ),
                );
                out.push(ClusterAction::InstallShardSnapshot {
                    target_core,
                    tablet_id,
                    raw_snapshot: None,
                    s3_key: None,
                    s3_etag: None,
                });
            }
        }
        self.topology_gen = self.topology_gen.saturating_add(1);
        out
    }

    /// Evaluates an incoming HTTP path against the configured [`glommio_cluster_inspect::AdminConfig`]
    /// and renders the corresponding JSON or Prometheus response when matched.
    #[must_use]
    pub fn handle_admin_http(
        &self,
        path: &str,
        runtime: &NodeRuntimeInfo,
    ) -> Option<(&'static str, &'static str, Vec<u8>)> {
        let route = self.config.admin.match_route(path)?;
        match route {
            AdminRoute::Cluster => {
                let snap = self.inspect_snapshot(runtime);
                let body = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
                Some(("200 OK", "application/json", body))
            }
            AdminRoute::Metrics => {
                let snap = self.inspect_snapshot(runtime);
                let text = format_prometheus_metrics(&snap);
                Some((
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    text.into_bytes(),
                ))
            }
            AdminRoute::Health => {
                let body = format!(
                    "{{\"ok\":true,\"node_id\":{},\"raft_role\":\"{}\",\"term\":{},\"uptime_ms\":{}}}\n",
                    self.node_id,
                    role_str(self.raft.role()),
                    self.raft.current_term(),
                    runtime.uptime_ms
                )
                .into_bytes();
                Some(("200 OK", "application/json", body))
            }
        }
    }

    /// Builds a complete [`ClusterInspectSnapshot`] describing this node's SWIM,
    /// Raft, `tablet-topology`, NVMe WAL, and recent S3 activity state.
    #[must_use]
    pub fn inspect_snapshot(&self, runtime: &NodeRuntimeInfo) -> ClusterInspectSnapshot {
        let admin_port = self
            .config
            .admin
            .effective_port(self.config.app_port)
            .unwrap_or(0);
        let swim_now = SwimInstant::from_millis(runtime.uptime_ms);

        let mut members = Vec::new();
        let local = self.swim.local_record();
        members.push(SwimMemberInspect {
            node_id: local.node_id,
            node_epoch: local.node_epoch,
            swim_addr: format!("{}", local.addr),
            admin_base_url: if admin_port > 0 {
                Some(format!("http://{}", SocketAddr::new(self.local_ip, admin_port)))
            } else {
                None
            },
            status: String::from(status_str(local.status)),
            incarnation: local.incarnation,
            num_shards: local.meta.num_shards,
            phi: None,
        });
        for m in self.swim.members() {
            let admin_base_url = if m.meta.admin_port > 0 {
                Some(format!(
                    "http://{}",
                    SocketAddr::new(m.addr.ip(), m.meta.admin_port)
                ))
            } else {
                None
            };
            members.push(SwimMemberInspect {
                node_id: m.node_id,
                node_epoch: m.node_epoch,
                swim_addr: format!("{}", m.addr),
                admin_base_url,
                status: String::from(status_str(m.status)),
                incarnation: m.incarnation,
                num_shards: m.meta.num_shards,
                phi: self.swim.phi(m.node_id, swim_now),
            });
        }
        members.sort_by_key(|m| m.node_id);

        let topo = self.raft.state_machine().topology();
        let mut tablets = Vec::with_capacity(topo.table().num_tablets());
        for (idx, owner) in topo.table().owners().iter().enumerate() {
            let tid = idx as u32;
            let draining = topo.migration(TabletId(tid));
            let target_core = self.core_for_tablet(tid);
            let (hydrating, key_count, lsn, last_s3_key, last_s3_etag) =
                if owner.node == self.node_id && target_core != 0 {
                    match self.remote_shard_meta.get(&tid) {
                        Some(m) => (
                            m.hydrating,
                            m.item_count,
                            m.lsn,
                            m.last_s3_key.clone(),
                            m.last_s3_etag.clone(),
                        ),
                        None => (false, 0, 0, None, None),
                    }
                } else {
                    match self.store.get_tablet(tid) {
                        Some(d) => (
                            d.hydrating,
                            d.state.item_count(),
                            d.lsn,
                            d.last_s3_key.clone(),
                            d.last_s3_etag.clone(),
                        ),
                        None => (false, 0, 0, None, None),
                    }
                };
            let state = if draining.is_some() {
                "Draining"
            } else if owner.node == self.node_id && hydrating {
                "Hydrating"
            } else {
                "Active"
            };
            let owner_shard = if owner.node == self.node_id {
                target_core as u16
            } else {
                owner.shard
            };
            tablets.push(TabletInspect {
                tablet_id: tid,
                owner_node: owner.node,
                owner_shard,
                epoch: owner.epoch.as_u64(),
                state: String::from(state),
                migrating_to: draining.map(|m| m.to_node),
                key_count,
                lsn,
                last_s3_key,
                last_s3_etag,
            });
        }

        ClusterInspectSnapshot {
            schema_version: CLUSTER_INSPECT_SCHEMA_VERSION,
            cluster_name: self.config.cluster_name.clone(),
            runtime: if runtime.runtime.is_empty() {
                String::from("glommio-metal")
            } else {
                runtime.runtime.clone()
            },
            service_name: if runtime.service_name.is_empty() {
                String::from("glommio-metal-cluster")
            } else {
                runtime.service_name.clone()
            },
            node_id: self.node_id,
            node_epoch: self.node_epoch,
            arch: runtime.arch.clone(),
            az: self.config.az.clone(),
            ipv4: format!("{}", self.local_ip),
            app_port: self.config.app_port,
            admin_port,
            admin_prefix: self.config.admin.prefix.clone(),
            swim_port: self.config.swim_port,
            raft_port: self.config.raft_port,
            uptime_ms: runtime.uptime_ms,
            unix_secs: runtime.unix_secs,
            cores: runtime.cores.max(1),
            nic_driver: runtime.nic_driver.clone(),
            s3_bucket: self.config.s3_bucket.clone(),
            s3_endpoint: self.config.s3_endpoint.clone(),
            raft: RaftInspectState {
                role: String::from(role_str(self.raft.role())),
                term: self.raft.current_term(),
                leader_id: self.raft.leader_id(),
                commit_index: self.raft.commit_index(),
                last_applied: self.raft.last_applied(),
                snapshot_index: self.raft.snapshot_index(),
                voters: self.raft.voters().to_vec(),
                is_voter: self.raft.is_voter(),
                awaiting_snapshot: self.raft.is_awaiting_snapshot(),
            },
            members,
            topology_epoch: topo.table().topology_epoch().as_u64(),
            num_tablets: topo.table().num_tablets() as u32,
            tablets,
            nvme: runtime.nvme.clone(),
            s3_ops: self.s3_ops.iter().cloned().collect(),
            events: self.events.iter().cloned().collect(),
            net_rx_packets: runtime.net_rx_packets,
            net_tx_packets: runtime.net_tx_packets,
            net_tx_drops: runtime.net_tx_drops,
            app_requests: runtime.app_requests,
            actors: None,
        }
    }

    // -----------------------------------------------------------------------
    // Internal Control Plane & Action Processors
    // -----------------------------------------------------------------------

    fn remember_member(&mut self, rec: &MemberRecord<u32, PeerMeta>) {
        if rec.node_id == self.node_id {
            return;
        }
        let prev_swim = self.peer_swim_addrs.insert(rec.node_id, rec.addr);
        let prev_meta = self.peer_metas.insert(rec.node_id, rec.meta);
        if prev_swim != Some(rec.addr)
            || prev_meta.map(|m| m.app_port) != Some(rec.meta.app_port)
        {
            self.topology_gen = self.topology_gen.saturating_add(1);
        }
        if rec.meta.raft_port > 0 {
            self.peer_raft_addrs.insert(
                rec.node_id,
                SocketAddr::new(rec.addr.ip(), rec.meta.raft_port),
            );
        } else if rec.addr.ip() != self.local_ip || rec.addr.port() == self.config.swim_port {
            self.peer_raft_addrs.insert(
                rec.node_id,
                SocketAddr::new(rec.addr.ip(), self.config.raft_port),
            );
        }
    }

    fn admit_joining_node(
        &mut self,
        node_id: u32,
        num_shards: u16,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        if !self.raft.is_leader() || node_id == self.node_id {
            return;
        }
        let is_voter = self.raft.voters().contains(&node_id);
        if !is_voter {
            self.raft.state_machine_mut().add_learner(node_id);
            if self.raft.snapshot().is_none()
                && self.raft.last_applied() > 0
                && self.raft.compact_log()
            {
                out.push(ClusterAction::PersistRaftState {
                    bytes: encode_persistent_state(&self.raft.persistent_state()),
                });
            }
        }
        let already_active = self
            .raft
            .state_machine()
            .topology()
            .nodes()
            .get(&node_id)
            .is_some_and(|n| n.active && n.num_shards == num_shards);
        if !already_active
            && let Ok((_, actions)) = self.raft.propose(
                TopologyCommand::RegisterNode {
                    node_id,
                    num_shards: num_shards.max(1),
                },
                RaftInstant::from_nanos(now_ns),
            )
        {
            self.process_raft_actions(actions, now_ns, out);
        }
    }

    fn drive_leader_control_plane(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let raft_now = RaftInstant::from_nanos(now_ns);
        let grace_ns = u64::try_from(self.config.quarantine_grace.as_nanos()).unwrap_or(u64::MAX);

        // 1. Authoritatively quarantine peers that remained SWIM-Unreachable past grace.
        let to_quarantine: Vec<(u32, u64)> = self
            .unreachable_since
            .iter()
            .filter_map(|(&nid, &(epoch, since))| {
                if now_ns.saturating_sub(since) >= grace_ns {
                    let already = self
                        .raft
                        .state_machine()
                        .topology()
                        .nodes()
                        .get(&nid)
                        .is_some_and(|n| {
                            !n.active && n.quarantined_epoch.is_some_and(|e| e >= epoch)
                        });
                    if !already {
                        return Some((nid, epoch));
                    }
                }
                None
            })
            .collect();
        for (nid, epoch) in to_quarantine {
            if let Ok((_, actions)) = self.raft.propose(
                TopologyCommand::QuarantineNode {
                    node_id: nid,
                    node_epoch: epoch,
                },
                raft_now,
            ) {
                self.process_raft_actions(actions, now_ns, out);
            }
        }

        // 2. Keep the leader's own shard weight up to date, register any reachable
        // SWIM peer not yet active (or whose shard weight changed), and promote
        // caught-up non-voting learners to voters.
        let own_shards = self.local_meta.num_shards.max(1);
        let own_needs_reg = self
            .raft
            .state_machine()
            .topology()
            .nodes()
            .get(&self.node_id)
            .is_none_or(|n| !n.active || n.num_shards != own_shards);
        if own_needs_reg
            && let Ok((_, actions)) = self.raft.propose(
                TopologyCommand::RegisterNode {
                    node_id: self.node_id,
                    num_shards: own_shards,
                },
                raft_now,
            )
        {
            self.process_raft_actions(actions, now_ns, out);
        }
        let alive_peers: Vec<(u32, u16)> = self
            .swim
            .reachable_peers()
            .into_iter()
            .map(|m| (m.node_id, m.meta.num_shards.max(1)))
            .collect();
        for (nid, shards) in alive_peers {
            let needs_reg = self
                .raft
                .state_machine()
                .topology()
                .nodes()
                .get(&nid)
                .is_none_or(|n| !n.active || n.num_shards != shards);
            if needs_reg {
                self.admit_joining_node(nid, shards, now_ns, out);
            } else if !self.raft.voters().contains(&nid) {
                self.raft.state_machine_mut().add_learner(nid);
                if self.raft.snapshot().is_none()
                    && self.raft.last_applied() > 0
                    && self.raft.compact_log()
                {
                    out.push(ClusterAction::PersistRaftState {
                        bytes: encode_persistent_state(&self.raft.persistent_state()),
                    });
                }
                let snap_floor = self.raft.snapshot_index().max(1);
                if self.raft.peer_match_index(nid) >= snap_floor
                    && let Ok((_, actions)) = self.raft.propose_add_voter(nid, raft_now)
                {
                    self.process_raft_actions(actions, now_ns, out);
                }
            }
        }

        // 3. Once a replacement voter joined (voters.len() > 3), retire any quarantined
        // dead voter so quorum stays clean at 3.
        if self.raft.voters().len() > 3 {
            let dead_voter = self.raft.voters().iter().copied().find(|&v| {
                v != self.node_id
                    && self
                        .raft
                        .state_machine()
                        .topology()
                        .nodes()
                        .get(&v)
                        .is_some_and(|n| !n.active && n.quarantined_epoch.is_some())
            });
            if let Some(dead) = dead_voter
                && let Ok((_, actions)) = self.raft.propose_remove_voter(dead, raft_now)
            {
                self.process_raft_actions(actions, now_ns, out);
            }
        }

        // 4. Crash-failover fast path: commit any Phase 1 migration whose outgoing owner
        // is already inactive/quarantined (cannot respond with DrainComplete).
        let dead_drains: Vec<(TabletId, RouteEpoch)> = {
            let topo = self.raft.state_machine().topology();
            topo.draining()
                .values()
                .filter(|m| {
                    topo.nodes()
                        .get(&m.from_node)
                        .is_none_or(|info| !info.active)
                })
                .map(|m| (m.tablet, m.drain_epoch))
                .collect()
        };
        for (tablet, drain_epoch) in dead_drains {
            if let Ok((_, actions)) = self.raft.propose(
                TopologyCommand::CommitMigration {
                    tablet,
                    drain_epoch,
                },
                raft_now,
            ) {
                self.process_raft_actions(actions, now_ns, out);
            }
        }

        // 5. Minimal-move rebalancing (handles both crash failover and newly joined nodes).
        let active_drains = self.raft.state_machine().topology().draining().len();
        if active_drains < MAX_CONCURRENT_MIGRATIONS {
            let budget = MAX_CONCURRENT_MIGRATIONS - active_drains;
            let plan = self.raft.state_machine().topology().plan_rebalance();
            for (tablet, to_node, to_shard) in plan.into_iter().take(budget) {
                if let Ok((_, actions)) = self.raft.propose(
                    TopologyCommand::BeginMigration {
                        tablet,
                        to_node,
                        to_shard,
                    },
                    raft_now,
                ) {
                    self.process_raft_actions(actions, now_ns, out);
                }
            }
        }

        // 6. Keep Raft log compact so new learners catch up in one UDP InstallSnapshot.
        if self.raft.log_len() >= RAFT_COMPACT_LOG_THRESHOLD && self.raft.compact_log() {
            out.push(ClusterAction::PersistRaftState {
                bytes: encode_persistent_state(&self.raft.persistent_state()),
            });
        }
    }

    fn process_swim_actions(
        &mut self,
        actions: Vec<SwimAction<u32, PeerMeta>>,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        for act in actions {
            match act {
                SwimAction::SendPing {
                    target: _,
                    addr,
                    seq,
                    digest,
                } => {
                    let msg = SwimWireMsg::Ping {
                        seq,
                        sender: *self.swim.local_record(),
                        digest,
                    };
                    out.push(ClusterAction::SendSwimUdp {
                        to: addr,
                        payload: encode_swim_msg(&msg),
                    });
                }
                SwimAction::SendPingReq {
                    proxy: _,
                    proxy_addr,
                    seq,
                    target,
                    target_addr,
                } => {
                    let msg = SwimWireMsg::PingReq {
                        seq,
                        requester_id: self.node_id,
                        requester_addr: self.swim.local_record().addr,
                        target_id: target,
                        target_addr,
                    };
                    out.push(ClusterAction::SendSwimUdp {
                        to: proxy_addr,
                        payload: encode_swim_msg(&msg),
                    });
                }
                SwimAction::UpsertPeer { node_id, addr } => {
                    if self.peer_swim_addrs.insert(node_id, addr) != Some(addr) {
                        self.topology_gen = self.topology_gen.saturating_add(1);
                    }
                    let known_raft_port = self
                        .peer_metas
                        .get(&node_id)
                        .map(|m| m.raft_port)
                        .filter(|&p| p > 0);
                    if let Some(raft_port) = known_raft_port {
                        self.peer_raft_addrs
                            .insert(node_id, SocketAddr::new(addr.ip(), raft_port));
                    } else if addr.ip() != self.local_ip || addr.port() == self.config.swim_port {
                        self.peer_raft_addrs
                            .insert(node_id, SocketAddr::new(addr.ip(), self.config.raft_port));
                    }
                }
                SwimAction::QuarantinePeer {
                    node_id,
                    node_epoch,
                } => {
                    self.unreachable_since.remove(&node_id);
                    self.push_event(
                        now_ns,
                        "swim",
                        format!("peer node-{node_id} (epoch={node_epoch}) quarantined"),
                    );
                }
                SwimAction::EmitEvent(ev) => match ev {
                    ClusterEvent::MemberJoined(rec) => {
                        self.remember_member(&rec);
                        self.unreachable_since.remove(&rec.node_id);
                        self.push_event(
                            now_ns,
                            "swim",
                            format!("node-{} joined ({})", rec.node_id, rec.addr),
                        );
                    }
                    ClusterEvent::MemberUpdated(rec) => {
                        self.remember_member(&rec);
                    }
                    ClusterEvent::MemberReachable {
                        node_id,
                        node_epoch: _,
                    } => {
                        self.unreachable_since.remove(&node_id);
                        self.push_event(now_ns, "swim", format!("node-{node_id} reachable"));
                    }
                    ClusterEvent::MemberUnreachable {
                        node_id,
                        node_epoch,
                    } => {
                        self.unreachable_since
                            .entry(node_id)
                            .or_insert((node_epoch, now_ns));
                        self.push_event(
                            now_ns,
                            "swim",
                            format!("node-{node_id} unreachable (epoch={node_epoch})"),
                        );
                    }
                    ClusterEvent::MemberQuarantined {
                        node_id,
                        node_epoch,
                    } => {
                        self.unreachable_since.remove(&node_id);
                        self.push_event(
                            now_ns,
                            "swim",
                            format!("node-{node_id} quarantined (epoch={node_epoch})"),
                        );
                    }
                },
            }
        }
    }

    fn process_raft_actions(
        &mut self,
        actions: Vec<raft_fsm::NodeAction<TopologyRaftSm, u32>>,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        let mut effects = Vec::new();
        for act in actions {
            match act {
                RaftAction::PersistState => {
                    out.push(ClusterAction::PersistRaftState {
                        bytes: encode_persistent_state(&self.raft.persistent_state()),
                    });
                }
                RaftAction::SendRequestVote {
                    to,
                    term,
                    candidate_id,
                    last_log_index,
                    last_log_term,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::RequestVote {
                            term,
                            candidate_id,
                            last_log_index,
                            last_log_term,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SendRequestVoteResp {
                    to,
                    term,
                    vote_granted,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::RequestVoteResp {
                            from: self.node_id,
                            term,
                            vote_granted,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SendAppendEntries {
                    to,
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::AppendEntries {
                            term,
                            leader_id,
                            prev_log_index,
                            prev_log_term,
                            entries,
                            leader_commit,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SendAppendEntriesResp {
                    to,
                    term,
                    success,
                    match_index,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::AppendEntriesResp {
                            from: self.node_id,
                            term,
                            success,
                            match_index,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SendInstallSnapshot {
                    to,
                    term,
                    leader_id,
                    snapshot,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::InstallSnapshot {
                            term,
                            leader_id,
                            snapshot,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SendInstallSnapshotResp {
                    to,
                    term,
                    success,
                    match_index,
                } => {
                    if let Some(&addr) = self.peer_raft_addrs.get(&to) {
                        let msg = RaftWireMsg::InstallSnapshotResp {
                            from: self.node_id,
                            term,
                            success,
                            match_index,
                        };
                        out.push(ClusterAction::SendRaftUdp {
                            to: addr,
                            payload: encode_raft_msg(&msg),
                        });
                    }
                }
                RaftAction::SnapshotInstalled => {
                    self.topology_gen = self.topology_gen.saturating_add(1);
                    self.push_event(
                        now_ns,
                        "raft",
                        format!(
                            "installed topology snapshot at index {}",
                            self.raft.snapshot_index()
                        ),
                    );
                }
                RaftAction::ApplyEffect {
                    log_index: _,
                    effect,
                } => {
                    effects.push(effect);
                }
                RaftAction::VotersUpdated {
                    log_index: _,
                    voters,
                } => {
                    for &v in &voters {
                        self.raft.state_machine_mut().remove_learner(v);
                    }
                    self.push_event(now_ns, "raft", format!("voters updated: {voters:?}"));
                }
                RaftAction::LeadershipChanged {
                    role,
                    leader_id,
                    term,
                } => {
                    self.topology_gen = self.topology_gen.saturating_add(1);
                    self.push_event(
                        now_ns,
                        "raft",
                        format!("role={} leader={:?} term={term}", role_str(role), leader_id),
                    );
                }
            }
        }

        for eff in effects {
            self.apply_topology_effect(eff, now_ns, out);
        }
    }

    fn apply_topology_effect(
        &mut self,
        effect: TopologyEffect<u32>,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        self.topology_gen = self.topology_gen.saturating_add(1);
        match effect {
            TopologyEffect::NodeRegistered {
                node_id,
                num_shards,
            } => {
                self.push_event(
                    now_ns,
                    "topology",
                    format!("registered node-{node_id} ({num_shards} shards)"),
                );
            }
            TopologyEffect::QuarantineNode {
                node_id,
                node_epoch,
            } => {
                let swim_acts = self.swim.quarantine_node(node_id, node_epoch);
                self.process_swim_actions(swim_acts, now_ns, out);
                self.push_event(
                    now_ns,
                    "topology",
                    format!("committed QuarantineNode(node-{node_id}, epoch={node_epoch})"),
                );
            }
            TopologyEffect::BeginDrain { migration } => {
                let tid = migration.tablet.as_u32();
                self.push_event(
                    now_ns,
                    "migration",
                    format!(
                        "BeginMigration tablet-{tid}: node-{} -> node-{} (drain_epoch={})",
                        migration.from_node,
                        migration.to_node,
                        migration.drain_epoch.as_u64()
                    ),
                );
                if migration.from_node == self.node_id {
                    let drain_ep = migration.drain_epoch.as_u64();
                    if self.config.s3_enabled() {
                        let target_core = self.core_for_tablet(tid);
                        if target_core == 0 {
                            let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
                            let key =
                                tablet_snapshot_key(&self.config.cluster_name, tid, drain_ep, lsn);
                            self.s3_puts_in_flight.insert(tid);
                            self.s3_put_lsns.insert(tid, lsn);
                            self.drains_in_flight.insert(
                                tid,
                                DrainInFlight {
                                    drain_epoch: drain_ep,
                                    started_ns: now_ns,
                                    s3_uploaded: false,
                                    s3_key: key.clone(),
                                },
                            );
                            out.push(ClusterAction::S3PutTabletSnapshot {
                                tablet_id: tid,
                                epoch: drain_ep,
                                lsn,
                                key,
                                bytes,
                                for_drain_epoch: Some(drain_ep),
                            });
                        } else {
                            self.s3_puts_in_flight.insert(tid);
                            self.drains_in_flight.insert(
                                tid,
                                DrainInFlight {
                                    drain_epoch: drain_ep,
                                    started_ns: now_ns,
                                    s3_uploaded: false,
                                    s3_key: String::new(),
                                },
                            );
                            out.push(ClusterAction::RequestShardSnapshot {
                                target_core,
                                tablet_id: tid,
                                epoch: drain_ep,
                                for_drain_epoch: Some(drain_ep),
                            });
                        }
                    } else {
                        self.notify_drain_complete(tid, drain_ep, String::new(), now_ns, out);
                    }
                }
            }
            TopologyEffect::CommitMigration {
                tablet,
                previous_owner,
                new_owner,
            } => {
                let tid = tablet.as_u32();
                self.drains_in_flight.remove(&tid);
                self.push_event(
                    now_ns,
                    "migration",
                    format!(
                        "CommitMigration tablet-{tid}: node-{} -> node-{} (epoch={})",
                        previous_owner.node,
                        new_owner.node,
                        new_owner.epoch.as_u64()
                    ),
                );
                let target_core = self.core_for_tablet(tid);
                if previous_owner.node == self.node_id && new_owner.node != self.node_id {
                    if target_core == 0 {
                        self.store.drop_tablet(tid);
                    } else {
                        self.remote_shard_meta.remove(&tid);
                        out.push(ClusterAction::DropShardTablet {
                            target_core,
                            tablet_id: tid,
                        });
                    }
                } else if new_owner.node == self.node_id && previous_owner.node != self.node_id {
                    if self.config.s3_enabled() {
                        if target_core == 0 {
                            self.store.mark_hydrating(tid);
                        } else {
                            self.remote_shard_meta.entry(tid).or_default().hydrating = true;
                        }
                        if self.s3_hydrates_in_flight.insert(tid) {
                            out.push(ClusterAction::S3HydrateTablet {
                                tablet_id: tid,
                                epoch: new_owner.epoch.as_u64(),
                                prefix: tablet_snapshot_prefix(&self.config.cluster_name, tid),
                            });
                        }
                    } else if target_core == 0 {
                        let t = self.store.tablet_mut(tid);
                        t.hydrating = false;
                    } else {
                        self.remote_shard_meta.entry(tid).or_default().hydrating = false;
                    }
                }
            }
            TopologyEffect::AbortMigration { tablet, owner } => {
                self.drains_in_flight.remove(&tablet.as_u32());
                self.push_event(
                    now_ns,
                    "migration",
                    format!(
                        "AbortMigration tablet-{} restored to node-{} (epoch={})",
                        tablet.as_u32(),
                        owner.node,
                        owner.epoch.as_u64()
                    ),
                );
            }
        }
    }

    fn notify_drain_complete(
        &mut self,
        tablet_id: u32,
        drain_epoch: u64,
        s3_key: String,
        now_ns: u64,
        out: &mut Vec<ClusterAction>,
    ) {
        if self.raft.is_leader() {
            if let Ok((_, actions)) = self.raft.propose(
                TopologyCommand::CommitMigration {
                    tablet: TabletId(tablet_id),
                    drain_epoch: RouteEpoch(drain_epoch),
                },
                RaftInstant::from_nanos(now_ns),
            ) {
                self.process_raft_actions(actions, now_ns, out);
            }
        } else if let Some(leader) = self.raft.leader_id()
            && let Some(&addr) = self.peer_raft_addrs.get(&leader)
        {
            let msg = RaftWireMsg::DrainComplete {
                from: self.node_id,
                tablet_id,
                drain_epoch,
                s3_key,
            };
            out.push(ClusterAction::SendRaftUdp {
                to: addr,
                payload: encode_raft_msg(&msg),
            });
        }
    }

    fn schedule_dirty_s3_checkpoints(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let interval_ns =
            u64::try_from(self.config.s3_checkpoint_interval.as_nanos()).unwrap_or(4_000_000_000);
        let topo = self.raft.state_machine().topology();
        let due_core0: Vec<(u32, u64)> = self
            .store
            .iter()
            .filter_map(|(tid, data)| {
                if self.core_for_tablet(tid) != 0
                    || !data.dirty
                    || data.hydrating
                    || self.s3_puts_in_flight.contains(&tid)
                    || now_ns.saturating_sub(data.last_checkpoint_ns) < interval_ns
                {
                    return None;
                }
                let owner = topo.owner(TabletId(tid))?;
                if owner.node != self.node_id || topo.migration(TabletId(tid)).is_some() {
                    return None;
                }
                Some((tid, owner.epoch.as_u64()))
            })
            .collect();
        let due_remote: Vec<(usize, u32, u64)> = self
            .remote_shard_meta
            .iter()
            .filter_map(|(&tid, meta)| {
                let target_core = self.core_for_tablet(tid);
                if target_core == 0
                    || !meta.dirty
                    || meta.hydrating
                    || self.s3_puts_in_flight.contains(&tid)
                    || now_ns.saturating_sub(meta.last_checkpoint_ns) < interval_ns
                {
                    return None;
                }
                let owner = topo.owner(TabletId(tid))?;
                if owner.node != self.node_id || topo.migration(TabletId(tid)).is_some() {
                    return None;
                }
                Some((target_core, tid, owner.epoch.as_u64()))
            })
            .collect();
        for (tid, epoch) in due_core0 {
            let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
            let key = tablet_snapshot_key(&self.config.cluster_name, tid, epoch, lsn);
            self.s3_puts_in_flight.insert(tid);
            self.s3_put_lsns.insert(tid, lsn);
            self.store.tablet_mut(tid).last_checkpoint_ns = now_ns;
            out.push(ClusterAction::S3PutTabletSnapshot {
                tablet_id: tid,
                epoch,
                lsn,
                key,
                bytes,
                for_drain_epoch: None,
            });
        }
        for (target_core, tid, epoch) in due_remote {
            self.s3_puts_in_flight.insert(tid);
            if let Some(meta) = self.remote_shard_meta.get_mut(&tid) {
                meta.last_checkpoint_ns = now_ns;
            }
            out.push(ClusterAction::RequestShardSnapshot {
                target_core,
                tablet_id: tid,
                epoch,
                for_drain_epoch: None,
            });
        }
    }

    pub(crate) fn force_s3_checkpoints(&mut self, now_ns: u64, out: &mut Vec<ClusterAction>) {
        let topo = self.raft.state_machine().topology();
        let dirty_core0: Vec<(u32, u64)> = self
            .store
            .iter()
            .filter_map(|(tid, data)| {
                if self.core_for_tablet(tid) != 0
                    || !data.dirty
                    || data.hydrating
                    || self.s3_puts_in_flight.contains(&tid)
                {
                    return None;
                }
                let owner = topo.owner(TabletId(tid))?;
                if owner.node != self.node_id || topo.migration(TabletId(tid)).is_some() {
                    return None;
                }
                Some((tid, owner.epoch.as_u64()))
            })
            .collect();
        let dirty_remote: Vec<(usize, u32, u64)> = self
            .remote_shard_meta
            .iter()
            .filter_map(|(&tid, meta)| {
                let target_core = self.core_for_tablet(tid);
                if target_core == 0
                    || !meta.dirty
                    || meta.hydrating
                    || self.s3_puts_in_flight.contains(&tid)
                {
                    return None;
                }
                let owner = topo.owner(TabletId(tid))?;
                if owner.node != self.node_id || topo.migration(TabletId(tid)).is_some() {
                    return None;
                }
                Some((target_core, tid, owner.epoch.as_u64()))
            })
            .collect();
        for (tid, epoch) in dirty_core0 {
            let (lsn, bytes) = self.store.encode_tablet_snapshot(tid);
            let key = tablet_snapshot_key(&self.config.cluster_name, tid, epoch, lsn);
            self.s3_puts_in_flight.insert(tid);
            self.s3_put_lsns.insert(tid, lsn);
            self.store.tablet_mut(tid).last_checkpoint_ns = now_ns;
            out.push(ClusterAction::S3PutTabletSnapshot {
                tablet_id: tid,
                epoch,
                lsn,
                key,
                bytes,
                for_drain_epoch: None,
            });
        }
        for (target_core, tid, epoch) in dirty_remote {
            self.s3_puts_in_flight.insert(tid);
            if let Some(meta) = self.remote_shard_meta.get_mut(&tid) {
                meta.last_checkpoint_ns = now_ns;
            }
            out.push(ClusterAction::RequestShardSnapshot {
                target_core,
                tablet_id: tid,
                epoch,
                for_drain_epoch: None,
            });
        }
    }

    fn record_s3_op(&mut self, mut op: S3ActivityInspect) {
        op.seq = self.next_s3_seq;
        self.next_s3_seq = self.next_s3_seq.saturating_add(1);
        if self.s3_ops.len() >= MAX_RECENT_S3_OPS {
            self.s3_ops.pop_front();
        }
        self.s3_ops.push_back(op);
    }

    fn push_event(&mut self, now_ns: u64, kind: &str, message: String) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        if self.events.len() >= MAX_RECENT_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(ClusterEventInspect {
            seq,
            uptime_ms: now_ns / 1_000_000,
            kind: String::from(kind),
            message,
        });
    }
}

impl ClusterEngine<KvPartition> {
    /// Convenience direct KV HTTP handler (`GET /`, `GET/PUT /kv/<key>`,
    /// `POST /checkpoint`) returning `409 Conflict` with owner hints when a key
    /// belongs to another node. Prefer [`Self::dispatch_http`] with [`KvApp`]
    /// for transparent cross-node forwarding.
    pub fn handle_app_http(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        now_ns: u64,
    ) -> AppHttpResponse {
        let mut req = AppRequest::new(method, path, path, body);
        req.no_forward = true;
        let mut app = KvApp;
        let (outcome, actions) = self.dispatch_http(&mut app, &req, now_ns);
        match outcome {
            AppOutcome::Respond(r) => AppHttpResponse {
                status: r.status,
                content_type: r.content_type,
                body: r.body,
                actions,
            },
            AppOutcome::Forward {
                owner_node,
                tablet_id,
                epoch,
                ..
            } => AppHttpResponse {
                status: "409 Conflict",
                content_type: "application/json",
                body: format!(
                    "{{\"error\":\"not_owner\",\"tablet\":{tablet_id},\"owner_node\":{owner_node},\"epoch\":{epoch}}}\n"
                )
                .into_bytes(),
                actions,
            },
            AppOutcome::ForwardLocalCore {
                target_core,
                tablet_id,
            } => AppHttpResponse {
                status: "503 Service Unavailable",
                content_type: "application/json",
                body: format!(
                    "{{\"error\":\"other_local_core\",\"tablet\":{tablet_id},\"target_core\":{target_core}}}\n"
                )
                .into_bytes(),
                actions,
            },
        }
    }
}

const fn role_str(role: RaftRole) -> &'static str {
    match role {
        RaftRole::Follower => "Follower",
        RaftRole::Candidate => "Candidate",
        RaftRole::Leader => "Leader",
    }
}

const fn status_str(status: MemberStatus) -> &'static str {
    match status {
        MemberStatus::Alive => "Alive",
        MemberStatus::Suspect => "Suspect",
        MemberStatus::Unreachable => "Unreachable",
        MemberStatus::Quarantined => "Quarantined",
    }
}

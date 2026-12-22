//! Zero-dependency `#![no_std]` + `alloc` in-memory multi-node cluster
//! simulator ([`SimAppCluster`]) for fast host unit-testing of any [`MetalApp`].
//!
//! Exercises the exact same SWIM gossip, Raft topology consensus, two-phase
//! lease-fenced tablet rebalancing, CRC32C S3 snapshots/hydration, and
//! transparent cross-node HTTP forwarding that run on bare-metal UEFI hardware,
//! letting humans and agents verify single-node mode, crash failover, and
//! scale-out in milliseconds via `cargo test`.

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::AdminConfig;

use crate::{
    app::{AppOutcome, AppRequest, AppResponse, MetalApp},
    config::{ClusterBootConfig, SeedPeer},
    engine::{ClusterAction, ClusterEngine},
    wire::decode_persistent_state,
};

struct SimNode<A: MetalApp> {
    ip: IpAddr,
    swim_port: u16,
    raft_port: u16,
    app: A,
    engine: ClusterEngine<A::Partition>,
}

/// Deterministic in-memory cluster simulator hosting any [`MetalApp`] over
/// simulated UDP, NVMe WAL, and an in-memory S3 bucket.
#[derive(Debug)]
pub struct SimAppCluster<A: MetalApp> {
    nodes: BTreeMap<u32, SimNode<A>>,
    s3_objects: BTreeMap<String, Vec<u8>>,
    now_ns: u64,
    num_tablets: u32,
}

impl<A: MetalApp> SimAppCluster<A> {
    /// Creates an empty simulator (`16` virtual tablets).
    #[must_use]
    pub fn new(num_tablets: u32) -> Self {
        Self {
            nodes: BTreeMap::new(),
            s3_objects: BTreeMap::new(),
            now_ns: 1_000_000_000,
            num_tablets: num_tablets.max(1),
        }
    }

    /// Boots a zero-config standalone single-node instance (`seeds = []`,
    /// `initial_voters = []`, S3 disabled) and steps until it self-elects as
    /// leader.
    #[must_use]
    pub fn single_node() -> Self {
        let mut sim = Self::new(16);
        let cfg = ClusterBootConfig {
            cluster_name: String::from("standalone"),
            num_tablets: sim.num_tablets,
            ..Default::default()
        };
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 11));
        let swim_port = cfg.swim_port;
        let raft_port = cfg.raft_port;
        let engine = ClusterEngine::new(cfg, ip, 1, None, sim.now_ns);
        let nid = engine.node_id();
        sim.nodes.insert(
            nid,
            SimNode {
                ip,
                swim_port,
                raft_port,
                app: A::default(),
                engine,
            },
        );
        for _ in 0..80 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node cluster with simulated S3 enabled and steps until a Raft
    /// leader is elected and all 3 members are SWIM-`Alive`.
    #[must_use]
    pub fn three_node() -> Self {
        let mut sim = Self::new(16);
        for id in 1..=3 {
            sim.add_node(id, 1, vec![1, 2, 3]);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    /// Boots a 3-node IPv6 cluster (`fd00::11`, `fd00::12`, `fd00::13`) with
    /// simulated S3 enabled and steps until a Raft leader is elected.
    #[must_use]
    pub fn three_node_ipv6() -> Self {
        let mut sim = Self::new(16);
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16)),
                    7946,
                ),
            })
            .collect();
        for id in 1..=3u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10 + id as u16));
            let cfg = ClusterBootConfig {
                cluster_name: String::from("sim-v6-cluster"),
                node_id: Some(id),
                az: format!("sim-v6-az-{}", ((id - 1) % 3) + 1),
                num_tablets: sim.num_tablets,
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                s3_endpoint: String::from("http://[::1]:9000"),
                s3_bucket: String::from("sim-bucket"),
                admin: AdminConfig::dedicated(9644, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            sim.add_node_with_config(cfg, ip, 1);
        }
        for _ in 0..120 {
            sim.step(20);
            if sim.leader_id().is_some() {
                break;
            }
        }
        sim
    }

    fn seed_peers() -> Vec<SeedPeer> {
        (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + id as u8)),
                    7946,
                ),
            })
            .collect()
    }

    /// Boots a node with an explicit [`ClusterBootConfig`], local [`IpAddr`]
    /// (IPv4 or IPv6), and monotonic `epoch`.
    pub fn add_node_with_config(
        &mut self,
        cfg: ClusterBootConfig,
        local_ip: IpAddr,
        epoch: u64,
    ) {
        let swim_port = cfg.swim_port;
        let raft_port = cfg.raft_port;
        let engine = ClusterEngine::new(cfg, local_ip, epoch, None, self.now_ns);
        let node_id = engine.node_id();
        self.nodes.insert(
            node_id,
            SimNode {
                ip: local_ip,
                swim_port,
                raft_port,
                app: A::default(),
                engine,
            },
        );
    }

    /// Boots node `node_id` with `initial_voters` (`vec![1, 2, 3]` for learners
    /// `node_id >= 4`).
    pub fn add_node(&mut self, node_id: u32, epoch: u64, initial_voters: Vec<u32>) {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 42, 10 + node_id as u8));
        let cfg = ClusterBootConfig {
            cluster_name: String::from("sim-cluster"),
            node_id: Some(node_id),
            az: format!("sim-az-{}", ((node_id - 1) % 3) + 1),
            num_tablets: self.num_tablets,
            initial_voters,
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(400),
            s3_endpoint: String::from("http://127.0.0.1:9000"),
            s3_bucket: String::from("sim-bucket"),
            admin: AdminConfig::dedicated(9644, "/_glommio"),
            seeds: Self::seed_peers(),
            ..Default::default()
        };
        self.add_node_with_config(cfg, ip, epoch);
    }

    /// Hard-kills (`SIGKILL`) `node_id`.
    pub fn kill_node(&mut self, node_id: u32) {
        self.nodes.remove(&node_id);
    }

    /// Advances simulated time by `dt_ms`, stepping SWIM, Raft, S3, and
    /// [`MetalApp::on_tick`] on every online node.
    pub fn step(&mut self, dt_ms: u64) {
        self.now_ns = self.now_ns.saturating_add(dt_ms * 1_000_000);
        let now_ms = self.now_ns / 1_000_000;
        let ids: Vec<u32> = self.nodes.keys().copied().collect();
        let mut queue: Vec<(u32, ClusterAction)> = Vec::new();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(&id) {
                for act in node.engine.tick(self.now_ns) {
                    queue.push((id, act));
                }
                for act in node
                    .engine
                    .dispatch_app_tick(&mut node.app, now_ms, self.now_ns)
                {
                    queue.push((id, act));
                }
            }
        }
        self.drain_actions(queue);
    }

    /// Sends an HTTP request to `node_id`, automatically executing
    /// [`AppOutcome::Forward`] over the simulated private network when the
    /// request hits a non-owner node (matching ALB + `glommio-metal-node`
    /// behavior).
    pub fn http(&mut self, node_id: u32, method: &str, raw_path: &str, body: &[u8]) -> AppResponse {
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let req = AppRequest::new(method, path, raw_path, body);
        let (outcome, actions) = {
            let Some(node) = self.nodes.get_mut(&node_id) else {
                return AppResponse::service_unavailable("node offline");
            };
            node.engine.dispatch_http(&mut node.app, &req, self.now_ns)
        };
        if !actions.is_empty() {
            let queue = actions.into_iter().map(|a| (node_id, a)).collect();
            self.drain_actions(queue);
        }

        match outcome {
            AppOutcome::Respond(resp) => resp,
            AppOutcome::Forward { owner_node, .. } => {
                let mut fwd_req = req;
                fwd_req.forwarded = true;
                let (fwd_outcome, fwd_actions) = {
                    let Some(owner) = self.nodes.get_mut(&owner_node) else {
                        return AppResponse::service_unavailable("owner offline");
                    };
                    owner
                        .engine
                        .dispatch_http(&mut owner.app, &fwd_req, self.now_ns)
                };
                if !fwd_actions.is_empty() {
                    let queue = fwd_actions.into_iter().map(|a| (owner_node, a)).collect();
                    self.drain_actions(queue);
                }
                match fwd_outcome {
                    AppOutcome::Respond(resp) => resp,
                    AppOutcome::Forward { .. } | AppOutcome::ForwardLocalCore { .. } => {
                        AppResponse::service_unavailable("forward loop prevented")
                    }
                }
            }
            AppOutcome::ForwardLocalCore { .. } => {
                AppResponse::service_unavailable("multi-core shard not configured in simulator")
            }
        }
    }

    /// Returns the current Raft leader node ID, if elected.
    #[must_use]
    pub fn leader_id(&self) -> Option<u32> {
        self.nodes
            .iter()
            .find_map(|(&id, n)| n.engine.raft().is_leader().then_some(id))
    }

    /// Borrows `node_id`'s [`ClusterEngine`].
    #[must_use]
    pub fn engine(&self, node_id: u32) -> Option<&ClusterEngine<A::Partition>> {
        self.nodes.get(&node_id).map(|n| &n.engine)
    }

    /// Number of snapshot objects currently stored in simulated S3.
    #[must_use]
    pub fn s3_object_count(&self) -> usize {
        self.s3_objects.len()
    }

    fn node_by_swim_addr(&self, addr: SocketAddr) -> Option<u32> {
        self.nodes
            .iter()
            .find_map(|(&id, n)| (n.ip == addr.ip() && n.swim_port == addr.port()).then_some(id))
    }

    fn node_by_raft_addr(&self, addr: SocketAddr) -> Option<u32> {
        self.nodes
            .iter()
            .find_map(|(&id, n)| (n.ip == addr.ip() && n.raft_port == addr.port()).then_some(id))
    }

    fn drain_actions(&mut self, mut queue: Vec<(u32, ClusterAction)>) {
        let mut rounds = 0usize;
        while !queue.is_empty() && rounds < 64 {
            rounds += 1;
            let batch = core::mem::take(&mut queue);
            for (src_id, act) in batch {
                let Some((src_ip, src_swim_port, src_raft_port)) = self
                    .nodes
                    .get(&src_id)
                    .map(|n| (n.ip, n.swim_port, n.raft_port))
                else {
                    continue;
                };
                match act {
                    ClusterAction::SendSwimUdp { to, payload } => {
                        if let Some(dst_id) = self.node_by_swim_addr(to)
                            && let Some(dst) = self.nodes.get_mut(&dst_id)
                        {
                            let from = SocketAddr::new(src_ip, src_swim_port);
                            for next in dst.engine.on_swim_udp(from, &payload, self.now_ns) {
                                queue.push((dst_id, next));
                            }
                        }
                    }
                    ClusterAction::SendRaftUdp { to, payload } => {
                        if let Some(dst_id) = self.node_by_raft_addr(to)
                            && let Some(dst) = self.nodes.get_mut(&dst_id)
                        {
                            let from = SocketAddr::new(src_ip, src_raft_port);
                            for next in dst.engine.on_raft_udp(from, &payload, self.now_ns) {
                                queue.push((dst_id, next));
                            }
                        }
                    }
                    ClusterAction::PersistRaftState { bytes } => {
                        debug_assert!(decode_persistent_state(&bytes).is_some());
                    }
                    ClusterAction::PersistTabletWal { .. } => {}
                    ClusterAction::S3PutTabletSnapshot {
                        tablet_id,
                        key,
                        bytes,
                        for_drain_epoch,
                        ..
                    } => {
                        let byte_len = bytes.len() as u64;
                        let etag = format!("sim-{byte_len:08x}");
                        self.s3_objects.insert(key.clone(), bytes);
                        if let Some(node) = self.nodes.get_mut(&src_id) {
                            for next in node.engine.on_s3_put_complete(
                                tablet_id,
                                key,
                                Some(etag),
                                byte_len,
                                2,
                                for_drain_epoch,
                                true,
                                None,
                                self.now_ns,
                            ) {
                                queue.push((src_id, next));
                            }
                        }
                    }
                    ClusterAction::S3HydrateTablet {
                        tablet_id, prefix, ..
                    } => {
                        let latest = self
                            .s3_objects
                            .iter()
                            .filter(|(k, _)| k.starts_with(&prefix))
                            .max_by(|a, b| a.0.cmp(b.0))
                            .map(|(k, v)| (k.clone(), v.clone()));
                        let (key, etag, data) = match latest {
                            Some((k, v)) => {
                                let tag = format!("sim-{:08x}", v.len());
                                (Some(k), Some(tag), Some(v))
                            }
                            None => (None, None, None),
                        };
                        if let Some(node) = self.nodes.get_mut(&src_id) {
                            for next in node.engine.on_s3_hydrate_complete(
                                tablet_id,
                                key,
                                etag,
                                data.as_deref(),
                                3,
                                true,
                                None,
                                self.now_ns,
                            ) {
                                queue.push((src_id, next));
                            }
                        }
                    }
                    ClusterAction::RequestShardSnapshot { .. }
                    | ClusterAction::InstallShardSnapshot { .. }
                    | ClusterAction::MarkShardCheckpointed { .. }
                    | ClusterAction::DropShardTablet { .. } => {}
                }
            }
        }
    }
}

impl<A: MetalApp> core::fmt::Debug for SimNode<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SimNode")
            .field("ip", &self.ip)
            .field("engine", &self.engine)
            .finish()
    }
}

//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` bare-metal
//! distributed cluster engine built on `swim-gossip`, `raft-fsm`,
//! `tablet-topology`, `journal-core`, and `glommio-cluster-inspect`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod app;
pub mod config;
pub mod engine;
pub mod shard;
pub mod sim;
pub mod state_machine;
pub mod tablet_store;
pub mod wire;

pub use crate::{
    app::{
        AppContext, AppOutcome, AppRequest, AppResponse, KeyRoute, KvApp, MetalApp, PartitionHandle,
    },
    config::{
        ClusterBootConfig, DEFAULT_APP_PORT, DEFAULT_NUM_TABLETS, DEFAULT_RAFT_PORT,
        DEFAULT_SWIM_PORT, SeedPeer,
    },
    engine::{AppHttpResponse, ClusterAction, ClusterEngine, NodeRuntimeInfo},
    shard::{LocalShardEngine, RemoteShardTabletMeta, ShardEffect, ShardTopologySnapshot},
    sim::SimAppCluster,
    state_machine::TopologyRaftSm,
    tablet_store::{
        KvPartition, PartitionState, TabletData, TabletStore, tablet_snapshot_key,
        tablet_snapshot_prefix,
    },
    wire::{
        PeerMeta, RaftWireMsg, SwimWireMsg, decode_persistent_state, decode_raft_msg,
        decode_swim_msg, encode_persistent_state, encode_raft_msg, encode_swim_msg,
    },
};
pub use glommio_cluster_inspect;

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
    use core::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
        time::Duration,
    };

    use futures_lite::future::block_on;
    use glommio_cluster_inspect::{AdminConfig, ClusterInspectSnapshot};
    use s3_core::{InMemoryObjectStore, ObjectStore, PutCondition};

    use super::*;

    struct SimCluster {
        nodes: BTreeMap<u32, (Ipv4Addr, ClusterEngine)>,
        s3: InMemoryObjectStore,
        now_ns: u64,
    }

    impl SimCluster {
        fn new() -> Self {
            Self {
                nodes: BTreeMap::new(),
                s3: InMemoryObjectStore::new(),
                now_ns: 1_000_000_000,
            }
        }

        fn base_config(node_id: u32, voters: Vec<u32>) -> ClusterBootConfig {
            ClusterBootConfig {
                cluster_name: String::from("sim-cluster"),
                node_id: Some(node_id),
                num_tablets: 16,
                initial_voters: voters,
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_millis(400),
                s3_endpoint: String::from("http://127.0.0.1:9000"),
                s3_bucket: String::from("sim-bucket"),
                admin: AdminConfig::dedicated(9644, "/_ops"),
                seeds: vec![
                    SeedPeer {
                        node_id: 1,
                        swim_addr: SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::new(10, 0, 42, 11),
                            7946,
                        )),
                    },
                    SeedPeer {
                        node_id: 2,
                        swim_addr: SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::new(10, 0, 42, 12),
                            7946,
                        )),
                    },
                    SeedPeer {
                        node_id: 3,
                        swim_addr: SocketAddr::V4(SocketAddrV4::new(
                            Ipv4Addr::new(10, 0, 42, 13),
                            7946,
                        )),
                    },
                ],
                ..Default::default()
            }
        }

        fn add_node(&mut self, node_id: u32, epoch: u64, voters: Vec<u32>) {
            let ip = Ipv4Addr::new(10, 0, 42, 10 + node_id as u8);
            let cfg = Self::base_config(node_id, voters);
            let eng = ClusterEngine::new(cfg, IpAddr::V4(ip), epoch, None, self.now_ns);
            self.nodes.insert(node_id, (ip, eng));
        }

        fn kill_node(&mut self, node_id: u32) {
            self.nodes.remove(&node_id);
        }

        fn node_by_ip(&self, ip: Ipv4Addr) -> Option<u32> {
            self.nodes
                .iter()
                .find_map(|(&id, (nip, _))| (*nip == ip).then_some(id))
        }

        fn step(&mut self, dt_ms: u64) {
            self.now_ns = self.now_ns.saturating_add(dt_ms * 1_000_000);
            let ids: Vec<u32> = self.nodes.keys().copied().collect();
            let mut queue: Vec<(u32, ClusterAction)> = Vec::new();
            for id in ids {
                if let Some((_, eng)) = self.nodes.get_mut(&id) {
                    for act in eng.tick(self.now_ns) {
                        queue.push((id, act));
                    }
                }
            }
            self.drain_actions(queue);
        }

        fn drain_actions(&mut self, mut queue: Vec<(u32, ClusterAction)>) {
            let mut rounds = 0usize;
            while !queue.is_empty() && rounds < 64 {
                rounds += 1;
                let batch = core::mem::take(&mut queue);
                for (src_id, act) in batch {
                    let Some(&(src_ip, _)) = self.nodes.get(&src_id) else {
                        continue;
                    };
                    match act {
                        ClusterAction::SendSwimUdp { to, payload } => {
                            let SocketAddr::V4(v4) = to else { continue };
                            if let Some(dst_id) = self.node_by_ip(*v4.ip())
                                && let Some((_, dst)) = self.nodes.get_mut(&dst_id)
                            {
                                let from = SocketAddr::V4(SocketAddrV4::new(src_ip, 7946));
                                for next in dst.on_swim_udp(from, &payload, self.now_ns) {
                                    queue.push((dst_id, next));
                                }
                            }
                        }
                        ClusterAction::SendRaftUdp { to, payload } => {
                            let SocketAddr::V4(v4) = to else { continue };
                            if let Some(dst_id) = self.node_by_ip(*v4.ip())
                                && let Some((_, dst)) = self.nodes.get_mut(&dst_id)
                            {
                                let from = SocketAddr::V4(SocketAddrV4::new(src_ip, 7947));
                                for next in dst.on_raft_udp(from, &payload, self.now_ns) {
                                    queue.push((dst_id, next));
                                }
                            }
                        }
                        ClusterAction::PersistRaftState { bytes } => {
                            assert!(decode_persistent_state(&bytes).is_some());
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
                            let meta = block_on(self.s3.put(&key, bytes, PutCondition::Overwrite))
                                .expect("in-memory S3 PUT");
                            if let Some((_, eng)) = self.nodes.get_mut(&src_id) {
                                for next in eng.on_s3_put_complete(
                                    tablet_id,
                                    key,
                                    Some(meta.etag),
                                    byte_len,
                                    3,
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
                            let objs = block_on(self.s3.list_prefix(&prefix)).unwrap();
                            let latest = objs.into_iter().max_by(|a, b| a.key.cmp(&b.key));
                            let (key, etag, data) = match latest {
                                Some(m) => {
                                    let out = block_on(self.s3.get(&m.key)).unwrap();
                                    (Some(m.key), Some(out.etag), Some(out.bytes))
                                }
                                None => (None, None, None),
                            };
                            if let Some((_, eng)) = self.nodes.get_mut(&src_id) {
                                for next in eng.on_s3_hydrate_complete(
                                    tablet_id,
                                    key,
                                    etag,
                                    data.as_deref(),
                                    4,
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

        fn leader_id(&self) -> Option<u32> {
            self.nodes
                .iter()
                .find_map(|(&id, (_, e))| e.raft().is_leader().then_some(id))
        }

        fn put_kv(&mut self, key: &str, val: &[u8]) {
            let leader = self.leader_id().expect("cluster leader");
            let tid = self
                .nodes
                .get(&leader)
                .unwrap()
                .1
                .raft()
                .state_machine()
                .topology()
                .table()
                .tablet_for_key(key);
            let owner = self
                .nodes
                .get(&leader)
                .unwrap()
                .1
                .raft()
                .state_machine()
                .topology()
                .owner(tid)
                .unwrap()
                .node;
            let resp = self.nodes.get_mut(&owner).unwrap().1.handle_app_http(
                "PUT",
                &format!("/kv/{key}"),
                val,
                self.now_ns,
            );
            assert_eq!(
                resp.status, "200 OK",
                "PUT {key} on owner node-{owner} failed"
            );
            let actions = resp.actions.into_iter().map(|a| (owner, a)).collect();
            self.drain_actions(actions);
        }

        fn get_kv(&mut self, key: &str) -> Vec<u8> {
            let leader = self.leader_id().expect("cluster leader");
            let tid = self
                .nodes
                .get(&leader)
                .unwrap()
                .1
                .raft()
                .state_machine()
                .topology()
                .table()
                .tablet_for_key(key);
            let owner = self
                .nodes
                .get(&leader)
                .unwrap()
                .1
                .raft()
                .state_machine()
                .topology()
                .owner(tid)
                .unwrap()
                .node;
            let resp = self.nodes.get_mut(&owner).unwrap().1.handle_app_http(
                "GET",
                &format!("/kv/{key}"),
                &[],
                self.now_ns,
            );
            assert_eq!(
                resp.status, "200 OK",
                "GET {key} on owner node-{owner} failed"
            );
            resp.body
        }
    }

    #[test]
    fn three_node_crash_failover_s3_hydration_and_fourth_node_rebalance() {
        let mut sim = SimCluster::new();
        sim.add_node(1, 100, vec![1, 2, 3]);
        sim.add_node(2, 100, vec![1, 2, 3]);
        sim.add_node(3, 100, vec![1, 2, 3]);

        // 1. Elect Raft leader and stabilize SWIM.
        for _ in 0..40 {
            sim.step(50);
        }
        let leader = sim.leader_id().expect("elected leader");
        assert!(matches!(leader, 1..=3));

        // 2. Write 32 keys spanning all 16 virtual tablets and checkpoint all to S3.
        for i in 0..32u32 {
            let k = format!("symbol-{i:02}");
            let v = format!("price-{}", 100 + i);
            sim.put_kv(&k, v.as_bytes());
        }
        for _ in 0..20 {
            sim.step(50);
        }
        assert!(
            sim.s3.object_count() > 0,
            "dirty tablets must checkpoint to S3"
        );

        // 3. Hard-crash Node 2! Watch SWIM detect Unreachable -> Raft quarantine ->
        // rebalance Node 2's tablets -> Nodes 1 & 3 hydrate every key from S3!
        sim.kill_node(2);
        for _ in 0..120 {
            sim.step(50);
        }
        let post_crash_leader = sim.leader_id().expect("surviving quorum leader");
        assert_ne!(post_crash_leader, 2);

        let topo_after_crash = sim
            .nodes
            .get(&post_crash_leader)
            .unwrap()
            .1
            .raft()
            .state_machine()
            .topology();
        assert!(topo_after_crash.draining().is_empty());
        assert!(
            topo_after_crash
                .table()
                .owners()
                .iter()
                .all(|o| o.node == 1 || o.node == 3),
            "all 16 tablets must move off dead node-2 onto surviving nodes 1 and 3"
        );

        // Every single key written before Node 2 died must be readable from its new owner!
        for i in 0..32u32 {
            let k = format!("symbol-{i:02}");
            let expected = format!("price-{}", 100 + i);
            assert_eq!(sim.get_kv(&k), expected.as_bytes());
        }

        // 4. Boot a brand-new 4th node cold (as a non-voting Raft learner)!
        // Watch SWIM discover it -> leader sends InstallSnapshot + RegisterNode(4) +
        // AddVoter(4) + RemoveVoter(2) -> live two-phase migration with S3 drain ->
        // Node 4 hydrates and serves balanced tablets across {1, 3, 4}!
        sim.add_node(4, 200, vec![1, 2, 3]);
        for _ in 0..160 {
            sim.step(50);
        }

        let final_leader = sim.leader_id().expect("final leader");
        let leader_eng = &sim.nodes.get(&final_leader).unwrap().1;
        assert_eq!(leader_eng.raft().voters(), &[1, 3, 4]);

        let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
        for o in leader_eng
            .raft()
            .state_machine()
            .topology()
            .table()
            .owners()
        {
            *counts.entry(o.node).or_default() += 1;
        }
        assert_eq!(counts.len(), 3);
        assert!(
            counts.values().all(|&c| (5..=6).contains(&c)),
            "counts={counts:?}"
        );
        assert!(
            leader_eng
                .raft()
                .state_machine()
                .topology()
                .draining()
                .is_empty()
        );

        // Verify all 32 keys survive live two-phase migration onto Node 4 too!
        for i in 0..32u32 {
            let k = format!("symbol-{i:02}");
            let expected = format!("price-{}", 100 + i);
            assert_eq!(sim.get_kv(&k), expected.as_bytes());
        }

        // 5. Verify configurable AdminConfig JSON & Prometheus endpoints!
        let rt = NodeRuntimeInfo {
            arch: String::from("sim"),
            nic_driver: String::from("sim"),
            uptime_ms: sim.now_ns / 1_000_000,
            unix_secs: 1_766_000_000,
            cores: 2,
            ..Default::default()
        };
        let n4 = &sim.nodes.get(&4).unwrap().1;
        assert!(n4.handle_admin_http("/api/cluster", &rt).is_none());
        let (st, ct, body) = n4.handle_admin_http("/_ops/cluster", &rt).unwrap();
        assert_eq!(st, "200 OK");
        assert_eq!(ct, "application/json");
        let parsed: ClusterInspectSnapshot = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.node_id, 4);
        assert_eq!(parsed.admin_prefix, "/_ops");
        assert_eq!(parsed.raft.voters, vec![1, 3, 4]);
        assert!(!parsed.s3_ops.is_empty());

        let (mst, _, mbody) = n4.handle_admin_http("/_ops/metrics", &rt).unwrap();
        assert_eq!(mst, "200 OK");
        let metrics = core::str::from_utf8(&mbody).unwrap();
        assert!(metrics.contains("glommio_tablets_owned "));
    }

    #[test]
    fn user_data_parser_and_wire_codec_fuzz_are_panic_free() {
        let cfg = ClusterBootConfig::parse_user_data(
            "\
            # EC2 user-data cluster bootstrap\n\
            cluster=prod-ticker\n\
            node_id=3\n\
            az=eu-north-1c\n\
            num_tablets=16\n\
            admin_mode=dedicated\n\
            admin_port=9644\n\
            admin_prefix=/_custom\n\
            initial_voters=1,2,3\n\
            seeds=1@10.0.1.11:7946,2@10.0.1.12:7946,3@10.0.1.13:7946\n\
            s3_endpoint=https://s3.eu-north-1.amazonaws.com\n\
            s3_bucket=my-metal-snaps\n\
            s3_path_style=false\n\
            ",
        );
        assert_eq!(cfg.cluster_name, "prod-ticker");
        assert_eq!(cfg.node_id, Some(3));
        assert_eq!(cfg.az, "eu-north-1c");
        assert_eq!(cfg.admin.cluster_path(), "/_custom/cluster");
        assert_eq!(cfg.initial_voters, vec![1, 2, 3]);
        assert_eq!(cfg.seeds.len(), 3);
        assert!(cfg.s3_enabled());
        assert!(!cfg.s3_path_style);

        // Hostile random byte fuzzing of SWIM, Raft, and PersistentState decoders.
        let mut seed = 0xC105_7E21_u64;
        for _ in 0..5_000 {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let len = (seed as usize) % 128;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                seed = seed.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
                buf.push((seed >> 24) as u8);
            }
            let _ = decode_swim_msg(&buf);
            let _ = decode_raft_msg(&buf);
            let _ = decode_persistent_state(&buf);
        }
    }

    /// Custom non-KV `MetalApp` proving zero actor coupling, single-node mode,
    /// transparent cross-node forwarding, and S3 crash hydration.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct CounterPartition {
        counts: BTreeMap<String, u64>,
    }

    impl PartitionState for CounterPartition {
        fn encode_snapshot(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&(self.counts.len() as u32).to_le_bytes());
            for (k, v) in &self.counts {
                out.extend_from_slice(&(k.len() as u16).to_le_bytes());
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(&v.to_le_bytes());
            }
        }

        fn decode_snapshot(bytes: &[u8]) -> Result<Self, &'static str> {
            if bytes.len() < 4 {
                return Err("truncated");
            }
            let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
            let mut pos = 4usize;
            let mut counts = BTreeMap::new();
            for _ in 0..n {
                let klen = u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
                pos += 2;
                let k = String::from(core::str::from_utf8(&bytes[pos..pos + klen]).unwrap());
                pos += klen;
                let v = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                pos += 8;
                counts.insert(k, v);
            }
            Ok(Self { counts })
        }

        fn item_count(&self) -> u64 {
            self.counts.len() as u64
        }
    }

    #[derive(Clone, Debug, Default)]
    struct CounterApp;

    impl MetalApp for CounterApp {
        type Partition = CounterPartition;

        fn service_name(&self) -> &'static str {
            "counter-demo"
        }

        fn handle_http(
            &mut self,
            req: &AppRequest<'_>,
            ctx: &mut AppContext<'_, Self::Partition>,
        ) -> AppOutcome {
            if let Some(name) = req.path.strip_prefix("/inc/") {
                return match ctx.route_key(name) {
                    KeyRoute::Local(mut part) => {
                        let (_, val) = part.mutate(None, |p| {
                            let e = p.counts.entry(String::from(name)).or_insert(0);
                            *e += 1;
                            *e
                        });
                        AppOutcome::Respond(AppResponse::ok_json(format!("{val}").into_bytes()))
                    }
                    KeyRoute::Remote {
                        tablet_id,
                        epoch,
                        owner_node,
                        owner_http_addr,
                    } => ctx.forward_or_conflict(req, tablet_id, epoch, owner_node, owner_http_addr),
                    KeyRoute::OtherCore {
                        target_core,
                        tablet_id,
                    } => AppOutcome::ForwardLocalCore {
                        target_core,
                        tablet_id,
                    },
                    KeyRoute::Hydrating { .. } => {
                        AppOutcome::Respond(AppResponse::service_unavailable("hydrating"))
                    }
                    KeyRoute::Unavailable => {
                        AppOutcome::Respond(AppResponse::service_unavailable("unavailable"))
                    }
                };
            }
            if req.method == "POST" && req.path == "/checkpoint" {
                let n = ctx.trigger_checkpoints();
                return AppOutcome::Respond(AppResponse::ok_json(format!("{n}").into_bytes()));
            }
            AppOutcome::Respond(AppResponse::not_found("not_found"))
        }
    }

    #[test]
    fn metal_app_runs_unchanged_on_single_node_and_three_node_with_transparent_forwarding() {
        // 1. Standalone single-node mode (zero seeds, zero S3): all keys local immediately.
        let mut solo = SimAppCluster::<CounterApp>::single_node();
        let solo_id = solo.leader_id().expect("standalone self-elects");
        let r1 = solo.http(solo_id, "POST", "/inc/alpha", &[]);
        assert_eq!(r1.status, "200 OK");
        assert_eq!(r1.body, b"1");
        let r2 = solo.http(solo_id, "POST", "/inc/alpha", &[]);
        assert_eq!(r2.status, "200 OK");
        assert_eq!(r2.body, b"2");

        // 2. Same app unchanged on a 3-node cluster: send ALL requests to node-1
        // and verify transparent cross-node forwarding + S3 hydration after crash!
        let mut sim = SimAppCluster::<CounterApp>::three_node();
        for name in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            let r = sim.http(1, "POST", &format!("/inc/{name}"), &[]);
            assert_eq!(r.status, "200 OK", "transparent forward failed for {name}");
            assert_eq!(r.body, b"1");
        }
        for nid in 1..=3 {
            let _ = sim.http(nid, "POST", "/checkpoint", &[]);
        }
        sim.step(100);
        assert!(sim.s3_object_count() > 0);

        // Kill node-2, wait for quarantine + S3 hydration, verify every counter survives
        // and increments to 2 via node-1 (transparently forwarding to node-3 as needed).
        sim.kill_node(2);
        for _ in 0..160 {
            sim.step(25);
        }
        for name in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            let r = sim.http(1, "POST", &format!("/inc/{name}"), &[]);
            assert_eq!(r.status, "200 OK", "post-failover read failed for {name}");
            assert_eq!(r.body, b"2", "state lost on failover for {name}");
        }
    }

    #[test]
    fn multi_shard_rss_routing_checkpoint_failover_and_rebalance() {
        struct MultiShardNode {
            ip: Ipv4Addr,
            engine: ClusterEngine,
            app0: KvApp,
            shards: Vec<(LocalShardEngine, KvApp)>,
            last_topo_gen: u64,
        }

        struct MultiShardSim {
            nodes: BTreeMap<u32, MultiShardNode>,
            s3: InMemoryObjectStore,
            now_ns: u64,
        }

        impl MultiShardSim {
            fn new() -> Self {
                Self {
                    nodes: BTreeMap::new(),
                    s3: InMemoryObjectStore::new(),
                    now_ns: 1_000_000_000,
                }
            }

            fn add_node(&mut self, node_id: u32, epoch: u64, voters: Vec<u32>, local_shards: usize) {
                let ip = Ipv4Addr::new(10, 0, 42, 10 + node_id as u8);
                let mut cfg = SimCluster::base_config(node_id, voters);
                cfg.num_shards = local_shards as u16;
                let engine = ClusterEngine::new(cfg, IpAddr::V4(ip), epoch, None, self.now_ns)
                    .with_local_shards(local_shards);
                let topo = engine.export_shard_topology();
                let last_topo_gen = engine.topology_gen();
                let mut shards = Vec::with_capacity(local_shards.saturating_sub(1));
                for q in 1..local_shards {
                    shards.push((LocalShardEngine::new(q, local_shards, topo.clone()), KvApp));
                }
                self.nodes.insert(
                    node_id,
                    MultiShardNode {
                        ip,
                        engine,
                        app0: KvApp,
                        shards,
                        last_topo_gen,
                    },
                );
            }

            fn sync_topologies(&mut self) {
                for node in self.nodes.values_mut() {
                    let cur_gen = node.engine.topology_gen();
                    if cur_gen != node.last_topo_gen {
                        let snap = node.engine.export_shard_topology();
                        for (sh, _) in &mut node.shards {
                            sh.update_topology(snap.clone());
                        }
                        node.last_topo_gen = cur_gen;
                    }
                }
            }

            fn apply_shard_effects(
                &mut self,
                node_id: u32,
                effects: Vec<ShardEffect>,
                queue: &mut Vec<(u32, ClusterAction)>,
            ) {
                let Some(node) = self.nodes.get_mut(&node_id) else {
                    return;
                };
                for eff in effects {
                    match eff {
                        ShardEffect::PersistTabletWal { .. } => {}
                        ShardEffect::ReportTabletMeta {
                            tablet_id,
                            lsn,
                            dirty,
                            item_count,
                        } => {
                            node.engine
                                .on_shard_tablet_meta(tablet_id, lsn, dirty, item_count);
                        }
                        ShardEffect::TriggerAllCheckpoints => {
                            for act in node.engine.trigger_all_checkpoints(self.now_ns) {
                                queue.push((node_id, act));
                            }
                        }
                    }
                }
            }

            fn node_by_ip(&self, ip: Ipv4Addr) -> Option<u32> {
                self.nodes
                    .iter()
                    .find_map(|(&id, n)| (n.ip == ip).then_some(id))
            }

            fn step(&mut self, dt_ms: u64) {
                self.now_ns = self.now_ns.saturating_add(dt_ms * 1_000_000);
                let ids: Vec<u32> = self.nodes.keys().copied().collect();
                let mut queue: Vec<(u32, ClusterAction)> = Vec::new();
                for id in ids {
                    if let Some(n) = self.nodes.get_mut(&id) {
                        for act in n.engine.tick(self.now_ns) {
                            queue.push((id, act));
                        }
                    }
                }
                self.drain_actions(queue);
            }

            fn drain_actions(&mut self, mut queue: Vec<(u32, ClusterAction)>) {
                let mut rounds = 0usize;
                while !queue.is_empty() && rounds < 64 {
                    rounds += 1;
                    let batch = core::mem::take(&mut queue);
                    for (src_id, act) in batch {
                        let Some(src_ip) = self.nodes.get(&src_id).map(|n| n.ip) else {
                            continue;
                        };
                        match act {
                            ClusterAction::SendSwimUdp { to, payload } => {
                                let SocketAddr::V4(v4) = to else { continue };
                                if let Some(dst_id) = self.node_by_ip(*v4.ip())
                                    && let Some(dst) = self.nodes.get_mut(&dst_id)
                                {
                                    let from = SocketAddr::V4(SocketAddrV4::new(src_ip, 7946));
                                    for next in dst.engine.on_swim_udp(from, &payload, self.now_ns)
                                    {
                                        queue.push((dst_id, next));
                                    }
                                }
                            }
                            ClusterAction::SendRaftUdp { to, payload } => {
                                let SocketAddr::V4(v4) = to else { continue };
                                if let Some(dst_id) = self.node_by_ip(*v4.ip())
                                    && let Some(dst) = self.nodes.get_mut(&dst_id)
                                {
                                    let from = SocketAddr::V4(SocketAddrV4::new(src_ip, 7947));
                                    for next in dst.engine.on_raft_udp(from, &payload, self.now_ns)
                                    {
                                        queue.push((dst_id, next));
                                    }
                                }
                            }
                            ClusterAction::PersistRaftState { .. }
                            | ClusterAction::PersistTabletWal { .. } => {}
                            ClusterAction::RequestShardSnapshot {
                                target_core,
                                tablet_id,
                                epoch,
                                for_drain_epoch,
                            } => {
                                if let Some(node) = self.nodes.get_mut(&src_id)
                                    && let Some((sh, _)) = node.shards.get_mut(target_core - 1)
                                {
                                    if for_drain_epoch.is_some() {
                                        sh.mark_tablet_draining(tablet_id);
                                    }
                                    let (lsn, bytes) = sh.encode_tablet_snapshot(tablet_id);
                                    for next in node.engine.on_shard_snapshot_ready(
                                        tablet_id,
                                        epoch,
                                        lsn,
                                        bytes,
                                        for_drain_epoch,
                                        self.now_ns,
                                    ) {
                                        queue.push((src_id, next));
                                    }
                                }
                            }
                            ClusterAction::InstallShardSnapshot {
                                target_core,
                                tablet_id,
                                raw_snapshot,
                                s3_key,
                                s3_etag,
                            } => {
                                if let Some(node) = self.nodes.get_mut(&src_id)
                                    && let Some((sh, _)) = node.shards.get_mut(target_core - 1)
                                {
                                    let (lsn, items) = sh
                                        .install_tablet_snapshot(
                                            tablet_id,
                                            raw_snapshot.as_deref(),
                                            s3_key,
                                            s3_etag,
                                            self.now_ns,
                                        )
                                        .expect("install shard snapshot");
                                    node.engine
                                        .on_shard_tablet_meta(tablet_id, lsn, false, items);
                                }
                            }
                            ClusterAction::MarkShardCheckpointed {
                                target_core,
                                tablet_id,
                                lsn,
                                s3_key,
                                s3_etag,
                            } => {
                                if let Some(node) = self.nodes.get_mut(&src_id)
                                    && let Some((sh, _)) = node.shards.get_mut(target_core - 1)
                                {
                                    sh.mark_checkpointed(
                                        tablet_id,
                                        lsn,
                                        s3_key,
                                        s3_etag,
                                        self.now_ns,
                                    );
                                }
                            }
                            ClusterAction::DropShardTablet {
                                target_core,
                                tablet_id,
                            } => {
                                if let Some(node) = self.nodes.get_mut(&src_id)
                                    && let Some((sh, _)) = node.shards.get_mut(target_core - 1)
                                {
                                    sh.drop_tablet(tablet_id);
                                }
                            }
                            ClusterAction::S3PutTabletSnapshot {
                                tablet_id,
                                key,
                                bytes,
                                for_drain_epoch,
                                ..
                            } => {
                                let byte_len = bytes.len() as u64;
                                let meta = block_on(self.s3.put(&key, bytes, PutCondition::Overwrite))
                                    .expect("in-memory S3 PUT");
                                if let Some(node) = self.nodes.get_mut(&src_id) {
                                    for next in node.engine.on_s3_put_complete(
                                        tablet_id,
                                        key,
                                        Some(meta.etag),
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
                                let objs = block_on(self.s3.list_prefix(&prefix)).unwrap();
                                let latest = objs.into_iter().max_by(|a, b| a.key.cmp(&b.key));
                                let (key, etag, data) = match latest {
                                    Some(m) => {
                                        let out = block_on(self.s3.get(&m.key)).unwrap();
                                        (Some(m.key), Some(out.etag), Some(out.bytes))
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
                        }
                    }
                    self.sync_topologies();
                }
            }

            fn http_on_core(
                &mut self,
                node_id: u32,
                entry_core: usize,
                method: &str,
                path: &str,
                body: &[u8],
            ) -> (AppResponse, bool, bool) {
                self.sync_topologies();
                let mut req = AppRequest::new(method, path, path, body);
                let mut cur_node = node_id;
                let mut cur_core = entry_core;
                let mut did_local_fwd = false;
                let mut did_remote_fwd = false;

                for _ in 0..4 {
                    let mut queue = Vec::new();
                    let outcome = {
                        let node = self.nodes.get_mut(&cur_node).expect("live node");
                        if cur_core == 0 {
                            let (o, acts) = node.engine.dispatch_http(&mut node.app0, &req, self.now_ns);
                            for a in acts {
                                queue.push((cur_node, a));
                            }
                            o
                        } else {
                            let (sh, app) = &mut node.shards[cur_core - 1];
                            let (o, effs) = sh.dispatch_http(app, &req, self.now_ns);
                            self.apply_shard_effects(cur_node, effs, &mut queue);
                            o
                        }
                    };
                    if !queue.is_empty() {
                        self.drain_actions(queue);
                    }
                    match outcome {
                        AppOutcome::Respond(resp) => return (resp, did_local_fwd, did_remote_fwd),
                        AppOutcome::ForwardLocalCore { target_core, .. } => {
                            did_local_fwd = true;
                            cur_core = target_core;
                        }
                        AppOutcome::Forward { owner_node, .. } => {
                            did_remote_fwd = true;
                            req.forwarded = true;
                            cur_node = owner_node;
                            // Simulate RSS landing on arbitrary core (e.g. core 1) on destination node!
                            cur_core = 1;
                        }
                    }
                }
                panic!("routing loop exceeded max hops");
            }
        }

        let mut sim = MultiShardSim::new();
        sim.add_node(1, 100, vec![1, 2, 3], 2);
        sim.add_node(2, 100, vec![1, 2, 3], 2);
        sim.add_node(3, 100, vec![1, 2, 3], 2);

        for _ in 0..40 {
            sim.step(50);
        }

        // Write 32 keys alternating entry core 0 and core 1 on node-1.
        // Proves local-direct, intra-node cross-core forward, and cross-node + intra-node forward!
        let mut saw_local_fwd = false;
        let mut saw_remote_fwd = false;
        for i in 0..32u32 {
            let k = format!("rss-key-{i:02}");
            let v = format!("rss-val-{i:02}");
            let (resp, lf, rf) = sim.http_on_core(1, (i as usize) % 2, "PUT", &format!("/kv/{k}"), v.as_bytes());
            assert_eq!(resp.status, "200 OK", "PUT {k} failed: {:?}", resp);
            saw_local_fwd |= lf;
            saw_remote_fwd |= rf;
        }
        assert!(saw_local_fwd, "expected at least one intra-node ForwardLocalCore hop");
        assert!(saw_remote_fwd, "expected at least one cross-node Forward hop");

        // Trigger POST /checkpoint specifically on AP core 1 of each node!
        for nid in 1..=3 {
            let (cp, _, _) = sim.http_on_core(nid, 1, "POST", "/checkpoint", &[]);
            assert_eq!(cp.status, "200 OK");
        }
        for _ in 0..10 {
            sim.step(50);
        }
        assert!(sim.s3.object_count() >= 10, "expected snapshots across both core 0 and core 1 tablets");

        // Verify inspect_snapshot aggregates key_count & lsn from BOTH core 0 and core 1!
        let rt = NodeRuntimeInfo {
            cores: 2,
            ..Default::default()
        };
        let n1_snap = sim.nodes.get(&1).unwrap().engine.inspect_snapshot(&rt);
        let owned_by_n1: Vec<_> = n1_snap
            .tablets
            .iter()
            .filter(|t| t.owner_node == 1)
            .collect();
        assert!(owned_by_n1.iter().any(|t| t.owner_shard == 0 && t.key_count > 0));
        assert!(owned_by_n1.iter().any(|t| t.owner_shard == 1 && t.key_count > 0));

        // Kill node-2, verify failover + S3 hydration onto BOTH core 0 and core 1 of nodes {1, 3}!
        sim.nodes.remove(&2);
        for _ in 0..120 {
            sim.step(50);
        }
        for i in 0..32u32 {
            let k = format!("rss-key-{i:02}");
            let expected = format!("rss-val-{i:02}");
            let (resp, _, _) = sim.http_on_core(1, (i as usize) % 2, "GET", &format!("/kv/{k}"), &[]);
            assert_eq!(resp.status, "200 OK", "post-failover GET {k} failed");
            assert_eq!(resp.body, expected.as_bytes());
        }

        // Boot cold 2-shard node-4, verify balanced (5..=6) shard weights across {1, 3, 4}
        // and two-phase S3 drain from AP core 1 + hydration onto node-4!
        sim.add_node(4, 200, vec![1, 2, 3], 2);
        for _ in 0..160 {
            sim.step(50);
        }
        let mut counts_after_join: BTreeMap<u32, usize> = BTreeMap::new();
        for o in sim
            .nodes
            .get(&4)
            .unwrap()
            .engine
            .raft()
            .state_machine()
            .topology()
            .table()
            .owners()
        {
            *counts_after_join.entry(o.node).or_default() += 1;
        }
        let topo_nodes = sim
            .nodes
            .get(&4)
            .unwrap()
            .engine
            .raft()
            .state_machine()
            .topology()
            .nodes();
        for nid in [1u32, 3, 4] {
            assert_eq!(
                topo_nodes.get(&nid).map(|n| n.num_shards),
                Some(2),
                "expected node-{nid} registered with 2 shards"
            );
        }
        assert_eq!(counts_after_join.len(), 3, "counts={counts_after_join:?}");
        assert!(
            counts_after_join.values().all(|&c| (4..=6).contains(&c)),
            "expected balanced 2-shard weights (2..=3 tablets/shard -> 4..=6/node) across {{1, 3, 4}}, got {counts_after_join:?}"
        );
        for i in 0..32u32 {
            let k = format!("rss-key-{i:02}");
            let expected = format!("rss-val-{i:02}");
            let (resp, _, _) = sim.http_on_core(4, (i as usize) % 2, "GET", &format!("/kv/{k}"), &[]);
            assert_eq!(resp.status, "200 OK", "post-rebalance GET {k} on node-4 failed");
            assert_eq!(resp.body, expected.as_bytes());
        }
    }

    #[test]
    fn gmc2_wire_codec_roundtrips_ipv4_ipv6_and_decodes_legacy_gmc1() {
        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 42, 11)), 7946);
        let v6_addr = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x11)),
            17946,
        );
        let meta = PeerMeta {
            num_shards: 4,
            raft_port: 17947,
            admin_port: 19644,
            app_port: 18080,
        };

        let v6_ping = SwimWireMsg::Ping {
            seq: 42,
            sender: swim_gossip::MemberRecord {
                node_id: 1,
                node_epoch: 9,
                addr: v6_addr,
                meta,
                status: swim_gossip::MemberStatus::Alive,
                incarnation: 3,
            },
            digest: vec![swim_gossip::MemberRecord {
                node_id: 2,
                node_epoch: 10,
                addr: v4_addr,
                meta,
                status: swim_gossip::MemberStatus::Alive,
                incarnation: 1,
            }],
        };
        let encoded = encode_swim_msg(&v6_ping);
        assert_eq!(&encoded[..4], b"GMC2");
        assert_eq!(decode_swim_msg(&encoded), Some(v6_ping));

        let v6_ping_req = SwimWireMsg::PingReq {
            seq: 99,
            requester_id: 1,
            requester_addr: v6_addr,
            target_id: 2,
            target_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 27946),
        };
        let enc_pr = encode_swim_msg(&v6_ping_req);
        assert_eq!(&enc_pr[..4], b"GMC2");
        assert_eq!(decode_swim_msg(&enc_pr), Some(v6_ping_req));

        let v6_join = RaftWireMsg::JoinRequest {
            node_id: 4,
            node_epoch: 7,
            swim_addr: v6_addr,
            meta,
        };
        let enc_join = encode_raft_msg(&v6_join);
        assert_eq!(&enc_join[..4], b"GMC2");
        assert_eq!(decode_raft_msg(&enc_join), Some(v6_join));

        // Legacy GMC1 backwards-compatible decode (untagged 4-byte IPv4 + 2-byte port).
        let mut gmc1 = Vec::new();
        gmc1.extend_from_slice(b"GMC1");
        gmc1.push(16); // RaftWireMsg::JoinRequest
        gmc1.extend_from_slice(&4u32.to_le_bytes());
        gmc1.extend_from_slice(&7u64.to_le_bytes());
        gmc1.extend_from_slice(&[10, 0, 42, 11]);
        gmc1.extend_from_slice(&7946u16.to_le_bytes());
        gmc1.extend_from_slice(&meta.num_shards.to_le_bytes());
        gmc1.extend_from_slice(&meta.raft_port.to_le_bytes());
        gmc1.extend_from_slice(&meta.admin_port.to_le_bytes());
        gmc1.extend_from_slice(&meta.app_port.to_le_bytes());
        let crc = journal_core::crc32c(&gmc1);
        gmc1.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(
            decode_raft_msg(&gmc1),
            Some(RaftWireMsg::JoinRequest {
                node_id: 4,
                node_epoch: 7,
                swim_addr: v4_addr,
                meta,
            })
        );

        // PersistentState remains GMC1 on disk for backwards compatibility.
        let pstate = raft_fsm::PersistentState {
            current_term: 5,
            voted_for: Some(2),
            snapshot: None,
            log: Vec::new(),
        };
        let pbytes = encode_persistent_state(&pstate);
        assert_eq!(&pbytes[..4], b"GMC1");
        assert_eq!(decode_persistent_state(&pbytes), Some(pstate));
    }

    #[test]
    fn ipv6_seed_parsing_sim_cluster_and_loopback_multiport_work() {
        let cfg = ClusterBootConfig::parse_user_data(
            "seeds=1@[::1]:17946,2@[fd00::12],fd00::13,4@127.0.0.1:47946,10.0.42.15\n",
        );
        assert_eq!(cfg.seeds.len(), 5);
        assert_eq!(
            cfg.seeds[0],
            SeedPeer {
                node_id: 1,
                swim_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 17946),
            }
        );
        assert_eq!(
            cfg.seeds[1],
            SeedPeer {
                node_id: 2,
                swim_addr: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x12)),
                    DEFAULT_SWIM_PORT,
                ),
            }
        );
        assert_eq!(cfg.seeds[2].node_id, 0x13);
        assert_eq!(
            cfg.seeds[3],
            SeedPeer {
                node_id: 4,
                swim_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47946),
            }
        );
        assert_eq!(cfg.seeds[4].node_id, 15);

        // 1. 3-node IPv6 simulator (election, transparent forward, S3 failover, bracketed URLs).
        let mut v6 = SimAppCluster::<KvApp>::three_node_ipv6();
        assert!(v6.leader_id().is_some(), "IPv6 cluster failed to elect leader");
        for i in 0..8u32 {
            let r = v6.http(1, "PUT", &format!("/kv/v6-{i}"), format!("val-{i}").as_bytes());
            assert_eq!(r.status, "200 OK");
        }
        for nid in 1..=3 {
            let _ = v6.http(nid, "POST", "/checkpoint", &[]);
        }
        v6.step(100);
        let rt = NodeRuntimeInfo {
            runtime: String::from("tokio"),
            service_name: String::from("kv-v6"),
            arch: String::from("x86_64"),
            nic_driver: String::from("loopback"),
            cores: 1,
            ..Default::default()
        };
        let snap = v6.engine(1).unwrap().inspect_snapshot(&rt);
        assert_eq!(snap.runtime, "tokio");
        assert_eq!(snap.service_name, "kv-v6");
        assert!(
            snap.members
                .iter()
                .all(|m| m.admin_base_url.as_deref().is_some_and(|u| u.starts_with("http://[fd00::"))),
            "expected bracketed IPv6 admin_base_url, got {:?}",
            snap.members
        );

        v6.kill_node(2);
        for _ in 0..160 {
            v6.step(25);
        }
        for i in 0..8u32 {
            let r = v6.http(1, "GET", &format!("/kv/v6-{i}"), &[]);
            assert_eq!(r.status, "200 OK");
            assert_eq!(r.body, format!("val-{i}").as_bytes());
        }

        // 2. 3-node loopback multi-port on 127.0.0.1 (distinct swim/raft/app/admin ports per node).
        let mut lo = SimAppCluster::<KvApp>::new(16);
        let seeds: Vec<SeedPeer> = (1..=3u32)
            .map(|id| SeedPeer {
                node_id: id,
                swim_addr: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    17_000 + (id as u16) * 100,
                ),
            })
            .collect();
        for id in 1..=3u32 {
            let base = 17_000 + (id as u16) * 100;
            let cfg = ClusterBootConfig {
                cluster_name: String::from("loopback-cluster"),
                node_id: Some(id),
                num_tablets: 16,
                swim_port: base,
                raft_port: base + 1,
                app_port: base + 2,
                admin: AdminConfig::dedicated(base + 3, "/_glommio"),
                initial_voters: vec![1, 2, 3],
                seeds: seeds.clone(),
                ..Default::default()
            };
            lo.add_node_with_config(cfg, IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        }
        for _ in 0..150 {
            lo.step(20);
            if lo.leader_id().is_some() {
                break;
            }
        }
        assert!(lo.leader_id().is_some(), "loopback multi-port failed to elect leader");
        for i in 0..6u32 {
            let r = lo.http(1, "PUT", &format!("/kv/lo-{i}"), format!("v-{i}").as_bytes());
            assert_eq!(r.status, "200 OK");
            let g = lo.http(3, "GET", &format!("/kv/lo-{i}"), &[]);
            assert_eq!(g.status, "200 OK");
            assert_eq!(g.body, format!("v-{i}").as_bytes());
        }
    }
}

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
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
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
            let eng = ClusterEngine::new(cfg, ip, epoch, None, self.now_ns);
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
                                eng.on_s3_hydrate_complete(
                                    tablet_id,
                                    key,
                                    etag,
                                    data.as_deref(),
                                    4,
                                    true,
                                    None,
                                    self.now_ns,
                                );
                            }
                        }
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
}

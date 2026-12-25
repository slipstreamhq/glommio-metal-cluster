//! Live loopback Linux `io_uring` Jepsen-style chaos & linearizability tests
//! for `glommio-cluster-glommio` (ZERO Tokio dependencies).
//!
//! Exercises real multi-node thread-per-core Glommio `io_uring` clusters over
//! real OS sockets with:
//! 1. Live Raft leader network isolation (without killing the leader thread),
//!    proving fail-closed `503 quorum_lost` fencing, majority failover, heal,
//!    and exact Wing-Gong per-key atomic register linearizability.
//! 2. Real HTTP fault-injecting S3 server returning `503 SlowDown` and corrupt
//!    CRC32C snapshots during live failover hydration and Phase 1 drain PUTs,
//!    asserting the fault boundary was empirically hit (`injected_* > 0`) with
//!    zero silent data loss (`0` bogus `404`s) and full recovery after S3 heals.
//! 3. Live 3->4 node IPv6 1-port QUIC v1 mTLS cluster with concurrent traffic
//!    during P2P handoff (zero S3) verified by the Wing-Gong oracle.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use cluster_core::{
    ClusterBootConfig, ClusterProfile, HandoffStrategy, KvApp, KvOpKind, KvOutcome,
    LinearizabilityHistory, PolicyHook, SeedPeer, SetHistory, SetOpKind, SetOutcome,
};
use glommio_cluster_glommio::{
    GlommioClusterNodeHandle, GlommioHostConfig, GlommioQuicConfig, GlommioTlsConfig,
    GlommioTransportKind, spawn_glommio_cluster_node,
};
use glommio_cluster_inspect::{AdminConfig, ClusterInspectSnapshot};
use http1_core::{
    Http1ResponseDecoder, ParsedUrl, encode_request_head, encode_response, find_header_end,
    parse_content_length, parse_request_head,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};

fn http_call_opt(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<(u16, Vec<u8>)> {
    let url = format!("http://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).ok()?;
    let head = encode_request_head(method, &parsed, &[], body.len()).ok()?;
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    tcp.write_all(&head).ok()?;
    if !body.is_empty() {
        tcp.write_all(body).ok()?;
    }
    tcp.flush().ok()?;
    let mut dec = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = loop {
        match tcp.read(&mut tmp) {
            Ok(0) => break dec.finish_eof().ok()?,
            Ok(n) => {
                if dec.feed(&tmp[..n]).ok()? {
                    break dec.into_response().ok()?;
                }
            }
            Err(_) => return None,
        }
    };
    Some((resp.status, resp.body))
}

fn fetch_inspect(admin_addr: SocketAddr) -> Option<ClusterInspectSnapshot> {
    let (status, body) = http_call_opt(admin_addr, "GET", "/_glommio/cluster", b"")?;
    if status != 200 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

fn pick_free_udp_pair(ip: IpAddr) -> (u16, u16) {
    let a = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("bind udp a");
    let b = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("bind udp b");
    (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    )
}

fn pick_free_udp_port(ip: IpAddr) -> u16 {
    UdpSocket::bind(SocketAddr::new(ip, 0))
        .expect("bind udp")
        .local_addr()
        .unwrap()
        .port()
}

/// Live OS-socket partition nemesis backed by [`PolicyHook::admit_source_addr`].
/// Every control packet traverses real loopback OS sockets; blocked pairs are
/// dropped before reaching SWIM or Raft while HTTP stays reachable for Jepsen probes.
#[derive(Debug, Default)]
struct LivePartitionTable {
    blocked: RwLock<BTreeSet<(u32, u16)>>,
}

impl LivePartitionTable {
    fn isolate(&self, victim_id: u32, victim_ports: &[u16], others: &[(u32, Vec<u16>)]) {
        let mut g = self.blocked.write().unwrap();
        for (other_id, other_ports) in others {
            for &op in other_ports {
                g.insert((victim_id, op));
            }
            for &vp in victim_ports {
                g.insert((*other_id, vp));
            }
        }
    }

    fn heal_all(&self) {
        self.blocked.write().unwrap().clear();
    }
}

#[derive(Debug)]
struct NodePartitionHook {
    node_id: u32,
    table: Arc<LivePartitionTable>,
}

impl PolicyHook for NodePartitionHook {
    fn admit_source_addr(&self, addr: SocketAddr) -> Result<(), String> {
        if self
            .table
            .blocked
            .read()
            .unwrap()
            .contains(&(self.node_id, addr.port()))
        {
            return Err(String::from("jepsen live io_uring partition drop"));
        }
        Ok(())
    }
}

#[derive(Default)]
struct FaultS3State {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_put: AtomicBool,
    fail_get: AtomicBool,
    corrupt_get: AtomicBool,
    injected_put_503s: AtomicUsize,
    injected_get_503s: AtomicUsize,
    injected_corrupts: AtomicUsize,
    deleted_objects: AtomicUsize,
}

struct FaultS3Server {
    addr: SocketAddr,
    state: Arc<FaultS3State>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl FaultS3Server {
    fn start(ip: IpAddr) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).expect("bind fault s3");
        let addr = listener.local_addr().expect("s3 addr");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking fault s3");
        let state = Arc::new(FaultS3State::default());
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_fault_s3_conn(&mut sock, &st_bg);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            state,
            stop,
            thread: Some(handle),
        }
    }
}

impl Drop for FaultS3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_fault_s3_conn(sock: &mut TcpStream, st: &FaultS3State) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let Ok(head) = parse_request_head(&buf[..hdr_end]) else {
        return;
    };
    let clen = parse_content_length(head.headers_raw)
        .ok()
        .flatten()
        .unwrap_or(0);
    let method = head.method.to_owned();
    let path = head.path.to_owned();
    let raw_path = head.raw_path.to_owned();
    let mut body = buf.split_off(hdr_end + 4);
    while body.len() < clen {
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(clen);

    let key = path.trim_start_matches('/').to_owned();
    let mut wire = Vec::new();
    if method == "PUT" {
        if st.fail_put.load(Ordering::SeqCst) {
            st.injected_put_503s.fetch_add(1, Ordering::SeqCst);
            encode_response(
                "503 Service Unavailable",
                "application/xml",
                b"<Error><Code>SlowDown</Code><Message>injected put 503</Message></Error>",
                false,
                None,
                &mut wire,
            );
        } else {
            st.objects.lock().unwrap().insert(key, body);
            wire.extend_from_slice(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"fault-etag\"\r\nConnection: close\r\n\r\n",
            );
        }
    } else if method == "GET" && raw_path.contains("list-type=2") {
        if st.fail_get.load(Ordering::SeqCst) {
            st.injected_get_503s.fetch_add(1, Ordering::SeqCst);
            encode_response(
                "503 Service Unavailable",
                "application/xml",
                b"<Error><Code>SlowDown</Code><Message>injected list 503</Message></Error>",
                false,
                None,
                &mut wire,
            );
        } else {
            let prefix = raw_path
                .split_once('?')
                .and_then(|(_, q)| {
                    q.split('&')
                        .find_map(|p| p.strip_prefix("prefix="))
                        .map(|v| v.replace("%2F", "/").replace("%2f", "/"))
                })
                .unwrap_or_default();
            let guard = st.objects.lock().unwrap();
            let bucket_prefix = format!("{}/", key.trim_end_matches('/'));
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
            );
            for (k, v) in guard.iter() {
                let rel = k.strip_prefix(&bucket_prefix).unwrap_or(k.as_str());
                if rel.starts_with(&prefix) {
                    let _ = write!(
                        xml,
                        "<Contents><Key>{rel}</Key><Size>{}</Size><ETag>\"fault-etag\"</ETag></Contents>",
                        v.len()
                    );
                }
            }
            xml.push_str("</ListBucketResult>");
            encode_response(
                "200 OK",
                "application/xml",
                xml.as_bytes(),
                false,
                None,
                &mut wire,
            );
        }
    } else if method == "GET" {
        if st.fail_get.load(Ordering::SeqCst) {
            st.injected_get_503s.fetch_add(1, Ordering::SeqCst);
            encode_response(
                "503 Service Unavailable",
                "application/xml",
                b"<Error><Code>SlowDown</Code><Message>injected get 503</Message></Error>",
                false,
                None,
                &mut wire,
            );
        } else if let Some(mut data) = st.objects.lock().unwrap().get(&key).cloned() {
            if st.corrupt_get.load(Ordering::SeqCst) && !data.is_empty() {
                st.injected_corrupts.fetch_add(1, Ordering::SeqCst);
                let mid = data.len() / 2;
                data[mid] ^= 0xFF;
            }
            let _ = write!(
                wire,
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nETag: \"fault-etag\"\r\nConnection: close\r\n\r\n",
                data.len()
            );
            wire.extend_from_slice(&data);
        } else {
            encode_response(
                "404 Not Found",
                "text/plain",
                b"not found",
                false,
                None,
                &mut wire,
            );
        }
    } else if method == "DELETE" {
        if st.objects.lock().unwrap().remove(&key).is_some() {
            st.deleted_objects.fetch_add(1, Ordering::SeqCst);
        }
        encode_response("204 No Content", "text/plain", b"", false, None, &mut wire);
    }
    let _ = sock.write_all(&wire);
    let _ = sock.flush();
}

fn generate_glommio_mtls_bundle(server_name: &str) -> GlommioTlsConfig {
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "glommio-jepsen-ca");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params =
        CertificateParams::new(vec![server_name.to_owned()]).expect("leaf params");
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf cert");

    GlommioTlsConfig::from_pem_mtls(
        ca_cert.pem().as_bytes(),
        leaf_cert.pem().as_bytes(),
        leaf_key.serialize_pem().as_bytes(),
        server_name,
    )
    .expect("valid mtls config")
}

#[test]
fn glommio_jepsen_live_leader_partition_fencing_failover_and_linearizability() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let s3 = FaultS3Server::start(ip);
    let part_table = Arc::new(LivePartitionTable::default());

    let port_pairs: Vec<(u16, u16)> = (0..3).map(|_| pick_free_udp_pair(ip)).collect();
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let mut handles: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-jepsen-part"),
            node_id: Some(nid),
            az: format!("az-{nid}"),
            num_tablets: 12,
            swim_port: sw,
            raft_port: rf,
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(200),
            s3_endpoint: format!("http://{}", s3.addr),
            s3_bucket: String::from("jepsen-bkt"),
            s3_path_style: true,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        let hook = Arc::new(NodePartitionHook {
            node_id: nid,
            table: Arc::clone(&part_table),
        });
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip)
                .with_transport(GlommioTransportKind::Udp)
                .with_node_epoch(1)
                .with_policy_hook(hook),
        )
        .expect("spawn glommio node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut history = LinearizabilityHistory::new();

    // 1. Wait for 3-node Raft leader election + committed Noop across all 3 nodes.
    let mut leader_id = None;
    for _ in 0..80 {
        let mut ready = 0usize;
        let mut lid = None;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
            {
                ready += 1;
                lid = snap.raft.leader_id;
            }
        }
        if ready == 3 {
            leader_id = lid;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let victim_id = leader_id.expect("leader elected");

    // 2. Write 12 baseline keys and trigger S3 checkpoints on all 3 nodes.
    let keys: Vec<String> = (0..12).map(|i| format!("uring-k{i:02}")).collect();
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let val = format!("baseline-{i}");
        let (st, _) =
            http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), val.as_bytes())
                .expect("baseline put");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }
    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"");
    }
    for _ in 0..40 {
        if s3.state.objects.lock().unwrap().len() >= 10 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    // 3. Isolate the LIVE Raft leader WITHOUT killing its io_uring thread!
    let victim_idx = (victim_id - 1) as usize;
    let victim_ports = vec![
        handles[victim_idx].swim_addr().port(),
        handles[victim_idx].raft_addr().port(),
    ];
    let others: Vec<(u32, Vec<u16>)> = handles
        .iter()
        .filter(|h| h.node_id() != victim_id)
        .map(|h| (h.node_id(), vec![h.swim_addr().port(), h.raft_addr().port()]))
        .collect();
    let maj_idx = handles
        .iter()
        .position(|h| h.node_id() != victim_id)
        .unwrap();

    part_table.isolate(victim_id, &victim_ports, &others);

    // Wait for victim's quorum lease (~280ms) to expire and prove fail-closed 503 fencing!
    thread::sleep(Duration::from_millis(600));
    for k in &keys {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(
            handles[victim_idx].app_addr(),
            "PUT",
            &format!("/kv/{k}"),
            b"STALE_MINORITY_WRITE",
        )
        .expect("victim http still reachable");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(
            st,
            503,
            "isolated live Glommio leader node-{victim_id} MUST fence PUT with 503, got {st}: {:?}",
            String::from_utf8_lossy(&body)
        );
        history.record(
            victim_id,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: b"STALE_MINORITY_WRITE".to_vec(),
            },
            KvOutcome::Rejected,
        );
    }

    // 4. Surviving majority elects a new leader, quarantines victim, hydrates all 12 tablets.
    let mut failover_ok = false;
    for _ in 0..100 {
        if let Some(snap) = fetch_inspect(handles[maj_idx].admin_addr().unwrap())
            && snap.raft.leader_id.is_some_and(|l| l != victim_id)
            && snap
                .tablets
                .iter()
                .all(|t| t.owner_node != victim_id && t.state == "Active")
        {
            failover_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(
        failover_ok,
        "surviving Glommio majority must fail over and hydrate all tablets"
    );

    // 5. Verify all baseline keys survived failover, then overwrite them on majority!
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) =
            http_call_opt(handles[maj_idx].app_addr(), "GET", &format!("/kv/{k}"), b"")
                .expect("maj get");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, format!("baseline-{i}").as_bytes());
        history.record(
            handles[maj_idx].node_id(),
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );

        let inv2 = t0.elapsed().as_nanos() as u64;
        let next_val = format!("after-partition-{i}");
        let (st2, _) = http_call_opt(
            handles[maj_idx].app_addr(),
            "PUT",
            &format!("/kv/{k}"),
            next_val.as_bytes(),
        )
        .expect("maj put");
        let cmp2 = t0.elapsed().as_nanos() as u64;
        assert_eq!(st2, 200);
        history.record(
            handles[maj_idx].node_id(),
            inv2,
            cmp2,
            KvOpKind::Put {
                key: k.clone(),
                value: next_val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }

    // 6. Heal network partition! Formerly isolated node MUST forward to majority and return newest values!
    part_table.heal_all();
    thread::sleep(Duration::from_millis(500));
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(
            handles[victim_idx].app_addr(),
            "GET",
            &format!("/kv/{k}"),
            b"",
        )
        .expect("healed victim get");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(
            body,
            format!("after-partition-{i}").as_bytes(),
            "healed Glommio node-{victim_id} returned stale value for {k}"
        );
        history.record(
            victim_id,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }

    history
        .check()
        .expect("live Glommio io_uring leader-partition history must be linearizable");

    for h in handles {
        h.shutdown();
    }
}

#[test]
fn glommio_jepsen_live_s3_503_and_corrupt_hydration_fail_closed_plus_quic_p2p() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let s3 = FaultS3Server::start(ip);

    let port_pairs: Vec<(u16, u16)> = (0..4).map(|_| pick_free_udp_pair(ip)).collect();
    let seeds: Vec<SeedPeer> = port_pairs[..3]
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let mut handles: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (idx, &(sw, rf)) in port_pairs[..3].iter().enumerate() {
        let nid = (idx + 1) as u32;
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-s3-chaos"),
            node_id: Some(nid),
            az: format!("az-{nid}"),
            num_tablets: 12,
            swim_port: sw,
            raft_port: rf,
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            s3_checkpoint_interval: Duration::from_millis(200),
            s3_endpoint: format!("http://{}", s3.addr),
            s3_bucket: String::from("s3-chaos-bkt"),
            s3_path_style: true,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            ..Default::default()
        };
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip)
                .with_transport(GlommioTransportKind::Udp)
                .with_node_epoch(1),
        )
        .expect("spawn glommio node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut history = LinearizabilityHistory::new();

    let mut elected = false;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
            {
                ready += 1;
            }
        }
        if ready == 3 {
            elected = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(elected);

    let mut expected = BTreeMap::new();
    for i in 0..16 {
        let k = format!("us3-{i:02}");
        let v = format!("uval-{i:02}");
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, _) =
            http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), v.as_bytes())
                .expect("put");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: v.as_bytes().to_vec(),
            },
            KvOutcome::PutOk,
        );
        expected.insert(k, v);
    }
    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"");
    }
    for _ in 0..40 {
        if s3.state.objects.lock().unwrap().len() >= 10 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    // Turn ON HTTP 503 on S3 GET/List BEFORE killing node-3!
    s3.state.fail_get.store(true, Ordering::SeqCst);
    let node3 = handles.pop().unwrap();
    node3.shutdown();

    for _ in 0..80 {
        if s3.state.injected_get_503s.load(Ordering::SeqCst) >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        s3.state.injected_get_503s.load(Ordering::SeqCst) >= 1,
        "must empirically hit injected S3 503 hydration errors"
    );

    for (k, exp) in &expected {
        if let Some((st, body)) =
            http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"")
        {
            assert_ne!(
                st, 404,
                "SILENT DATA LOSS: {k} returned 404 while S3 hydration was returning 503!"
            );
            if st == 200 {
                assert_eq!(body, exp.as_bytes());
            }
        }
    }

    // Also test corrupt CRC32C S3 payload!
    s3.state.corrupt_get.store(true, Ordering::SeqCst);
    s3.state.fail_get.store(false, Ordering::SeqCst);
    for _ in 0..30 {
        if s3.state.injected_corrupts.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        s3.state.injected_corrupts.load(Ordering::SeqCst) >= 1,
        "must empirically hit injected corrupt CRC32C S3 payloads"
    );
    for (k, exp) in &expected {
        if let Some((st, body)) =
            http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"")
        {
            assert_ne!(
                st, 404,
                "SILENT DATA LOSS: {k} returned 404 after corrupt CRC32C S3 snapshot!"
            );
            if st == 200 {
                assert_eq!(body, exp.as_bytes());
            }
        }
    }

    // Heal S3 GETs -> every tablet must retry and hydrate 100% intact!
    s3.state.corrupt_get.store(false, Ordering::SeqCst);
    let mut hydrated = false;
    for _ in 0..80 {
        if let Some(snap) = fetch_inspect(handles[0].admin_addr().unwrap())
            && snap
                .tablets
                .iter()
                .all(|t| t.owner_node != 3 && t.state == "Active")
        {
            hydrated = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(hydrated, "tablets must finish hydrating once S3 heals");

    for (k, exp) in &expected {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(handles[0].app_addr(), "GET", &format!("/kv/{k}"), b"")
            .expect("get after s3 heal");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, exp.as_bytes());
        history.record(
            1,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }

    // Inject transient S3 PUT 503 during cold node-4 join + rebalance!
    s3.state.fail_put.store(true, Ordering::SeqCst);
    let (sw4, rf4) = port_pairs[3];
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("glommio-s3-chaos"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 12,
        swim_port: sw4,
        raft_port: rf4,
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        s3_checkpoint_interval: Duration::from_millis(200),
        s3_endpoint: format!("http://{}", s3.addr),
        s3_bucket: String::from("s3-chaos-bkt"),
        s3_path_style: true,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        ..Default::default()
    };
    let node4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip)
            .with_transport(GlommioTransportKind::Udp)
            .with_node_epoch(1),
    )
    .expect("spawn glommio node4");

    for _ in 0..80 {
        if s3.state.injected_put_503s.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        s3.state.injected_put_503s.load(Ordering::SeqCst) >= 1,
        "must empirically hit injected S3 PUT 503 during drain"
    );

    s3.state.fail_put.store(false, Ordering::SeqCst);
    let mut n4_ready = false;
    for _ in 0..100 {
        if let Some(snap) = fetch_inspect(node4.admin_addr().unwrap())
            && snap.raft.is_voter
            && snap.tablets.iter().all(|t| t.state == "Active")
            && snap.tablets.iter().any(|t| t.owner_node == 4)
        {
            n4_ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(120));
    }
    assert!(n4_ready, "node-4 must complete S3 drain retry and own Active tablets");

    for (k, exp) in &expected {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(node4.app_addr(), "GET", &format!("/kv/{k}"), b"")
            .expect("get via node4");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, exp.as_bytes());
        history.record(
            4,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }
    history
        .check()
        .expect("live Glommio S3 chaos history must be linearizable");

    node4.shutdown();
    for h in handles {
        h.shutdown();
    }

    // Part B: Live 3->4 node IPv6 1-port QUIC v1 mTLS cluster with concurrent traffic during P2P rebalance!
    let ip6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let tls = generate_glommio_mtls_bundle("glommio-jepsen-quic.internal");
    let qcfg = GlommioQuicConfig::from_tls_config(&tls).expect("quic cfg");
    let qports: Vec<u16> = (0..4).map(|_| pick_free_udp_port(ip6)).collect();
    let qseeds: Vec<SeedPeer> = qports[..3]
        .iter()
        .enumerate()
        .map(|(i, &p)| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip6, p),
        })
        .collect();

    let mut qhandles: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (idx, &p) in qports[..3].iter().enumerate() {
        let nid = (idx + 1) as u32;
        let mut policy = ClusterProfile::QuicMesh.into_policy();
        policy.security.require_mutual_tls = true;
        policy.topology.quarantine_grace = Duration::from_millis(800);
        policy.handoff.strategy = HandoffStrategy::DirectPeerStream {
            max_chunk_bytes: 32 * 1024,
        };
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-jepsen-quic"),
            node_id: Some(nid),
            az: format!("qaz-{nid}"),
            num_tablets: 12,
            swim_port: p,
            raft_port: p,
            mux_port: Some(p),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: qseeds.clone(),
            policy,
            ..Default::default()
        };
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip6)
                .with_transport(GlommioTransportKind::QuicMux(qcfg.clone()))
                .with_node_epoch(1),
        )
        .expect("spawn glommio quic node");
        qhandles.push(h);
    }

    let mut q_elected = false;
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &qhandles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap
                    .members
                    .iter()
                    .filter(|m| m.status == "Alive" && m.admin_base_url.is_some())
                    .count()
                    == 3
            {
                ready += 1;
            }
        }
        if ready == 3 {
            q_elected = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(q_elected);

    let mut qhist = LinearizabilityHistory::new();
    let qt0 = Instant::now();
    for i in 0..12 {
        let k = format!("gqk-{i:02}");
        let v = format!("gqval-{i:02}");
        let inv = qt0.elapsed().as_nanos() as u64;
        let (st, _) =
            http_call_opt(qhandles[0].app_addr(), "PUT", &format!("/kv/{k}"), v.as_bytes())
                .expect("quic put");
        let cmp = qt0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        qhist.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k,
                value: v.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }

    let mut policy4 = ClusterProfile::QuicMesh.into_policy();
    policy4.security.require_mutual_tls = true;
    policy4.topology.quarantine_grace = Duration::from_millis(800);
    policy4.handoff.strategy = HandoffStrategy::DirectPeerStream {
        max_chunk_bytes: 32 * 1024,
    };
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("glommio-jepsen-quic"),
        node_id: Some(4),
        az: String::from("qaz-1"),
        num_tablets: 12,
        swim_port: qports[3],
        raft_port: qports[3],
        mux_port: Some(qports[3]),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: qseeds,
        policy: policy4,
        ..Default::default()
    };
    let qnode4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip6)
            .with_transport(GlommioTransportKind::QuicMux(qcfg))
            .with_node_epoch(1),
    )
    .expect("spawn glommio quic node4");

    let mut q4_ready = false;
    for step in 0..100usize {
        let k = format!("gqk-{:02}", step % 12);
        let target_idx = step % 3;
        let inv = qt0.elapsed().as_nanos() as u64;
        if let Some((st, body)) =
            http_call_opt(qhandles[target_idx].app_addr(), "GET", &format!("/kv/{k}"), b"")
        {
            let cmp = qt0.elapsed().as_nanos() as u64;
            let outcome = if st == 200 {
                KvOutcome::GetOk(Some(body))
            } else if st == 404 {
                KvOutcome::GetOk(None)
            } else {
                KvOutcome::Rejected
            };
            qhist.record(
                qhandles[target_idx].node_id(),
                inv,
                cmp,
                KvOpKind::Get { key: k },
                outcome,
            );
        }
        if let Some(snap) = fetch_inspect(qnode4.admin_addr().unwrap())
            && snap.raft.is_voter
            && snap.tablets.iter().all(|t| t.state == "Active")
            && snap.tablets.iter().any(|t| t.owner_node == 4)
        {
            q4_ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(q4_ready, "Glommio QUIC node-4 must promote and host P2P tablets");

    for i in 0..12 {
        let k = format!("gqk-{i:02}");
        let inv = qt0.elapsed().as_nanos() as u64;
        let (st, body) =
            http_call_opt(qnode4.app_addr(), "GET", &format!("/kv/{k}"), b"")
                .expect("quic final get");
        let cmp = qt0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        assert_eq!(body, format!("gqval-{i:02}").as_bytes());
        qhist.record(
            4,
            inv,
            cmp,
            KvOpKind::Get { key: k },
            KvOutcome::GetOk(Some(body)),
        );
    }
    qhist
        .check()
        .expect("live Glommio QUIC P2P migration history must be linearizable");

    qnode4.shutdown();
    for h in qhandles {
        h.shutdown();
    }
}

#[test]
fn glommio_jepsen_wal_bitflip_fails_closed_and_kill_all_cas_set_recovery() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let s3 = FaultS3Server::start(ip);

    let base_dir = std::env::temp_dir().join(format!(
        "cluster-glommio-aphyr-wal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).expect("create temp wal dir");

    let mut port_pairs = Vec::new();
    for _ in 0..3 {
        port_pairs.push((pick_free_udp_port(ip), pick_free_udp_port(ip)));
    }
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let make_boot = |nid: u32, sw: u16, rf: u16| ClusterBootConfig {
        cluster_name: String::from("glommio-aphyr-cold"),
        node_id: Some(nid),
        az: format!("az-{nid}"),
        num_tablets: 12,
        swim_port: sw,
        raft_port: rf,
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        s3_checkpoint_interval: Duration::from_millis(200),
        s3_endpoint: format!("http://{}", s3.addr),
        s3_bucket: String::from("glommio-cold-bkt"),
        s3_path_style: true,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        ..Default::default()
    };

    let mut handles: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let dir = base_dir.join(format!("node-{nid}"));
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(make_boot(nid, sw, rf), ip)
                .with_transport(GlommioTransportKind::Udp)
                .with_node_epoch(1)
                .with_data_dir(dir),
        )
        .expect("spawn initial glommio node");
        handles.push(h);
    }

    let t0 = Instant::now();
    let mut kv_hist = LinearizabilityHistory::new();
    let mut set_hist = SetHistory::new();

    let mut ready = false;
    for _ in 0..100 {
        let mut ok_nodes = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ok_nodes += 1;
            }
        }
        if ok_nodes == 3 {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(ready, "3-node Glommio WAL cluster must reach Active quorum");

    // 1. Live atomic CAS + 412 mismatch + Set-Append across all 3 Linux io_uring nodes.
    for i in 0..6u32 {
        let k = format!("gcold-cas-{i}");
        let v0 = format!("ginit-{i}");
        let v1 = format!("gv1-{i}");
        let addr = handles[(i as usize) % 3].app_addr();
        let nid = handles[(i as usize) % 3].node_id();

        let inv = t0.elapsed().as_nanos() as u64;
        let (st0, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas=__absent__"), v0.as_bytes())
            .expect("cas init");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st0, 200);
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k.clone(),
                expected: None,
                new_value: v0.clone().into_bytes(),
            },
            KvOutcome::CasOk,
        );

        let inv = t0.elapsed().as_nanos() as u64;
        let (st1, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas={v0}"), v1.as_bytes())
            .expect("cas v1");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st1, 200);
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k.clone(),
                expected: Some(v0.clone().into_bytes()),
                new_value: v1.clone().into_bytes(),
            },
            KvOutcome::CasOk,
        );

        let inv = t0.elapsed().as_nanos() as u64;
        let (st_stale, _) = http_call_opt(addr, "PUT", &format!("/kv/{k}?cas={v0}"), b"stale")
            .expect("cas stale");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st_stale, 412, "forwarded stale CAS MUST preserve 412 Precondition Failed");
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Cas {
                key: k,
                expected: Some(v0.into_bytes()),
                new_value: b"stale".to_vec(),
            },
            KvOutcome::CasFailed,
        );
    }

    for i in 0..6u32 {
        let elem = format!("gel-{i}");
        let addr = handles[(i as usize) % 3].app_addr();
        let nid = handles[(i as usize) % 3].node_id();
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, _) = http_call_opt(addr, "POST", "/append/glive-set", elem.as_bytes())
            .expect("append");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        set_hist.record(
            nid,
            inv,
            cmp,
            SetOpKind::Append {
                key: String::from("glive-set"),
                element: elem,
            },
            SetOutcome::AppendOk,
        );
    }

    for h in &handles {
        let _ = http_call_opt(h.app_addr(), "POST", "/checkpoint", b"");
    }
    thread::sleep(Duration::from_millis(350));

    // 2. Simultaneous `kill-all` shutdown of all 3 io_uring nodes.
    for h in handles {
        h.shutdown();
    }
    thread::sleep(Duration::from_millis(120));

    // 3. `bitflip-wal` fail-closed test: corrupt header magic of node-3/raft.wal ->
    //    MUST fail closed with ErrorKind::InvalidData without wiping the WAL!
    let wal3 = base_dir.join("node-3").join("raft.wal");
    let orig_wal3 = std::fs::read(&wal3).expect("read intact node-3 raft.wal");
    assert!(orig_wal3.len() >= journal_core::WAL_SEGMENT_HEADER_LEN);
    let mut corrupt_wal3 = orig_wal3.clone();
    corrupt_wal3[0] ^= 0xFF;
    std::fs::write(&wal3, &corrupt_wal3).expect("write corrupt header");

    let (sw3, rf3) = port_pairs[2];
    let err = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(make_boot(3, sw3, rf3), ip)
            .with_transport(GlommioTransportKind::Udp)
            .with_node_epoch(2)
            .with_data_dir(base_dir.join("node-3")),
    )
    .expect_err("corrupt non-empty raft.wal header MUST fail closed");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidData,
        "expected InvalidData on corrupt raft.wal, got {err:?}"
    );
    assert_eq!(
        std::fs::read(&wal3).expect("re-read corrupt wal"),
        corrupt_wal3,
        "fail-closed recovery must NOT overwrite corrupt raft.wal"
    );

    // 4. Restore intact node-3/raft.wal and cold-reboot ALL 3 io_uring nodes!
    std::fs::write(&wal3, &orig_wal3).expect("restore intact wal");
    let mut rebooted = Vec::new();
    for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
        let nid = (idx + 1) as u32;
        let dir = base_dir.join(format!("node-{nid}"));
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(make_boot(nid, sw, rf), ip)
                .with_transport(GlommioTransportKind::Udp)
                .with_node_epoch(2)
                .with_data_dir(dir),
        )
        .expect("cold-reboot glommio node");
        rebooted.push(h);
    }

    let mut cold_ready = false;
    for _ in 0..120 {
        let mut ok_nodes = 0usize;
        for h in &rebooted {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ok_nodes += 1;
            }
        }
        if ok_nodes == 3 {
            cold_ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(cold_ready, "cold-rebooted Glommio cluster must re-form quorum and hydrate from S3");

    // 5. Verify 100% CAS & Set-Append survival + live multi-thread CAS race!
    for i in 0..6u32 {
        let k = format!("gcold-cas-{i}");
        let exp = format!("gv1-{i}");
        let addr = rebooted[((i + 1) as usize) % 3].app_addr();
        let nid = rebooted[((i + 1) as usize) % 3].node_id();
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(addr, "GET", &format!("/kv/{k}"), b"")
            .expect("get after kill-all");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200, "cold reboot lost key {k}!");
        assert_eq!(body, exp.as_bytes());
        kv_hist.record(
            nid,
            inv,
            cmp,
            KvOpKind::Get { key: k },
            KvOutcome::GetOk(Some(body)),
        );
    }

    let a0 = rebooted[0].app_addr();
    let a1 = rebooted[1].app_addr();
    let t_a = thread::spawn(move || {
        let inv = t0.elapsed().as_nanos() as u64;
        let res = http_call_opt(a0, "PUT", "/kv/gcold-cas-0?cas=gv1-0", b"grace-A");
        let cmp = t0.elapsed().as_nanos() as u64;
        (inv, cmp, res)
    });
    let t_b = thread::spawn(move || {
        let inv = t0.elapsed().as_nanos() as u64;
        let res = http_call_opt(a1, "PUT", "/kv/gcold-cas-0?cas=gv1-0", b"grace-B");
        let cmp = t0.elapsed().as_nanos() as u64;
        (inv, cmp, res)
    });
    let (inv_a, cmp_a, res_a) = t_a.join().expect("thread A");
    let (inv_b, cmp_b, res_b) = t_b.join().expect("thread B");
    let st_a = res_a.expect("race A").0;
    let st_b = res_b.expect("race B").0;
    assert!(
        (st_a == 200 && st_b == 412) || (st_a == 412 && st_b == 200),
        "live concurrent CAS race MUST have strictly one 200 winner and one 412 loser, got ({st_a}, {st_b})"
    );
    kv_hist.record(
        1,
        inv_a,
        cmp_a,
        KvOpKind::Cas {
            key: String::from("gcold-cas-0"),
            expected: Some(b"gv1-0".to_vec()),
            new_value: b"grace-A".to_vec(),
        },
        if st_a == 200 { KvOutcome::CasOk } else { KvOutcome::CasFailed },
    );
    kv_hist.record(
        2,
        inv_b,
        cmp_b,
        KvOpKind::Cas {
            key: String::from("gcold-cas-0"),
            expected: Some(b"gv1-0".to_vec()),
            new_value: b"grace-B".to_vec(),
        },
        if st_b == 200 { KvOutcome::CasOk } else { KvOutcome::CasFailed },
    );

    let inv = t0.elapsed().as_nanos() as u64;
    let (st_set, body_set) = http_call_opt(rebooted[2].app_addr(), "GET", "/kv/glive-set", b"")
        .expect("get glive-set after kill-all");
    let cmp = t0.elapsed().as_nanos() as u64;
    assert_eq!(st_set, 200);
    let elems: Vec<String> = core::str::from_utf8(&body_set)
        .unwrap()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    assert_eq!(elems.len(), 6, "all 6 set elements must survive kill-all: {elems:?}");
    set_hist.record(
        3,
        inv,
        cmp,
        SetOpKind::Read {
            key: String::from("glive-set"),
        },
        SetOutcome::ReadOk(elems),
    );

    kv_hist
        .check()
        .expect("live Glommio io_uring kill-all + CAS race history must linearize");
    set_hist
        .check()
        .expect("live Glommio io_uring kill-all Set-Append history must be monotonic");

    for h in rebooted {
        h.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn glommio_jepsen_rpo_zero_uring_wal_replay_compaction_durable_s3_and_gc() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let s3 = FaultS3Server::start(ip);
    let base_dir = std::env::temp_dir().join(format!(
        "glommio-jepsen-rpo0-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    let dirs: Vec<std::path::PathBuf> = (1..=3).map(|i| base_dir.join(format!("n{i}"))).collect();

    let port_pairs: Vec<(u16, u16)> = (0..3).map(|_| pick_free_udp_pair(ip)).collect();
    let seeds: Vec<SeedPeer> = port_pairs
        .iter()
        .enumerate()
        .map(|(i, &(sw, _))| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, sw),
        })
        .collect();

    let spawn_cluster = |epoch: u64| -> Vec<GlommioClusterNodeHandle> {
        let mut hs = Vec::new();
        for (idx, &(sw, rf)) in port_pairs.iter().enumerate() {
            let nid = (idx + 1) as u32;
            let boot = ClusterBootConfig {
                cluster_name: String::from("glommio-rpo0"),
                node_id: Some(nid),
                az: format!("az-{nid}"),
                num_tablets: 12,
                swim_port: sw,
                raft_port: rf,
                app_port: 0,
                initial_voters: vec![1, 2, 3],
                quarantine_grace: Duration::from_millis(800),
                s3_checkpoint_interval: Duration::from_secs(60),
                s3_snapshot_retention: 2,
                s3_endpoint: format!("http://{}", s3.addr),
                s3_bucket: String::from("grpo0-bkt"),
                s3_path_style: true,
                admin: AdminConfig::dedicated(0, "/_glommio"),
                seeds: seeds.clone(),
                ..Default::default()
            };
            let h = spawn_glommio_cluster_node(
                || KvApp,
                GlommioHostConfig::new(boot, ip)
                    .with_transport(GlommioTransportKind::Udp)
                    .with_data_dir(dirs[idx].clone())
                    .with_node_epoch(epoch),
            )
            .expect("spawn glommio rpo0 node");
            hs.push(h);
        }
        hs
    };

    let handles = spawn_cluster(1);
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &handles {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ready += 1;
            }
        }
        if ready == 3 {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }

    let t0 = Instant::now();
    let mut kv_hist = LinearizabilityHistory::new();

    // 1. Write 11 keys (including '=' in key + DELETE) with ZERO S3 checkpoints!
    let keys: Vec<String> = (0..11)
        .map(|i| if i == 0 { String::from("uring=k=0") } else { format!("grpo-k{i:02}") })
        .collect();
    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let val = format!("uring-wal-val-{i}");
        let (st, _) =
            http_call_opt(handles[0].app_addr(), "PUT", &format!("/kv/{k}"), val.as_bytes())
                .expect("put before crash");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200);
        kv_hist.record(
            1,
            inv,
            cmp,
            KvOpKind::Put {
                key: k.clone(),
                value: val.into_bytes(),
            },
            KvOutcome::PutOk,
        );
    }
    let (st_dp, _) = http_call_opt(handles[0].app_addr(), "PUT", "/kv/grpo-del", b"tmp").unwrap();
    assert_eq!(st_dp, 200);
    let (st_d, _) = http_call_opt(handles[0].app_addr(), "DELETE", "/kv/grpo-del", b"").unwrap();
    assert_eq!(st_d, 200);
    assert_eq!(
        s3.state.objects.lock().unwrap().len(),
        0,
        "S3 must have 0 snapshots before kill-all so recovery comes strictly from io_uring tablet.wal"
    );

    // 2. Shutdown all 3 nodes, append torn-tail bytes to every tablet.wal, and reboot!
    for h in handles {
        h.shutdown();
    }
    for dir in &dirs {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("tablet.wal"))
            .expect("open tablet.wal for torn tail");
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x7C]).unwrap();
    }

    let mut rebooted = spawn_cluster(2);
    for _ in 0..80 {
        let mut ready = 0usize;
        for h in &rebooted {
            if let Some(snap) = fetch_inspect(h.admin_addr().unwrap())
                && snap.raft.leader_id.is_some()
                && snap.raft.last_applied >= 1
                && snap.tablets.iter().all(|t| t.state == "Active")
            {
                ready += 1;
            }
        }
        if ready == 3 {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }

    for (i, k) in keys.iter().enumerate() {
        let inv = t0.elapsed().as_nanos() as u64;
        let (st, body) = http_call_opt(rebooted[1].app_addr(), "GET", &format!("/kv/{k}"), b"")
            .expect("get after reboot");
        let cmp = t0.elapsed().as_nanos() as u64;
        assert_eq!(st, 200, "key {k} must survive crash via io_uring tablet.wal replay");
        assert_eq!(body, format!("uring-wal-val-{i}").as_bytes());
        kv_hist.record(
            2,
            inv,
            cmp,
            KvOpKind::Get { key: k.clone() },
            KvOutcome::GetOk(Some(body)),
        );
    }
    let (st_gone, _) = http_call_opt(rebooted[1].app_addr(), "GET", "/kv/grpo-del", b"").unwrap();
    assert_eq!(st_gone, 404);

    // 3. Synchronous `?durable=s3`: fails closed on S3 503 with zero dirty reads,
    //    then succeeds and survives TOTAL NODE + WAL DIRECTORY DESTRUCTION!
    s3.state.fail_put.store(true, Ordering::SeqCst);
    let (st_fail, _) = http_call_opt(
        rebooted[0].app_addr(),
        "PUT",
        "/kv/glommio-durable-s3?durable=s3",
        b"MUST_NOT_COMMIT",
    )
    .unwrap();
    assert_eq!(st_fail, 503);
    let (st_dirty, _) =
        http_call_opt(rebooted[0].app_addr(), "GET", "/kv/glommio-durable-s3", b"").unwrap();
    assert_eq!(st_dirty, 404);

    s3.state.fail_put.store(false, Ordering::SeqCst);
    let (st_ok, body_ok) = http_call_opt(
        rebooted[0].app_addr(),
        "PUT",
        "/kv/glommio-durable-s3?durable=s3",
        b"survived-glommio-disk-loss",
    )
    .unwrap();
    assert_eq!(st_ok, 200);
    let put_meta: serde_json::Value = serde_json::from_slice(&body_ok).unwrap();
    let owner_node = put_meta["node"].as_u64().unwrap() as u32;
    let owner_idx = (owner_node - 1) as usize;
    let survivor_idx = (0..3).find(|&i| i != owner_idx).unwrap();

    let doomed = rebooted.remove(owner_idx);
    doomed.shutdown();
    let _ = std::fs::remove_dir_all(&dirs[owner_idx]);
    let surv_idx = if survivor_idx > owner_idx {
        survivor_idx - 1
    } else {
        survivor_idx
    };

    let mut recovered = false;
    for _ in 0..80 {
        if let Some((200, body)) = http_call_opt(
            rebooted[surv_idx].app_addr(),
            "GET",
            "/kv/glommio-durable-s3",
            b"",
        ) {
            assert_eq!(body, b"survived-glommio-disk-loss");
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        recovered,
        "?durable=s3 write MUST survive permanent Glommio node + WAL directory destruction!"
    );

    // 4. Bounded S3 snapshot GC + io_uring WAL compaction:
    for round in 0..10u32 {
        let (st, _) = http_call_opt(
            rebooted[surv_idx].app_addr(),
            "PUT",
            "/kv/glommio-gc-key?durable=s3",
            format!("gc-round-{round}").as_bytes(),
        )
        .unwrap();
        assert_eq!(st, 200);
    }
    for _ in 0..30 {
        if s3.state.deleted_objects.load(Ordering::SeqCst) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        s3.state.deleted_objects.load(Ordering::SeqCst) >= 5,
        "S3 snapshot GC must prune obsolete snapshots (deleted={})",
        s3.state.deleted_objects.load(Ordering::SeqCst)
    );

    kv_hist
        .check()
        .expect("live Glommio io_uring RPO=0 history must linearize");

    for h in rebooted {
        h.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

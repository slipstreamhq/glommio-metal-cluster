use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::{Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use cluster_core::{ClusterBootConfig, ClusterProfile, KvApp, SeedPeer};
use glommio_cluster_glommio::{
    GlommioClusterNodeHandle, GlommioHostConfig, GlommioQuicConfig, GlommioTlsConfig,
    GlommioTransportKind, spawn_glommio_cluster_node,
};
use glommio_cluster_inspect::{AdminConfig, ClusterInspectSnapshot};
use glommio_metal_ticker_app::{TOP_TEN_SYMBOLS, TickerApp};
use http1_core::{
    Http1ResponseDecoder, ParsedUrl, encode_request_head, find_header_end, parse_content_length,
    parse_request_head,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_wal_dir(tag: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("glommio-cluster-glommio-{tag}-{pid}-{seq}"))
}

fn pick_free_udp_port(ip: IpAddr) -> u16 {
    UdpSocket::bind(SocketAddr::new(ip, 0))
        .expect("bind ephemeral udp")
        .local_addr()
        .expect("local_addr")
        .port()
}

type MockBucket = Arc<Mutex<BTreeMap<String, (String, Vec<u8>)>>>;

struct MockS3Server {
    endpoint: String,
    objects: MockBucket,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockS3Server {
    fn start(ip: IpAddr) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).expect("bind mock s3");
        let addr = listener.local_addr().expect("mock s3 addr");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking mock s3");
        let objects: MockBucket = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let objs_bg = Arc::clone(&objects);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut ver = 0u64;
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_mock_s3_conn(&mut sock, &objs_bg, &mut ver);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            endpoint: format!("http://{addr}"),
            objects,
            stop,
            thread: Some(handle),
        }
    }

    fn object_count(&self) -> usize {
        self.objects.lock().unwrap().len()
    }
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(s, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle_mock_s3_conn(sock: &mut TcpStream, store: &MockBucket, ver: &mut u64) {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
        }
    };
    let Ok(head) = parse_request_head(&raw[..hdr_end]) else {
        return;
    };
    let cl = parse_content_length(head.headers_raw)
        .ok()
        .flatten()
        .unwrap_or(0);
    let method = head.method.to_owned();
    let path = head.path.to_owned();
    let raw_path = head.raw_path.to_owned();
    let if_none_match_star = head.headers_raw.lines().any(|ln| {
        ln.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("if-none-match") && v.trim() == "*"
        })
    });
    let mut body = raw.split_off(hdr_end + 4);
    while body.len() < cl {
        match sock.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(cl);

    let trimmed = path.trim_start_matches('/');
    let (bucket, key_opt) = match trimmed.split_once('/') {
        Some((b, k)) => (b, Some(percent_decode(k))),
        None => (trimmed, None),
    };

    let (status, ct, etag, resp_body) = match (method.as_str(), key_opt) {
        ("PUT", Some(key)) if !key.is_empty() => {
            let full_key = format!("{bucket}/{key}");
            let mut guard = store.lock().unwrap();
            if if_none_match_star && guard.contains_key(&full_key) {
                (
                    "412 Precondition Failed",
                    "application/xml",
                    None,
                    b"<Error><Code>PreconditionFailed</Code><Message>object exists</Message></Error>"
                        .to_vec(),
                )
            } else {
                *ver += 1;
                let et = format!("etag-{ver}");
                guard.insert(full_key, (et.clone(), body));
                ("200 OK", "application/xml", Some(et), Vec::new())
            }
        }
        ("DELETE", Some(key)) if !key.is_empty() => {
            let full_key = format!("{bucket}/{key}");
            store.lock().unwrap().remove(&full_key);
            ("204 No Content", "application/xml", None, Vec::new())
        }
        ("GET", Some(key)) if !key.is_empty() => {
            let full_key = format!("{bucket}/{key}");
            match store.lock().unwrap().get(&full_key).cloned() {
                Some((et, data)) => ("200 OK", "application/octet-stream", Some(et), data),
                None => (
                    "404 Not Found",
                    "application/xml",
                    None,
                    b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                ),
            }
        }
        ("GET", _) => {
            let prefix = raw_path
                .split_once('?')
                .and_then(|(_, qs)| {
                    qs.split('&')
                        .find_map(|p| p.strip_prefix("prefix="))
                        .map(percent_decode)
                })
                .unwrap_or_default();
            let full_prefix = format!("{bucket}/{prefix}");
            let bucket_slash = format!("{bucket}/");
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
            );
            let map = store.lock().unwrap();
            for (k, (et, data)) in map.iter() {
                if k.starts_with(&full_prefix)
                    && let Some(rel) = k.strip_prefix(&bucket_slash)
                {
                    let _ = write!(
                        xml,
                        "<Contents><Key>{rel}</Key><Size>{}</Size><ETag>\"{et}\"</ETag></Contents>",
                        data.len()
                    );
                }
            }
            xml.push_str("</ListBucketResult>");
            ("200 OK", "application/xml", None, xml.into_bytes())
        }
        _ => ("405 Method Not Allowed", "text/plain", None, Vec::new()),
    };

    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_body.len()
    );
    if let Some(et) = etag {
        let _ = write!(out, "ETag: \"{et}\"\r\n");
    }
    out.push_str("\r\n");
    let _ = sock.write_all(out.as_bytes());
    if !resp_body.is_empty() {
        let _ = sock.write_all(&resp_body);
    }
    let _ = sock.flush();
}

fn http_call(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let url = format!("http://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).map_err(|e| format!("{e}"))?;
    let head = encode_request_head(method, &parsed, &[], body.len()).map_err(|e| format!("{e}"))?;
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    tcp.write_all(&head).map_err(|e| format!("write: {e}"))?;
    if !body.is_empty() {
        tcp.write_all(body).map_err(|e| format!("write body: {e}"))?;
    }
    tcp.flush().map_err(|e| format!("flush: {e}"))?;

    let mut decoder = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = loop {
        match tcp.read(&mut tmp) {
            Ok(0) => break decoder.finish_eof().map_err(|e| format!("{e}"))?,
            Ok(n) => {
                if decoder.feed(&tmp[..n]).map_err(|e| format!("{e}"))? {
                    break decoder.into_response().map_err(|e| format!("{e}"))?;
                }
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    };
    Ok((resp.status, resp.body))
}

fn poll_inspect(addr: SocketAddr) -> Option<ClusterInspectSnapshot> {
    let (status, body) = http_call(addr, "GET", "/_glommio/cluster", &[]).ok()?;
    if status != 200 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(40));
    }
    false
}

fn make_boot(
    cluster: &str,
    node_id: u32,
    swim_port: u16,
    initial_voters: Vec<u32>,
    seeds: Vec<SeedPeer>,
    s3_endpoint: &str,
) -> ClusterBootConfig {
    ClusterBootConfig {
        cluster_name: String::from(cluster),
        node_id: Some(node_id),
        az: format!("glommio-az-{}", ((node_id - 1) % 3) + 1),
        num_shards: 1,
        num_tablets: 16,
        swim_port,
        raft_port: 0,
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters,
        seeds,
        quarantine_grace: Duration::from_millis(700),
        s3_checkpoint_interval: Duration::from_millis(350),
        s3_endpoint: String::from(s3_endpoint),
        s3_bucket: String::from("live-glommio-bucket"),
        s3_path_style: true,
        ..Default::default()
    }
}

#[test]
fn glommio_three_node_ipv4_kv_failover_join_and_wal_restart() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let s3 = MockS3Server::start(ip);
    let swim_ports = [
        pick_free_udp_port(ip),
        pick_free_udp_port(ip),
        pick_free_udp_port(ip),
    ];
    let seeds: Vec<SeedPeer> = (1..=3u32)
        .map(|id| SeedPeer {
            node_id: id,
            swim_addr: SocketAddr::new(ip, swim_ports[(id - 1) as usize]),
        })
        .collect();

    let wal_dirs = [
        temp_wal_dir("n1"),
        temp_wal_dir("n2"),
        temp_wal_dir("n3"),
        temp_wal_dir("n4"),
    ];

    let mut nodes: BTreeMap<u32, GlommioClusterNodeHandle> = BTreeMap::new();
    for id in 1..=3u32 {
        let boot = make_boot(
            "glommio-v4-live",
            id,
            swim_ports[(id - 1) as usize],
            vec![1, 2, 3],
            seeds.clone(),
            &s3.endpoint,
        );
        let cfg = GlommioHostConfig::new(boot, ip)
            .with_data_dir(&wal_dirs[(id - 1) as usize])
            .with_node_epoch(100);
        let h = spawn_glommio_cluster_node(|| KvApp, cfg).expect("spawn glommio node");
        nodes.insert(id, h);
    }

    let admin1 = nodes[&1].admin_addr().expect("admin1");
    let admin3 = nodes[&3].admin_addr().expect("admin3");
    let app1 = nodes[&1].app_addr();

    assert!(
        wait_until(Duration::from_secs(10), || {
            (1..=3u32).all(|id| {
                poll_inspect(nodes[&id].admin_addr().unwrap()).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.len() == 3
                        && snap.members.iter().all(|m| m.status == "Alive")
                })
            })
        }),
        "3-node Glommio IPv4 cluster did not converge"
    );

    let snap1 = poll_inspect(admin1).unwrap();
    assert_eq!(snap1.runtime, "glommio");
    assert_eq!(snap1.service_name, "glommio-metal-cluster");
    assert!(snap1.nvme.enabled && snap1.nvme.wal_frames > 0);

    // Write 12 keys all through node 1 (transparent cross-node io_uring HTTP forwarding).
    for i in 0..12u32 {
        let (st, _) = http_call(
            app1,
            "PUT",
            &format!("/kv/key-{i:02}"),
            format!("val-{i:02}").as_bytes(),
        )
        .expect("PUT key");
        assert_eq!(st, 200);
    }

    for id in 1..=3u32 {
        let (st, _) = http_call(nodes[&id].app_addr(), "POST", "/checkpoint", &[])
            .expect("POST /checkpoint");
        assert_eq!(st, 200);
    }
    assert!(
        wait_until(Duration::from_secs(8), || s3.object_count() >= 6),
        "expected S3 snapshots from Glommio nodes, got {}",
        s3.object_count()
    );

    // Kill node 2 -> failover + S3 hydration onto BOTH {1, 3}.
    nodes.remove(&2).unwrap().shutdown();
    assert!(
        wait_until(Duration::from_secs(12), || {
            let (Some(s1), Some(s3)) = (poll_inspect(admin1), poll_inspect(admin3)) else {
                return false;
            };
            s1.tablets
                .iter()
                .all(|t| t.owner_node != 2 && t.state == "Active")
                && s3
                    .tablets
                    .iter()
                    .all(|t| t.owner_node != 2 && t.state == "Active")
        }),
        "Glommio cluster failed to fail over tablets off node-2"
    );
    for i in 0..12u32 {
        let (st, body) = http_call(app1, "GET", &format!("/kv/key-{i:02}"), &[])
            .expect("GET after failover");
        assert_eq!(st, 200);
        assert_eq!(body, format!("val-{i:02}").as_bytes());
    }

    // Boot 4th learner node -> promote to voter -> rebalance onto node-4.
    let swim4 = pick_free_udp_port(ip);
    let boot4 = make_boot(
        "glommio-v4-live",
        4,
        swim4,
        vec![1, 2, 3],
        seeds.clone(),
        &s3.endpoint,
    );
    let h4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip)
            .with_data_dir(&wal_dirs[3])
            .with_node_epoch(200),
    )
    .expect("spawn glommio node 4");
    let admin4 = h4.admin_addr().expect("admin4");
    let app4 = h4.app_addr();
    nodes.insert(4, h4);

    assert!(
        wait_until(Duration::from_secs(15), || {
            let Some(snap) = poll_inspect(admin4) else {
                return false;
            };
            snap.raft.is_voter
                && snap
                    .tablets
                    .iter()
                    .any(|t| t.owner_node == 4 && t.state == "Active")
                && snap.tablets.iter().all(|t| t.state == "Active")
        }),
        "Glommio node-4 did not join and receive active tablets"
    );
    for i in 0..12u32 {
        let (st, body) = http_call(app4, "GET", &format!("/kv/key-{i:02}"), &[])
            .expect("GET via node 4");
        assert_eq!(st, 200);
        assert_eq!(body, format!("val-{i:02}").as_bytes());
    }

    // Cold restart node 1 from its `raft.wal` directory.
    nodes.remove(&1).unwrap().shutdown();
    let boot1_re = make_boot(
        "glommio-v4-live",
        1,
        swim_ports[0],
        vec![1, 2, 3],
        seeds.clone(),
        &s3.endpoint,
    );
    let h1_re = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot1_re, ip)
            .with_data_dir(&wal_dirs[0])
            .with_node_epoch(300),
    )
    .expect("restart glommio node 1");
    let snap_re = poll_inspect(h1_re.admin_addr().expect("admin1_re")).expect("inspect node 1");
    assert!(snap_re.raft.term >= 1);
    assert!(snap_re.nvme.wal_frames > 0);
    nodes.insert(1, h1_re);

    for (_, h) in nodes {
        h.shutdown();
    }
    for dir in wal_dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn glommio_three_node_ipv6_ticker_app_unchanged() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let s3 = MockS3Server::start(ip);
    let swim_ports = [
        pick_free_udp_port(ip),
        pick_free_udp_port(ip),
        pick_free_udp_port(ip),
    ];
    let seeds: Vec<SeedPeer> = (1..=3u32)
        .map(|id| SeedPeer {
            node_id: id,
            swim_addr: SocketAddr::new(ip, swim_ports[(id - 1) as usize]),
        })
        .collect();

    let mut nodes: BTreeMap<u32, GlommioClusterNodeHandle> = BTreeMap::new();
    for id in 1..=3u32 {
        let boot = make_boot(
            "glommio-v6-ticker",
            id,
            swim_ports[(id - 1) as usize],
            vec![1, 2, 3],
            seeds.clone(),
            &s3.endpoint,
        );
        let h = spawn_glommio_cluster_node(
            TickerApp::default,
            GlommioHostConfig::new(boot, ip).with_node_epoch(100),
        )
        .expect("spawn ipv6 glommio ticker node");
        nodes.insert(id, h);
    }

    let admin1 = nodes[&1].admin_addr().expect("admin1");
    let admin3 = nodes[&3].admin_addr().expect("admin3");
    let app1 = nodes[&1].app_addr();
    assert!(
        wait_until(Duration::from_secs(10), || {
            (1..=3u32).all(|id| {
                poll_inspect(nodes[&id].admin_addr().unwrap()).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.len() == 3
                        && snap.members.iter().all(|m| m.status == "Alive")
                })
            })
        }),
        "3-node IPv6 Glommio TickerApp cluster did not converge"
    );

    let snap = poll_inspect(admin1).unwrap();
    assert_eq!(snap.runtime, "glommio");
    assert_eq!(snap.service_name, "glommio-metal-ticker");
    assert!(
        snap.members
            .iter()
            .all(|m| m.admin_base_url.as_deref().is_some_and(|u| u.starts_with("http://[::1]:"))),
        "expected bracketed IPv6 admin_base_url, got {:?}",
        snap.members
    );

    for &(sym, _) in &TOP_TEN_SYMBOLS {
        let (st, body) = http_call(app1, "POST", &format!("/api/trade/{sym}"), &[])
            .expect("POST trade");
        assert_eq!(st, 200);
        assert!(std::str::from_utf8(&body).unwrap().contains("\"trades\":1"));
    }

    for id in 1..=3u32 {
        let (st, _) = http_call(nodes[&id].app_addr(), "POST", "/checkpoint", &[])
            .expect("checkpoint");
        assert_eq!(st, 200);
    }
    assert!(
        wait_until(Duration::from_secs(8), || s3.object_count() >= 4),
        "expected S3 snapshots over IPv6 on Glommio"
    );

    nodes.remove(&2).unwrap().shutdown();
    assert!(
        wait_until(Duration::from_secs(12), || {
            let (Some(s1), Some(s3)) = (poll_inspect(admin1), poll_inspect(admin3)) else {
                return false;
            };
            s1.tablets
                .iter()
                .all(|t| t.owner_node != 2 && t.state == "Active")
                && s3
                    .tablets
                    .iter()
                    .all(|t| t.owner_node != 2 && t.state == "Active")
        }),
        "IPv6 Glommio TickerApp failover did not complete"
    );

    for &(sym, _) in &TOP_TEN_SYMBOLS {
        let (st, body) = http_call(app1, "GET", &format!("/api/quote/{sym}"), &[])
            .expect("GET quote");
        assert_eq!(st, 200);
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("\"trades\":1"),
            "lost trade for {sym} after IPv6 Glommio failover: {text}"
        );
    }

    for (_, h) in nodes {
        h.shutdown();
    }
}

fn pick_free_tcp_port(ip: IpAddr) -> u16 {
    TcpListener::bind(SocketAddr::new(ip, 0))
        .expect("bind ephemeral tcp")
        .local_addr()
        .expect("local_addr")
        .port()
}

#[test]
fn glommio_fail_closed_policy_and_live_ipv6_1port_tcp_mux_p2p_zero_udp_zero_s3() {
    // 1. Fail-closed: ZeroTrustMtls rejects plaintext TcpMux and Udp before starting io_uring.
    let zt_boot = ClusterBootConfig {
        node_id: Some(1),
        policy: ClusterProfile::ZeroTrustMtls.into_policy(),
        ..Default::default()
    };
    let err = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(zt_boot, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .with_transport(GlommioTransportKind::TcpMux),
    )
    .expect_err("ZeroTrustMtls must reject plaintext Glommio TcpMux");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // 2. Live 3-node IPv6 AirGappedOnPrem (1-port TCP Mux, ZERO UDP, ZERO S3!) + 4th node P2P handoff.
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let p1 = pick_free_tcp_port(ip);
    let p2 = pick_free_tcp_port(ip);
    let p3 = pick_free_tcp_port(ip);
    let p4 = pick_free_tcp_port(ip);

    let seeds = vec![
        SeedPeer {
            node_id: 1,
            swim_addr: SocketAddr::new(ip, p1),
        },
        SeedPeer {
            node_id: 2,
            swim_addr: SocketAddr::new(ip, p2),
        },
        SeedPeer {
            node_id: 3,
            swim_addr: SocketAddr::new(ip, p3),
        },
    ];

    let mut nodes: BTreeMap<u32, GlommioClusterNodeHandle> = BTreeMap::new();
    for (id, port) in [(1u32, p1), (2, p2), (3, p3)] {
        let mut policy = ClusterProfile::AirGappedOnPrem.into_policy();
        policy.topology.quarantine_grace = Duration::from_millis(800);
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-airgapped-v6"),
            node_id: Some(id),
            az: format!("az-{id}"),
            num_tablets: 12,
            swim_port: port,
            raft_port: port,
            mux_port: Some(port),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            policy,
            ..Default::default()
        };
        let h = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip)
                .with_transport(GlommioTransportKind::TcpMux)
                .with_node_epoch(1),
        )
        .expect("spawn glommio tcp-mux node");
        assert!(!h.transport_capabilities().uses_udp);
        assert!(h.transport_capabilities().single_port_mux);
        nodes.insert(id, h);
    }

    let app1 = nodes[&1].app_addr();
    assert!(
        wait_until(Duration::from_secs(10), || {
            (1..=3u32).all(|id| {
                poll_inspect(nodes[&id].admin_addr().unwrap()).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.len() == 3
                        && snap.members.iter().all(|m| m.status == "Alive")
                })
            })
        }),
        "3-node IPv6 Glommio 1-port TCP Mux cluster did not converge"
    );

    for i in 0..16 {
        let path = format!("/kv/airgap-{i}");
        let val = format!("io-uring-p2p-{i:03}");
        let (st, _) = http_call(app1, "PUT", &path, val.as_bytes()).expect("PUT");
        assert_eq!(st, 200);
    }

    // Boot 4th learner node and verify direct P2P chunked handoff over 1-port TCP Mux (ZERO S3!).
    let mut policy4 = ClusterProfile::AirGappedOnPrem.into_policy();
    policy4.topology.quarantine_grace = Duration::from_millis(800);
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("glommio-airgapped-v6"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 12,
        swim_port: p4,
        raft_port: p4,
        mux_port: Some(p4),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds,
        policy: policy4,
        ..Default::default()
    };
    let node4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip)
            .with_transport(GlommioTransportKind::TcpMux)
            .with_node_epoch(1),
    )
    .expect("spawn 4th glommio tcp-mux node");
    let admin4 = node4.admin_addr().expect("admin4");
    let app4 = node4.app_addr();

    assert!(
        wait_until(Duration::from_secs(14), || {
            let Some(snap) = poll_inspect(admin4) else {
                return false;
            };
            let owned = snap.tablets.iter().filter(|t| t.owner_node == 4).count();
            snap.raft.is_voter && owned >= 2 && snap.tablets.iter().all(|t| t.state == "Active")
        }),
        "node-4 did not finish Glommio 1-port TCP Mux P2P tablet migration"
    );

    for i in 0..16 {
        let path = format!("/kv/airgap-{i}");
        let val = format!("io-uring-p2p-{i:03}");
        let (st, body) = http_call(app4, "GET", &path, &[]).expect("GET via node-4");
        assert_eq!(st, 200);
        assert_eq!(body, val.as_bytes());
    }

    node4.shutdown();
    for (_, h) in nodes {
        h.shutdown();
    }
}

fn generate_glommio_mtls_bundle(server_name: &str) -> GlommioTlsConfig {
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "glommio-cluster-test-ca");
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
    .expect("valid glommio mtls config")
}

fn https_mtls_call(
    addr: SocketAddr,
    tls_cfg: &GlommioTlsConfig,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let url = format!("https://{addr}{path}");
    let parsed = ParsedUrl::parse(&url).map_err(|e| format!("{e}"))?;
    let head = encode_request_head(method, &parsed, &[], body.len()).map_err(|e| format!("{e}"))?;
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    let mut conn = rustls::ClientConnection::new(
        Arc::clone(&tls_cfg.client_config),
        tls_cfg.server_name.clone(),
    )
    .map_err(|e| format!("tls client: {e}"))?;
    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
    stream
        .write_all(&head)
        .map_err(|e| format!("write head: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut dec = Http1ResponseDecoder::new(method, 1024 * 1024);
    let mut tmp = [0u8; 4096];
    let resp = loop {
        match stream.read(&mut tmp) {
            Ok(0) => break dec.finish_eof().map_err(|e| format!("{e}"))?,
            Ok(n) => {
                if dec.feed(&tmp[..n]).map_err(|e| format!("{e}"))? {
                    break dec.into_response().map_err(|e| format!("{e}"))?;
                }
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    };
    Ok((resp.status, resp.body))
}

#[test]
fn live_glommio_3node_ipv6_zero_trust_mtls_and_https_forwarding() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let tls_cfg = generate_glommio_mtls_bundle("glommio-zt.internal");

    let mut ports = Vec::new();
    let mut held = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind(SocketAddr::new(ip, 0)).expect("reserve tcp port");
        ports.push(l.local_addr().unwrap().port());
        held.push(l);
    }
    drop(held);

    let seeds: Vec<SeedPeer> = (0..3)
        .map(|i| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, ports[i]),
        })
        .collect();

    let mut policy = ClusterProfile::ZeroTrustMtls.into_policy();
    policy.topology.quarantine_grace = Duration::from_millis(800);

    let mut nodes: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (i, &port) in ports.iter().enumerate().take(3) {
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-zt-v6"),
            node_id: Some((i + 1) as u32),
            az: format!("az-{}", i + 1),
            num_tablets: 12,
            swim_port: port,
            raft_port: port,
            mux_port: Some(port),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            policy: policy.clone(),
            ..Default::default()
        };
        let handle = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip)
                .with_transport(GlommioTransportKind::MtlsMux(tls_cfg.clone()))
                .with_app_tls(tls_cfg.clone())
                .with_node_epoch(1),
        )
        .expect("spawn glommio mtls node");
        assert!(handle.transport_capabilities().encrypted);
        assert!(handle.transport_capabilities().mutual_tls);
        assert!(handle.transport_capabilities().single_port_mux);
        assert!(!handle.transport_capabilities().uses_udp);
        nodes.push(handle);
    }

    let app1 = nodes[0].app_addr();
    assert!(
        wait_until(Duration::from_secs(10), || {
            nodes.iter().all(|h| {
                poll_inspect(h.admin_addr().unwrap()).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.len() == 3
                        && snap.members.iter().all(|m| m.status == "Alive")
                })
            })
        }),
        "3-node IPv6 Glommio ZeroTrustMtls cluster did not converge"
    );

    // PUT 16 keys via HTTPS/mTLS to node-1 (exercising encrypted cross-node mTLS forwarding!).
    for i in 0..16 {
        let path = format!("/kv/zt-{i}");
        let val = format!("glommio-mtls-{i:03}");
        let (st, _) =
            https_mtls_call(app1, &tls_cfg, "PUT", &path, val.as_bytes()).expect("HTTPS PUT");
        assert_eq!(st, 200);
    }

    // Boot 4th learner node over 1-port mTLS Mux and verify P2P chunked tablet migration.
    let boot4 = ClusterBootConfig {
        cluster_name: String::from("glommio-zt-v6"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 12,
        swim_port: ports[3],
        raft_port: ports[3],
        mux_port: Some(ports[3]),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds,
        policy,
        ..Default::default()
    };
    let node4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip)
            .with_transport(GlommioTransportKind::MtlsMux(tls_cfg.clone()))
            .with_app_tls(tls_cfg.clone())
            .with_node_epoch(1),
    )
    .expect("spawn 4th glommio mtls node");
    let admin4 = node4.admin_addr().expect("admin4");
    let app4 = node4.app_addr();

    assert!(
        wait_until(Duration::from_secs(14), || {
            let Some(snap) = poll_inspect(admin4) else {
                return false;
            };
            let owned = snap.tablets.iter().filter(|t| t.owner_node == 4).count();
            snap.raft.is_voter && owned >= 2 && snap.tablets.iter().all(|t| t.state == "Active")
        }),
        "node-4 did not complete Glommio 1-port mTLS P2P tablet migration"
    );

    for i in 0..16 {
        let path = format!("/kv/zt-{i}");
        let val = format!("glommio-mtls-{i:03}");
        let (st, body) = https_mtls_call(app4, &tls_cfg, "GET", &path, &[]).expect("HTTPS GET");
        assert_eq!(st, 200);
        assert_eq!(body, val.as_bytes());
    }

    node4.shutdown();
    for h in nodes {
        h.shutdown();
    }
}

#[test]
fn live_glommio_3node_ipv6_quic_mesh_with_p2p_scaleout_and_rogue_rejection() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let tls_cfg = generate_glommio_mtls_bundle("glommio-quic.internal");
    let quic_cfg = GlommioQuicConfig::from_tls_config(&tls_cfg).expect("valid quic cfg");
    let rogue_tls = generate_glommio_mtls_bundle("glommio-quic.internal");
    let rogue_quic = GlommioQuicConfig::from_tls_config(&rogue_tls).expect("rogue quic cfg");

    // 1. Fail-closed check: ZeroTrustMtls forbids UDP so QuicMux MUST fail at startup.
    let zt_boot = ClusterBootConfig {
        cluster_name: String::from("glommio-quic-reject"),
        node_id: Some(1),
        ..Default::default()
    }
    .with_profile(ClusterProfile::ZeroTrustMtls);
    let err = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(zt_boot, ip)
            .with_transport(GlommioTransportKind::QuicMux(quic_cfg.clone())),
    )
    .expect_err("ZeroTrustMtls must reject QuicMux");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    let mut ports = Vec::new();
    let mut held = Vec::new();
    for _ in 0..4 {
        let s = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("reserve udp port");
        ports.push(s.local_addr().unwrap().port());
        held.push(s);
    }
    drop(held);

    let seeds: Vec<SeedPeer> = (0..3)
        .map(|i| SeedPeer {
            node_id: (i + 1) as u32,
            swim_addr: SocketAddr::new(ip, ports[i]),
        })
        .collect();

    let mut policy = ClusterProfile::QuicMesh.into_policy();
    policy.security.require_mutual_tls = true;
    policy.topology.quarantine_grace = Duration::from_millis(800);
    policy.handoff.strategy = cluster_core::HandoffStrategy::DirectPeerStream {
        max_chunk_bytes: 32 * 1024,
    };

    let mut nodes: Vec<GlommioClusterNodeHandle> = Vec::new();
    for (i, &port) in ports.iter().enumerate().take(3) {
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-quic-v6"),
            node_id: Some((i + 1) as u32),
            az: format!("az-{}", i + 1),
            num_tablets: 12,
            swim_port: port,
            raft_port: port,
            mux_port: Some(port),
            app_port: 0,
            initial_voters: vec![1, 2, 3],
            quarantine_grace: Duration::from_millis(800),
            admin: AdminConfig::dedicated(0, "/_glommio"),
            seeds: seeds.clone(),
            policy: policy.clone(),
            ..Default::default()
        };
        let handle = spawn_glommio_cluster_node(
            || KvApp,
            GlommioHostConfig::new(boot, ip)
                .with_transport(GlommioTransportKind::QuicMux(quic_cfg.clone()))
                .with_node_epoch(1),
        )
        .expect("spawn glommio quic node");
        assert!(handle.transport_capabilities().encrypted);
        assert!(handle.transport_capabilities().mutual_tls);
        assert!(handle.transport_capabilities().single_port_mux);
        assert!(handle.transport_capabilities().uses_udp);
        nodes.push(handle);
    }

    let admin1 = nodes[0].admin_addr().expect("admin1");
    let app1 = nodes[0].app_addr();
    assert!(
        wait_until(Duration::from_secs(10), || {
            nodes.iter().all(|h| {
                poll_inspect(h.admin_addr().unwrap()).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.len() == 3
                        && snap.members.iter().all(|m| m.status == "Alive")
                })
            })
        }),
        "3-node IPv6 Glommio QuicMesh cluster did not converge"
    );

    // Rogue node signed by a different CA MUST NOT be admitted into SWIM over QuicMux mTLS.
    let rogue_boot = ClusterBootConfig {
        cluster_name: String::from("glommio-quic-v6"),
        node_id: Some(99),
        az: String::from("az-rogue"),
        num_tablets: 12,
        swim_port: 0,
        raft_port: 0,
        mux_port: Some(0),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds: seeds.clone(),
        policy: policy.clone(),
        ..Default::default()
    };
    let rogue = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(rogue_boot, ip)
            .with_transport(GlommioTransportKind::QuicMux(rogue_quic)),
    )
    .expect("spawn rogue quic node");
    thread::sleep(Duration::from_millis(500));
    let snap = poll_inspect(admin1).expect("inspect node1");
    assert!(
        !snap.members.iter().any(|m| m.node_id == 99 && m.status == "Alive"),
        "untrusted CA peer must never join QuicMesh cluster: {snap:?}"
    );
    rogue.shutdown();

    for i in 0..16 {
        let path = format!("/kv/q-{i}");
        let val = format!("glommio-quic-{i:03}");
        let (st, _) = http_call(app1, "PUT", &path, val.as_bytes()).expect("PUT");
        assert_eq!(st, 200);
    }

    let boot4 = ClusterBootConfig {
        cluster_name: String::from("glommio-quic-v6"),
        node_id: Some(4),
        az: String::from("az-1"),
        num_tablets: 12,
        swim_port: ports[3],
        raft_port: ports[3],
        mux_port: Some(ports[3]),
        app_port: 0,
        initial_voters: vec![1, 2, 3],
        quarantine_grace: Duration::from_millis(800),
        admin: AdminConfig::dedicated(0, "/_glommio"),
        seeds,
        policy,
        ..Default::default()
    };
    let node4 = spawn_glommio_cluster_node(
        || KvApp,
        GlommioHostConfig::new(boot4, ip)
            .with_transport(GlommioTransportKind::QuicMux(quic_cfg))
            .with_node_epoch(1),
    )
    .expect("spawn 4th glommio quic node");
    let admin4 = node4.admin_addr().expect("admin4");
    let app4 = node4.app_addr();

    assert!(
        wait_until(Duration::from_secs(14), || {
            let Some(snap) = poll_inspect(admin4) else {
                return false;
            };
            let owned = snap.tablets.iter().filter(|t| t.owner_node == 4).count();
            snap.raft.is_voter && owned >= 2 && snap.tablets.iter().all(|t| t.state == "Active")
        }),
        "node-4 did not finish Glommio 1-port QuicMux P2P tablet migration"
    );

    for i in 0..16 {
        let path = format!("/kv/q-{i}");
        let val = format!("glommio-quic-{i:03}");
        let (st, body) = http_call(app4, "GET", &path, &[]).expect("GET via node-4");
        assert_eq!(st, 200);
        assert_eq!(body, val.as_bytes());
    }

    node4.shutdown();
    for h in nodes {
        h.shutdown();
    }
}

#[test]
fn live_glommio_ipv6_dynamic_s3_discovery_cold_boot_and_elastic_scale_out_scale_in() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let s3 = MockS3Server::start(ip);
    let s3_ep = s3.endpoint.clone();

    let make_cfg = |id: u32, az: &str| {
        let boot = ClusterBootConfig {
            cluster_name: String::from("glommio-elastic-v6"),
            node_id: Some(id),
            az: String::from(az),
            num_tablets: 12,
            swim_port: 0,
            raft_port: 0,
            mux_port: Some(0),
            app_port: 0,
            admin: AdminConfig::dedicated(0, "/_glommio"),
            // ZERO hardcoded initial_voters and ZERO hardcoded seeds!
            initial_voters: Vec::new(),
            seeds: Vec::new(),
            s3_endpoint: s3_ep.clone(),
            s3_bucket: String::from("glommio-elastic-bkt"),
            s3_path_style: true,
            discovery_s3_prefix: Some(String::from(
                "clusters/glommio-elastic-v6/discovery/peers",
            )),
            bootstrap_expect: 3,
            ..Default::default()
        };
        GlommioHostConfig::new(boot, ip)
            .with_transport(GlommioTransportKind::TcpMux)
            .with_discovery_poll_interval(Duration::from_millis(120))
            .with_discovery_bootstrap_timeout(Duration::from_secs(10))
    };

    // Cold-boot 3 Linux io_uring Glommio nodes concurrently over IPv6 `[::1]`.
    let (n1, n2, n3) = thread::scope(|s| {
        let j1 = s.spawn(|| spawn_glommio_cluster_node(|| KvApp, make_cfg(1, "az-a")).expect("n1"));
        let j2 = s.spawn(|| spawn_glommio_cluster_node(|| KvApp, make_cfg(2, "az-b")).expect("n2"));
        let j3 = s.spawn(|| spawn_glommio_cluster_node(|| KvApp, make_cfg(3, "az-c")).expect("n3"));
        (j1.join().unwrap(), j2.join().unwrap(), j3.join().unwrap())
    });

    assert!(
        s3.objects
            .lock()
            .unwrap()
            .contains_key("glommio-elastic-bkt/clusters/glommio-elastic-v6/discovery/peers/bootstrap.lock"),
        "atomic bootstrap.lock must exist in S3"
    );

    let admin1 = n1.admin_addr().expect("admin1");
    let admin2 = n2.admin_addr().expect("admin2");
    let admin3 = n3.admin_addr().expect("admin3");
    assert!(
        wait_until(Duration::from_secs(12), || {
            [admin1, admin2, admin3].iter().all(|&adm| {
                poll_inspect(adm).is_some_and(|snap| {
                    snap.raft.leader_id.is_some()
                        && snap.raft.last_applied >= 1
                        && snap.members.iter().filter(|m| m.status == "Alive").count() == 3
                        && snap.tablets.len() == 12
                })
            })
        }),
        "3-node Glommio IPv6 elastic cluster did not elect leader"
    );

    for i in 0..8 {
        let path = format!("/kv/gk-{i}");
        let (st, _) = http_call(n1.app_addr(), "PUT", &path, format!("gv-{i}").as_bytes())
            .expect("PUT");
        assert_eq!(st, 200);
    }

    // Scale out 3 -> 4 with exact same uniform zero-seed config.
    let n4 = spawn_glommio_cluster_node(|| KvApp, make_cfg(4, "az-d")).expect("n4");
    let admin4 = n4.admin_addr().expect("admin4");
    assert!(
        wait_until(Duration::from_secs(14), || {
            let Some(snap) = poll_inspect(admin4) else {
                return false;
            };
            let owned = snap
                .tablets
                .iter()
                .filter(|t| t.owner_node == 4 && t.state == "Active")
                .count();
            snap.raft.is_voter && owned > 0 && snap.tablets.iter().all(|t| t.state == "Active")
        }),
        "4th Glommio elastic node did not join cluster and receive tablets"
    );

    for i in 0..8 {
        let path = format!("/kv/gk-{i}");
        let (st, body) = http_call(n4.app_addr(), "GET", &path, &[]).expect("GET via n4");
        assert_eq!(st, 200);
        assert_eq!(body, format!("gv-{i}").as_bytes());
    }

    // Clean scale-in 4 -> 3 deletes node 4's manifest from S3.
    n4.shutdown();
    assert!(
        !s3.objects
            .lock()
            .unwrap()
            .contains_key("glommio-elastic-bkt/clusters/glommio-elastic-v6/discovery/peers/node-0000000004.txt"),
        "node 4 clean shutdown must delete its S3 discovery manifest"
    );

    n3.shutdown();
    n2.shutdown();
    n1.shutdown();
}

#[derive(Default, Debug)]
struct AsyncEnrichKvApp;

impl cluster_core::PartitionedApp for AsyncEnrichKvApp {
    type Partition = cluster_core::KvPartition;

    fn service_name(&self) -> &'static str {
        "glommio-async-enrich-kv"
    }

    fn handle_http(
        &mut self,
        req: &cluster_core::AppRequest<'_>,
        ctx: &mut cluster_core::AppContext<'_, Self::Partition>,
    ) -> cluster_core::AppOutcome {
        if req.method == "POST"
            && let Some(key) = req.path.strip_prefix("/enrich/")
        {
            return match ctx.route_key(key) {
                cluster_core::KeyRoute::Local(h) => {
                    cluster_core::AppOutcome::DeferAsync(cluster_core::DeferredAppTask {
                        op_tag: 1,
                        tablet_id: h.tablet_id(),
                        epoch: h.epoch(),
                        payload: key.as_bytes().to_vec(),
                    })
                }
                cluster_core::KeyRoute::Remote {
                    tablet_id,
                    owner_node,
                    owner_http_addr,
                    epoch,
                } => ctx.forward_or_conflict(req, tablet_id, epoch, owner_node, owner_http_addr),
                cluster_core::KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => cluster_core::AppOutcome::ForwardLocalCore {
                    target_core,
                    tablet_id,
                },
                _ => cluster_core::AppOutcome::Respond(
                    cluster_core::AppResponse::service_unavailable("unavailable"),
                ),
            };
        }
        KvApp.handle_http(req, ctx)
    }

    fn on_async_complete(
        &mut self,
        task: &cluster_core::DeferredAppTask,
        async_result: Result<Vec<u8>, String>,
        ctx: &mut cluster_core::AppContext<'_, Self::Partition>,
    ) -> cluster_core::AppOutcome {
        let val = match async_result {
            Ok(v) => v,
            Err(err) => {
                return cluster_core::AppOutcome::Respond(
                    cluster_core::AppResponse::error_json("502 Bad Gateway", &err),
                );
            }
        };
        let key = String::from_utf8_lossy(&task.payload).into_owned();
        let Some(mut h) = ctx.local_tablet_mut(task.tablet_id) else {
            return cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::service_unavailable("ownership_lost_mid_async"),
            );
        };
        if h.epoch() != task.epoch {
            return cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::conflict("epoch_changed_mid_async"),
            );
        }
        let wal_rec = cluster_core::KvPartition::encode_wal_put(&key, &val);
        let epoch = h.epoch();
        let tid = h.tablet_id();
        match h.stage_wal_write(wal_rec) {
            Ok(lsn) => cluster_core::AppOutcome::PersistThenRespond {
                tablet_id: tid,
                epoch,
                lsn,
                response: cluster_core::AppResponse::ok_bytes(val),
            },
            Err(err) => cluster_core::AppOutcome::Respond(
                cluster_core::AppResponse::service_unavailable(err),
            ),
        }
    }
}

#[test]
fn live_glommio_partitioned_app_defer_async_io_does_not_stall_control_loop() {
    let tmp = std::env::temp_dir().join(format!(
        "cluster_glommio_defer_async_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let boot = ClusterBootConfig {
        cluster_name: String::from("glommio-defer-async"),
        node_id: Some(1),
        num_tablets: 4,
        swim_port: 0,
        raft_port: 0,
        app_port: 0,
        admin: AdminConfig::dedicated(0, "/_glommio"),
        initial_voters: vec![1],
        ..ClusterBootConfig::default()
    };
    let host = GlommioHostConfig::new(boot, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .with_data_dir(tmp.clone())
        .with_async_handler(|task| async move {
            glommio::timer::sleep(Duration::from_millis(80)).await;
            let key = String::from_utf8_lossy(&task.payload);
            Ok(format!("enriched:{key}:op{}", task.op_tag).into_bytes())
        });

    let node = spawn_glommio_cluster_node(|| AsyncEnrichKvApp, host)
        .expect("spawn glommio defer-async node");

    let admin_addr = node.admin_addr().expect("admin addr");
    assert!(
        wait_until(Duration::from_secs(6), || {
            poll_inspect(admin_addr)
                .is_some_and(|snap| snap.raft.leader_id == Some(1) && snap.raft.last_applied >= 1)
        }),
        "single-node glommio cluster did not elect leader"
    );

    let app_addr = node.app_addr();
    let slow_thread = thread::spawn(move || http_call(app_addr, "POST", "/enrich/alpha", b""));
    thread::sleep(Duration::from_millis(10));

    let t0 = Instant::now();
    let (fast_st, _) = http_call(app_addr, "PUT", "/kv/fast", b"ok").expect("fast PUT");
    let fast_ms = t0.elapsed().as_millis();
    assert_eq!(fast_st, 200);
    assert!(
        fast_ms < 60,
        "synchronous PUT stalled behind 80ms DeferAsync task ({fast_ms}ms)"
    );

    let (slow_st, slow_body) = slow_thread.join().unwrap().expect("slow POST");
    assert_eq!(slow_st, 200);
    assert_eq!(slow_body, b"enriched:alpha:op1");

    let (get_st, get_body) = http_call(app_addr, "GET", "/kv/alpha", b"").expect("GET alpha");
    assert_eq!(get_st, 200);
    assert_eq!(get_body, b"enriched:alpha:op1");

    node.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
}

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

use glommio_cluster_inspect::{AdminConfig, ClusterInspectSnapshot};
use glommio_cluster_tokio::{TokioClusterNodeHandle, TokioHostConfig, spawn_tokio_cluster_node};
use glommio_metal_cluster_core::{ClusterBootConfig, KvApp, SeedPeer};
use glommio_metal_ticker_app::{TOP_TEN_SYMBOLS, TickerApp};
use http1_core::{
    Http1ResponseDecoder, ParsedUrl, encode_request_head, find_header_end, parse_content_length,
    parse_request_head,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_wal_dir(tag: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("glommio-cluster-tokio-{tag}-{pid}-{seq}"))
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
            *ver += 1;
            let et = format!("etag-{ver}");
            let full_key = format!("{bucket}/{key}");
            store.lock().unwrap().insert(full_key, (et.clone(), body));
            ("200 OK", "application/xml", Some(et), Vec::new())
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

async fn poll_inspect(addr: SocketAddr) -> Option<ClusterInspectSnapshot> {
    let (status, body) = tokio::task::spawn_blocking(move || {
        http_call(addr, "GET", "/_glommio/cluster", &[])
    })
    .await
    .ok()?
    .ok()?;
    if status != 200 {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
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
        az: format!("tokio-az-{}", ((node_id - 1) % 3) + 1),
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
        s3_bucket: String::from("live-test-bucket"),
        s3_path_style: true,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_three_node_ipv4_kv_failover_join_and_wal_restart() {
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

    let mut nodes: BTreeMap<u32, TokioClusterNodeHandle> = BTreeMap::new();
    for id in 1..=3u32 {
        let boot = make_boot(
            "tokio-v4-live",
            id,
            swim_ports[(id - 1) as usize],
            vec![1, 2, 3],
            seeds.clone(),
            &s3.endpoint,
        );
        let cfg = TokioHostConfig::new(boot, ip)
            .with_data_dir(&wal_dirs[(id - 1) as usize])
            .with_node_epoch(100);
        let h = spawn_tokio_cluster_node(KvApp, cfg)
            .await
            .expect("spawn tokio node");
        nodes.insert(id, h);
    }

    let admin1 = nodes[&1].admin_addr().expect("admin1");
    let admin3 = nodes[&3].admin_addr().expect("admin3");
    let app1 = nodes[&1].app_addr();

    // 1. Wait for leader election + all 3 SWIM members Alive + runtime metadata.
    assert!(
        wait_until(Duration::from_secs(10), || async {
            let Some(snap) = poll_inspect(admin1).await else {
                return false;
            };
            snap.raft.leader_id.is_some()
                && snap.members.len() == 3
                && snap.members.iter().all(|m| m.status == "Alive")
        })
        .await,
        "3-node Tokio IPv4 cluster did not converge"
    );
    let snap1 = poll_inspect(admin1).await.unwrap();
    assert_eq!(snap1.runtime, "tokio");
    assert_eq!(snap1.service_name, "glommio-metal-cluster");
    assert!(snap1.nvme.enabled && snap1.nvme.wal_frames > 0);

    // 2. Write 12 keys ALL through node 1 (proving transparent cross-node HTTP forwarding).
    for i in 0..12u32 {
        let key = format!("/kv/key-{i:02}");
        let val = format!("val-{i:02}");
        let (st, _) = tokio::task::spawn_blocking(move || {
            http_call(app1, "PUT", &key, val.as_bytes())
        })
        .await
        .unwrap()
        .expect("PUT key");
        assert_eq!(st, 200, "PUT /kv/key-{i:02} failed");
    }

    // 3. Checkpoint all 3 nodes to real loopback S3 via s3-tokio.
    for id in 1..=3u32 {
        let addr = nodes[&id].app_addr();
        let (st, _) = tokio::task::spawn_blocking(move || http_call(addr, "POST", "/checkpoint", &[]))
            .await
            .unwrap()
            .expect("POST /checkpoint");
        assert_eq!(st, 200);
    }
    assert!(
        wait_until(Duration::from_secs(8), || async { s3.object_count() >= 6 }).await,
        "expected S3 checkpoints in mock S3, got {}",
        s3.object_count()
    );

    // 4. Kill node 2, wait for quarantine + failover + S3 hydration on BOTH {1, 3}.
    nodes.remove(&2).unwrap().shutdown().await;
    assert!(
        wait_until(Duration::from_secs(12), || async {
            let (Some(s1), Some(s3)) = (poll_inspect(admin1).await, poll_inspect(admin3).await) else {
                return false;
            };
            s1.tablets
                .iter()
                .all(|t| t.owner_node != 2 && t.state == "Active")
                && s3
                    .tablets
                    .iter()
                    .all(|t| t.owner_node != 2 && t.state == "Active")
        })
        .await,
        "cluster failed to fail over tablets off killed node-2"
    );

    for i in 0..12u32 {
        let key = format!("/kv/key-{i:02}");
        let expected = format!("val-{i:02}");
        let (st, body) = tokio::task::spawn_blocking(move || http_call(app1, "GET", &key, &[]))
            .await
            .unwrap()
            .expect("GET after failover");
        assert_eq!(st, 200, "GET /kv/key-{i:02} failed after failover");
        assert_eq!(body, expected.as_bytes());
    }

    // 5. Join cold 4th learner node, wait for voter promotion + tablet rebalance onto node-4.
    let swim4 = pick_free_udp_port(ip);
    let boot4 = make_boot(
        "tokio-v4-live",
        4,
        swim4,
        vec![1, 2, 3],
        seeds.clone(),
        &s3.endpoint,
    );
    let h4 = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot4, ip)
            .with_data_dir(&wal_dirs[3])
            .with_node_epoch(200),
    )
    .await
    .expect("spawn node 4");
    let admin4 = h4.admin_addr().expect("admin4");
    let app4 = h4.app_addr();
    nodes.insert(4, h4);

    assert!(
        wait_until(Duration::from_secs(15), || async {
            let Some(snap) = poll_inspect(admin4).await else {
                return false;
            };
            snap.raft.is_voter
                && snap.tablets.iter().any(|t| t.owner_node == 4 && t.state == "Active")
                && snap.tablets.iter().all(|t| t.state == "Active")
        })
        .await,
        "node-4 did not join as voter and receive active tablets"
    );
    for i in 0..12u32 {
        let key = format!("/kv/key-{i:02}");
        let expected = format!("val-{i:02}");
        let (st, body) = tokio::task::spawn_blocking(move || http_call(app4, "GET", &key, &[]))
            .await
            .unwrap()
            .expect("GET via node 4");
        assert_eq!(st, 200);
        assert_eq!(body, expected.as_bytes());
    }

    // 6. Cold restart node 1 from its `raft.wal` directory and verify recovery.
    nodes.remove(&1).unwrap().shutdown().await;
    let boot1_restart = make_boot(
        "tokio-v4-live",
        1,
        swim_ports[0],
        vec![1, 2, 3],
        seeds.clone(),
        &s3.endpoint,
    );
    let h1_re = spawn_tokio_cluster_node(
        KvApp,
        TokioHostConfig::new(boot1_restart, ip)
            .with_data_dir(&wal_dirs[0])
            .with_node_epoch(300),
    )
    .await
    .expect("restart node 1");
    let admin1_re = h1_re.admin_addr().expect("admin1_re");
    let snap_re = poll_inspect(admin1_re).await.expect("inspect restarted node 1");
    assert!(snap_re.raft.term >= 1, "expected recovered Raft term >= 1 from WAL");
    assert!(snap_re.nvme.wal_frames > 0);
    nodes.insert(1, h1_re);

    for (_, h) in nodes {
        h.shutdown().await;
    }
    for dir in wal_dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_three_node_ipv6_ticker_app_unchanged() {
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

    let mut nodes: BTreeMap<u32, TokioClusterNodeHandle> = BTreeMap::new();
    for id in 1..=3u32 {
        let boot = make_boot(
            "tokio-v6-ticker",
            id,
            swim_ports[(id - 1) as usize],
            vec![1, 2, 3],
            seeds.clone(),
            &s3.endpoint,
        );
        let h = spawn_tokio_cluster_node(TickerApp::default(), TokioHostConfig::new(boot, ip).with_node_epoch(100))
            .await
            .expect("spawn ipv6 ticker node");
        nodes.insert(id, h);
    }

    let admin1 = nodes[&1].admin_addr().expect("admin1");
    let admin3 = nodes[&3].admin_addr().expect("admin3");
    let app1 = nodes[&1].app_addr();
    assert!(
        wait_until(Duration::from_secs(10), || async {
            let Some(snap) = poll_inspect(admin1).await else {
                return false;
            };
            snap.raft.leader_id.is_some()
                && snap.members.len() == 3
                && snap.members.iter().all(|m| m.status == "Alive")
        })
        .await,
        "3-node IPv6 Tokio TickerApp cluster did not converge"
    );

    let snap = poll_inspect(admin1).await.unwrap();
    assert_eq!(snap.runtime, "tokio");
    assert_eq!(snap.service_name, "glommio-metal-ticker");
    assert!(
        snap.members
            .iter()
            .all(|m| m.admin_base_url.as_deref().is_some_and(|u| u.starts_with("http://[::1]:"))),
        "expected bracketed IPv6 admin_base_url, got {:?}",
        snap.members
    );

    // Trade all 10 symbols through node 1 over IPv6 (transparent cross-node IPv6 forwarding).
    for &(sym, _) in &TOP_TEN_SYMBOLS {
        let path = format!("/api/trade/{sym}");
        let (st, body) = tokio::task::spawn_blocking(move || http_call(app1, "POST", &path, &[]))
            .await
            .unwrap()
            .expect("POST trade");
        assert_eq!(st, 200, "trade failed for {sym}");
        assert!(std::str::from_utf8(&body).unwrap().contains("\"trades\":1"));
    }

    for id in 1..=3u32 {
        let addr = nodes[&id].app_addr();
        let (st, _) = tokio::task::spawn_blocking(move || http_call(addr, "POST", "/checkpoint", &[]))
            .await
            .unwrap()
            .expect("checkpoint");
        assert_eq!(st, 200);
    }
    assert!(
        wait_until(Duration::from_secs(8), || async { s3.object_count() >= 4 }).await,
        "expected S3 snapshots over IPv6"
    );

    // Kill node 2, wait for failover + S3 hydration on BOTH {1, 3}, verify zero lost trades across all 10 symbols.
    nodes.remove(&2).unwrap().shutdown().await;
    assert!(
        wait_until(Duration::from_secs(12), || async {
            let (Some(s1), Some(s3)) = (poll_inspect(admin1).await, poll_inspect(admin3).await) else {
                return false;
            };
            s1.tablets
                .iter()
                .all(|t| t.owner_node != 2 && t.state == "Active")
                && s3
                    .tablets
                    .iter()
                    .all(|t| t.owner_node != 2 && t.state == "Active")
        })
        .await,
        "IPv6 TickerApp failover did not complete"
    );

    for &(sym, _) in &TOP_TEN_SYMBOLS {
        let path = format!("/api/quote/{sym}");
        let (st, body) = tokio::task::spawn_blocking(move || http_call(app1, "GET", &path, &[]))
            .await
            .unwrap()
            .expect("GET quote");
        assert_eq!(st, 200);
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("\"trades\":1"),
            "lost trade for {sym} after IPv6 failover: {text}"
        );
    }

    for (_, h) in nodes {
        h.shutdown().await;
    }
}

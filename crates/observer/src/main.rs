//! Flink-inspired live cluster, partition migration, S3 bucket, and AWS EC2
//! observer web UI for Glommio bare-metal and actor clusters.
//!
//! Zero external runtime bloat: pure `std::net` + SSE (`EventSource`) +
//! `glommio-cluster-inspect` + `s3-core` SigV4 bucket inspection.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    process::Command,
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use glommio_cluster_inspect::{
    ClusterEventInspect, ClusterInspectSnapshot, DEFAULT_ADMIN_PREFIX, S3ActivityInspect,
    TabletInspect,
};
use http1_core::{
    Http1ResponseDecoder, ParsedUrl, encode_request_head, encode_response, find_header_end,
    parse_request_head,
};
use s3_core::{HttpMethod, S3CoreConfig, S3RequestSigner, parse_list_objects_v2_xml};
use serde::{Deserialize, Serialize};

const UI_HTML: &str = include_str!("ui.html");
const HTTP_TIMEOUT: Duration = Duration::from_millis(650);
const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;
const MAX_TIMELINE_EVENTS: usize = 160;
const MAX_S3_HISTORY: usize = 120;

#[derive(Clone, Debug)]
struct ObserverArgs {
    listen: String,
    base_path: String,
    seeds: Vec<String>,
    admin_prefix: String,
    admin_port: u16,
    poll_ms: u64,
    s3_endpoint: Option<String>,
    s3_bucket: Option<String>,
    s3_prefix: String,
    s3_discovery_prefix: Option<String>,
    s3_region: String,
    s3_path_style: bool,
    s3_access_key: String,
    s3_secret_key: String,
    aws_region: Option<String>,
    aws_cluster_tag: Option<String>,
    control_url: Option<String>,
}

impl Default for ObserverArgs {
    fn default() -> Self {
        Self {
            listen: String::from("127.0.0.1:9090"),
            base_path: String::new(),
            seeds: Vec::new(),
            admin_prefix: String::from(DEFAULT_ADMIN_PREFIX),
            admin_port: glommio_cluster_inspect::DEFAULT_ADMIN_PORT,
            poll_ms: 350,
            s3_endpoint: None,
            s3_bucket: None,
            s3_prefix: String::from("clusters/"),
            s3_discovery_prefix: None,
            s3_region: String::from("eu-north-1"),
            s3_path_style: true,
            s3_access_key: String::from("metaladmin"),
            s3_secret_key: String::from("metalsecret"),
            aws_region: None,
            aws_cluster_tag: None,
            control_url: None,
        }
    }
}

impl ObserverArgs {
    fn parse() -> Self {
        let mut cfg = Self::default();
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--listen" => {
                    if let Some(v) = it.next() {
                        cfg.listen = v;
                    }
                }
                "--base-path" => {
                    if let Some(v) = it.next() {
                        cfg.base_path = normalize_base_path(&v);
                    }
                }
                "--seeds" => {
                    if let Some(v) = it.next() {
                        cfg.seeds = v
                            .split(',')
                            .map(|s| s.trim().trim_end_matches('/').to_owned())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                }
                "--admin-prefix" => {
                    if let Some(v) = it.next() {
                        cfg.admin_prefix = v.trim_end_matches('/').to_owned();
                    }
                }
                "--admin-port" => {
                    if let Some(v) = it.next()
                        && let Ok(p) = v.parse::<u16>()
                        && p > 0
                    {
                        cfg.admin_port = p;
                    }
                }
                "--poll-ms" => {
                    if let Some(v) = it.next()
                        && let Ok(ms) = v.parse::<u64>()
                    {
                        cfg.poll_ms = ms.clamp(100, 10_000);
                    }
                }
                "--s3-endpoint" => cfg.s3_endpoint = it.next(),
                "--s3-bucket" => cfg.s3_bucket = it.next(),
                "--s3-prefix" => {
                    if let Some(v) = it.next() {
                        cfg.s3_prefix = v;
                    }
                }
                "--s3-discovery-prefix" => {
                    if let Some(v) = it.next()
                        && !v.trim().is_empty()
                    {
                        cfg.s3_discovery_prefix = Some(v);
                    }
                }
                "--s3-region" => {
                    if let Some(v) = it.next() {
                        cfg.s3_region = v;
                    }
                }
                "--s3-virtual-host" => cfg.s3_path_style = false,
                "--s3-access-key" => {
                    if let Some(v) = it.next() {
                        cfg.s3_access_key = v;
                    }
                }
                "--s3-secret-key" => {
                    if let Some(v) = it.next() {
                        cfg.s3_secret_key = v;
                    }
                }
                "--aws-region" => cfg.aws_region = it.next(),
                "--aws-cluster-tag" => cfg.aws_cluster_tag = it.next(),
                "--control-url" => {
                    cfg.control_url = it.next().map(|s| s.trim_end_matches('/').to_owned());
                }
                "--help" | "-h" => {
                    println!(
                        "glommio-cluster-observer\n\
                         Options:\n\
                         \t--listen <host:port>          Web UI listen address (default 127.0.0.1:9090)\n\
                         \t--base-path <prefix>          Optional reverse-proxy URL prefix (e.g. /_observer)\n\
                         \t--seeds <url1,url2,...>       Comma-separated node admin base URLs\n\
                         \t--admin-prefix <path>         Node admin prefix (default /_glommio)\n\
                         \t--poll-ms <ms>                Poll interval in ms (default 350)\n\
                         \t--s3-endpoint <url>           S3 endpoint URL (http:// or https://)\n\
                         \t--s3-bucket <bucket>          S3 bucket name\n\
                         \t--s3-prefix <prefix>          S3 object prefix (default clusters/)\n\
                         \t--s3-region <region>          S3 region (default eu-north-1)\n\
                         \t--s3-access-key <ak>          Static S3 access key (for local S3)\n\
                         \t--s3-secret-key <sk>          Static S3 secret key (for local S3)\n\
                         \t--aws-region <region>         Optional AWS region for live EC2 state\n\
                         \t--aws-cluster-tag <tag>       Optional EC2 Cluster tag filter\n\
                         \t--control-url <url>           Optional local QEMU chaos controller URL"
                    );
                    std::process::exit(0);
                }
                _ => {}
            }
        }
        cfg
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct S3BucketObject {
    key: String,
    etag: String,
    size: u64,
    tablet_id: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AwsInstanceView {
    instance_id: String,
    state: String,
    az: String,
    instance_type: String,
    private_ip: String,
    public_ip: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ObservedNode {
    node_id: u32,
    admin_url: String,
    online: bool,
    last_seen_unix_ms: u64,
    poll_latency_ms: u64,
    snapshot: Option<ClusterInspectSnapshot>,
    nvme_fua_history: Vec<u64>,
    rx_pps_history: Vec<u64>,
    prev_rx_packets: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GlobalTimelineEntry {
    ts_unix_ms: u64,
    node_id: u32,
    kind: String,
    message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GlobalS3Entry {
    ts_unix_ms: u64,
    node_id: u32,
    op: String,
    tablet_id: Option<u32>,
    key: String,
    bytes: u64,
    latency_ms: u64,
    ok: bool,
    etag: Option<String>,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ObserverState {
    ts_unix_ms: u64,
    cluster_name: String,
    admin_prefix: String,
    control_enabled: bool,
    leader_id: Option<u32>,
    raft_term: u64,
    raft_voters: Vec<u32>,
    topology_epoch: u64,
    num_tablets: u32,
    nodes: Vec<ObservedNode>,
    tablets: Vec<TabletInspect>,
    s3_bucket: String,
    s3_endpoint: String,
    s3_objects: Vec<S3BucketObject>,
    s3_error: Option<String>,
    s3_history: Vec<GlobalS3Entry>,
    timeline: Vec<GlobalTimelineEntry>,
    aws_instances: Vec<AwsInstanceView>,
}

impl Default for ObserverState {
    fn default() -> Self {
        Self {
            ts_unix_ms: now_unix_ms(),
            cluster_name: String::from("waiting..."),
            admin_prefix: String::from(DEFAULT_ADMIN_PREFIX),
            control_enabled: false,
            leader_id: None,
            raft_term: 0,
            raft_voters: Vec::new(),
            topology_epoch: 0,
            num_tablets: 0,
            nodes: Vec::new(),
            tablets: Vec::new(),
            s3_bucket: String::new(),
            s3_endpoint: String::new(),
            s3_objects: Vec::new(),
            s3_error: None,
            s3_history: Vec::new(),
            timeline: Vec::new(),
            aws_instances: Vec::new(),
        }
    }
}

struct PollerTracker {
    known_urls: BTreeSet<String>,
    nodes_by_url: BTreeMap<String, ObservedNode>,
    seen_event_seqs: BTreeMap<(u32, u64), u64>,
    seen_s3_seqs: BTreeMap<(u32, u64), u64>,
    timeline: VecDeque<GlobalTimelineEntry>,
    s3_history: VecDeque<GlobalS3Entry>,
    s3_objects: Vec<S3BucketObject>,
    s3_error: Option<String>,
    last_s3_poll: Instant,
    aws_instances: Vec<AwsInstanceView>,
    last_aws_poll: Instant,
    prev_tablet_owners: BTreeMap<u32, u32>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn main() {
    let args = ObserverArgs::parse();
    let shared_state = Arc::new(RwLock::new(ObserverState {
        admin_prefix: args.admin_prefix.clone(),
        control_enabled: args.control_url.is_some(),
        s3_bucket: args.s3_bucket.clone().unwrap_or_default(),
        s3_endpoint: args.s3_endpoint.clone().unwrap_or_default(),
        ..Default::default()
    }));

    let poller_args = args.clone();
    let poller_state = Arc::clone(&shared_state);
    thread::spawn(move || run_poller(poller_args, poller_state));

    let listener = TcpListener::bind(&args.listen).unwrap_or_else(|e| {
        eprintln!("failed to bind observer on {}: {e}", args.listen);
        std::process::exit(1);
    });
    eprintln!(
        "[observer] Flink-style cluster UI listening on http://{} (admin_prefix={}, seeds={:?})",
        args.listen, args.admin_prefix, args.seeds
    );

    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&shared_state);
        let a = args.clone();
        thread::spawn(move || handle_client(stream, st, a));
    }
}

fn run_poller(args: ObserverArgs, shared: Arc<RwLock<ObserverState>>) {
    let mut tracker = PollerTracker {
        known_urls: args.seeds.iter().cloned().collect(),
        nodes_by_url: BTreeMap::new(),
        seen_event_seqs: BTreeMap::new(),
        seen_s3_seqs: BTreeMap::new(),
        timeline: VecDeque::with_capacity(MAX_TIMELINE_EVENTS),
        s3_history: VecDeque::with_capacity(MAX_S3_HISTORY),
        s3_objects: Vec::new(),
        s3_error: None,
        last_s3_poll: Instant::now() - Duration::from_secs(60),
        aws_instances: Vec::new(),
        last_aws_poll: Instant::now() - Duration::from_secs(60),
        prev_tablet_owners: BTreeMap::new(),
    };

    let cluster_path = format!("{}/cluster", args.admin_prefix.trim_end_matches('/'));

    loop {
        let loop_start = Instant::now();
        let ts_ms = now_unix_ms();

        // Optional AWS EC2 live discovery and instance state polling (every 5s).
        if let Some(ref aws_region) = args.aws_region
            && tracker.last_aws_poll.elapsed() >= Duration::from_secs(5)
        {
            tracker.last_aws_poll = Instant::now();
            if let Some(instances) =
                poll_aws_ec2_instances(aws_region, args.aws_cluster_tag.as_deref())
            {
                for inst in &instances {
                    if inst.state == "running" && !inst.private_ip.is_empty() {
                        let host = if !inst.public_ip.is_empty() && args.seeds.iter().any(|s| {
                            extract_url_host(s).is_some_and(|h| h == inst.public_ip)
                        }) {
                            inst.public_ip.as_str()
                        } else {
                            inst.private_ip.as_str()
                        };
                        tracker.known_urls.insert(format_admin_url_for_host(host, args.admin_port));
                    }
                }
                tracker.aws_instances = instances;
            }
        }

        let private_to_public: BTreeMap<String, String> = tracker
            .aws_instances
            .iter()
            .filter(|i| !i.private_ip.is_empty() && !i.public_ip.is_empty())
            .map(|i| (i.private_ip.clone(), i.public_ip.clone()))
            .collect();
        let observer_uses_public_ips = args.seeds.iter().any(|s| {
            extract_url_host(s)
                .is_some_and(|h| private_to_public.values().any(|pub_ip| pub_ip == h))
        });

        let urls: Vec<String> = tracker.known_urls.iter().cloned().collect();
        let mut newly_discovered: Vec<(u32, String)> = Vec::new();
        let mut online_node_ids: BTreeSet<u32> = BTreeSet::new();
        let mut discovered_s3_endpoint: Option<String> = None;
        let mut discovered_s3_bucket: Option<String> = None;

        for url in urls {
            let full_url = format!("{url}{cluster_path}");
            let t0 = Instant::now();
            match http_request("GET", &full_url, &[], &[]) {
                Ok((200, _, body)) => {
                    let lat_ms = t0.elapsed().as_millis() as u64;
                    if let Ok(snap) = serde_json::from_slice::<ClusterInspectSnapshot>(&body) {
                        online_node_ids.insert(snap.node_id);
                        for m in &snap.members {
                            if let Some(ref m_url) = m.admin_base_url {
                                newly_discovered
                                    .push((m.node_id, m_url.trim_end_matches('/').to_owned()));
                            }
                        }
                        if !snap.s3_endpoint.is_empty() && discovered_s3_endpoint.is_none() {
                            discovered_s3_endpoint = Some(snap.s3_endpoint.clone());
                        }
                        if !snap.s3_bucket.is_empty() && discovered_s3_bucket.is_none() {
                            discovered_s3_bucket = Some(snap.s3_bucket.clone());
                        }
                        ingest_node_events(&mut tracker, &snap, ts_ms);
                        ingest_node_s3_ops(&mut tracker, &snap, ts_ms);

                        let entry = tracker.nodes_by_url.entry(url.clone()).or_insert_with(|| {
                            ObservedNode {
                                node_id: snap.node_id,
                                admin_url: url.clone(),
                                online: true,
                                last_seen_unix_ms: ts_ms,
                                poll_latency_ms: lat_ms,
                                snapshot: None,
                                nvme_fua_history: Vec::new(),
                                rx_pps_history: Vec::new(),
                                prev_rx_packets: snap.net_rx_packets,
                            }
                        });
                        let delta_rx = snap.net_rx_packets.saturating_sub(entry.prev_rx_packets);
                        entry.prev_rx_packets = snap.net_rx_packets;
                        push_sparkline(&mut entry.rx_pps_history, delta_rx);
                        push_sparkline(&mut entry.nvme_fua_history, snap.nvme.last_fua_us);
                        entry.node_id = snap.node_id;
                        entry.online = true;
                        entry.last_seen_unix_ms = ts_ms;
                        entry.poll_latency_ms = lat_ms;
                        entry.snapshot = Some(snap);
                    }
                }
                _ => {
                    if let Some(entry) = tracker.nodes_by_url.get_mut(&url) {
                        if entry.online {
                            push_timeline(
                                &mut tracker.timeline,
                                GlobalTimelineEntry {
                                    ts_unix_ms: ts_ms,
                                    node_id: entry.node_id,
                                    kind: String::from("observer"),
                                    message: format!(
                                        "node-{} ({url}) stopped responding on admin poll",
                                        entry.node_id
                                    ),
                                },
                            );
                        }
                        entry.online = false;
                    }
                }
            }
        }

        for (mid, raw_url) in newly_discovered {
            if online_node_ids.contains(&mid) {
                continue;
            }
            let target_url = if observer_uses_public_ips
                && let Some(host) = extract_url_host(&raw_url)
                && let Some(pub_ip) = private_to_public.get(host)
            {
                rewrite_url_host(&raw_url, pub_ip)
            } else {
                raw_url
            };
            tracker.known_urls.insert(target_url);
        }

        // Poll S3 bucket object listing every 1.2s when configured or auto-discovered.
        let eff_s3_endpoint = args.s3_endpoint.clone().or(discovered_s3_endpoint);
        let eff_s3_bucket = args.s3_bucket.clone().or(discovered_s3_bucket);
        if let (Some(ep), Some(bucket)) = (eff_s3_endpoint.as_deref(), eff_s3_bucket.as_deref())
            && !ep.is_empty()
            && !bucket.is_empty()
            && tracker.last_s3_poll.elapsed() >= Duration::from_millis(1200)
        {
            tracker.last_s3_poll = Instant::now();
            match poll_s3_bucket(ep, bucket, &args) {
                Ok(objs) => {
                    let disc_prefix = args.s3_discovery_prefix.as_deref();
                    let manifest_keys: Vec<String> = objs
                        .iter()
                        .map(|o| &o.key)
                        .filter(|k| {
                            let in_scope = match disc_prefix {
                                Some(p) => k.starts_with(p.trim_start_matches('/')),
                                None => k.contains("/discovery/peers/"),
                            };
                            in_scope && k.ends_with(".txt")
                        })
                        .cloned()
                        .collect();
                    for key in manifest_keys {
                        if let Ok(raw) = fetch_s3_object_bytes(ep, bucket, &key, &args)
                            && let Some(entry) = cluster_core::decode_membership_entry(&raw)
                        {
                            tracker
                                .known_urls
                                .insert(admin_url_from_manifest(&entry, args.admin_port));
                        }
                    }
                    tracker.s3_objects = objs;
                    tracker.s3_error = None;
                }
                Err(err) => {
                    tracker.s3_error = Some(err);
                }
            }
        }

        // Build authoritative merged cluster snapshot (prefer elected Raft leader).
        let mut nodes: Vec<ObservedNode> = tracker.nodes_by_url.values().cloned().collect();
        nodes.sort_by_key(|n| n.node_id);

        let authority = nodes
            .iter()
            .filter(|n| n.online)
            .filter_map(|n| n.snapshot.as_ref())
            .max_by_key(|s| {
                (
                    u8::from(s.raft.role == "Leader"),
                    s.raft.term,
                    s.topology_epoch,
                )
            });

        let mut merged_tablets: Vec<TabletInspect> = Vec::new();
        let (cluster_name, leader_id, raft_term, raft_voters, topology_epoch, num_tablets) =
            if let Some(auth) = authority {
                // Enrich each tablet with live key_count, lsn, and last_s3_key from its actual owner node!
                let mut owner_lookup: BTreeMap<(u32, u32), &TabletInspect> = BTreeMap::new();
                for n in &nodes {
                    if n.online
                        && let Some(ref s) = n.snapshot
                    {
                        for t in &s.tablets {
                            if t.owner_node == s.node_id {
                                owner_lookup.insert((s.node_id, t.tablet_id), t);
                            }
                        }
                    }
                }
                for t in &auth.tablets {
                    let mut merged = t.clone();
                    if let Some(owner_t) = owner_lookup.get(&(t.owner_node, t.tablet_id)) {
                        merged.key_count = owner_t.key_count;
                        merged.lsn = owner_t.lsn;
                        if owner_t.state == "Hydrating" && merged.state == "Active" {
                            merged.state = owner_t.state.clone();
                        }
                        if owner_t.last_s3_key.is_some() {
                            merged.last_s3_key = owner_t.last_s3_key.clone();
                            merged.last_s3_etag = owner_t.last_s3_etag.clone();
                        }
                    }
                    if let Some(&prev_owner) = tracker.prev_tablet_owners.get(&merged.tablet_id)
                        && prev_owner != merged.owner_node
                    {
                        push_timeline(
                            &mut tracker.timeline,
                            GlobalTimelineEntry {
                                ts_unix_ms: ts_ms,
                                node_id: merged.owner_node,
                                kind: String::from("migration"),
                                message: format!(
                                    "tablet-{:02} moved node-{} -> node-{} (epoch={})",
                                    merged.tablet_id, prev_owner, merged.owner_node, merged.epoch
                                ),
                            },
                        );
                    }
                    tracker
                        .prev_tablet_owners
                        .insert(merged.tablet_id, merged.owner_node);
                    merged_tablets.push(merged);
                }
                (
                    auth.cluster_name.clone(),
                    auth.raft.leader_id,
                    auth.raft.term,
                    auth.raft.voters.clone(),
                    auth.topology_epoch,
                    auth.num_tablets,
                )
            } else {
                (String::from("connecting..."), None, 0, Vec::new(), 0, 0)
            };

        let next_state = ObserverState {
            ts_unix_ms: ts_ms,
            cluster_name,
            admin_prefix: args.admin_prefix.clone(),
            control_enabled: args.control_url.is_some(),
            leader_id,
            raft_term,
            raft_voters,
            topology_epoch,
            num_tablets,
            nodes,
            tablets: merged_tablets,
            s3_bucket: eff_s3_bucket.unwrap_or_default(),
            s3_endpoint: eff_s3_endpoint.unwrap_or_default(),
            s3_objects: tracker.s3_objects.clone(),
            s3_error: tracker.s3_error.clone(),
            s3_history: tracker.s3_history.iter().rev().cloned().collect(),
            timeline: tracker.timeline.iter().rev().cloned().collect(),
            aws_instances: tracker.aws_instances.clone(),
        };

        if let Ok(mut guard) = shared.write() {
            *guard = next_state;
        }

        let elapsed = loop_start.elapsed();
        let target = Duration::from_millis(args.poll_ms);
        if elapsed < target {
            thread::sleep(target - elapsed);
        }
    }
}

fn push_sparkline(buf: &mut Vec<u64>, val: u64) {
    if buf.len() >= 30 {
        buf.remove(0);
    }
    buf.push(val);
}

fn push_timeline(buf: &mut VecDeque<GlobalTimelineEntry>, ev: GlobalTimelineEntry) {
    if buf.len() >= MAX_TIMELINE_EVENTS {
        buf.pop_front();
    }
    buf.push_back(ev);
}

fn ingest_node_events(tracker: &mut PollerTracker, snap: &ClusterInspectSnapshot, ts_ms: u64) {
    let key = (snap.node_id, snap.node_epoch);
    let last_seen = tracker.seen_event_seqs.get(&key).copied().unwrap_or(0);
    let mut max_seq = last_seen;
    for ev in &snap.events {
        if ev.seq > last_seen {
            max_seq = max_seq.max(ev.seq);
            push_timeline(
                &mut tracker.timeline,
                GlobalTimelineEntry {
                    ts_unix_ms: ts_ms,
                    node_id: snap.node_id,
                    kind: ev.kind.clone(),
                    message: ev.message.clone(),
                },
            );
        }
    }
    tracker.seen_event_seqs.insert(key, max_seq);
}

fn ingest_node_s3_ops(tracker: &mut PollerTracker, snap: &ClusterInspectSnapshot, ts_ms: u64) {
    let key = (snap.node_id, snap.node_epoch);
    let last_seen = tracker.seen_s3_seqs.get(&key).copied().unwrap_or(0);
    let mut max_seq = last_seen;
    for op in &snap.s3_ops {
        if op.seq > last_seen {
            max_seq = max_seq.max(op.seq);
            if tracker.s3_history.len() >= MAX_S3_HISTORY {
                tracker.s3_history.pop_front();
            }
            tracker.s3_history.push_back(GlobalS3Entry {
                ts_unix_ms: ts_ms,
                node_id: snap.node_id,
                op: op.op.clone(),
                tablet_id: op.tablet_id,
                key: op.key.clone(),
                bytes: op.bytes,
                latency_ms: op.latency_ms,
                ok: op.ok,
                etag: op.etag.clone(),
                error: op.error.clone(),
            });
        }
    }
    tracker.seen_s3_seqs.insert(key, max_seq);
}

fn format_admin_url_for_host(host: &str, admin_port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("http://[{host}]:{admin_port}")
    } else {
        format!("http://{host}:{admin_port}")
    }
}

fn admin_url_from_manifest(
    entry: &cluster_core::MembershipManifestEntry,
    admin_port: u16,
) -> String {
    match entry.app_addr.ip() {
        std::net::IpAddr::V4(v4) => format!("http://{v4}:{admin_port}"),
        std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{admin_port}"),
    }
}

fn fetch_s3_object_bytes(
    endpoint: &str,
    bucket: &str,
    key: &str,
    args: &ObserverArgs,
) -> Result<Vec<u8>, String> {
    if endpoint.starts_with("https://") {
        let uri = format!("s3://{bucket}/{}", key.trim_start_matches('/'));
        let out = Command::new("aws")
            .args(["s3", "cp", &uri, "-", "--region", &args.s3_region])
            .output()
            .map_err(|e| format!("aws s3 cp failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
        return Ok(out.stdout);
    }
    let cfg = S3CoreConfig::new(endpoint, bucket, &args.s3_access_key, &args.s3_secret_key)
        .with_region(&args.s3_region)
        .with_virtual_host_style(!args.s3_path_style);
    let signer = S3RequestSigner::new(cfg).map_err(|e| format!("{e}"))?;
    let req = signer
        .build_signed_request(HttpMethod::GET, Some(key), &[], &[], &[])
        .map_err(|e| format!("{e}"))?;
    let (status, _, body) = http_request("GET", &req.url, &req.headers, &[])?;
    if status != 200 {
        return Err(format!("S3 GET {key} HTTP {status}"));
    }
    Ok(body)
}

fn poll_s3_bucket(
    endpoint: &str,
    bucket: &str,
    args: &ObserverArgs,
) -> Result<Vec<S3BucketObject>, String> {
    if endpoint.starts_with("https://") {
        // Use AWS CLI for real HTTPS AWS S3 endpoints so credentials & TLS stay standard.
        let out = Command::new("aws")
            .args([
                "s3api",
                "list-objects-v2",
                "--bucket",
                bucket,
                "--prefix",
                &args.s3_prefix,
                "--region",
                &args.s3_region,
                "--output",
                "json",
            ])
            .output()
            .map_err(|e| format!("aws s3api failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| format!("s3 json: {e}"))?;
        let mut objs = Vec::new();
        if let Some(arr) = val.get("Contents").and_then(|c| c.as_array()) {
            for item in arr {
                let key = item
                    .get("Key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let etag = item
                    .get("ETag")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_matches('"')
                    .to_owned();
                let size = item.get("Size").and_then(|v| v.as_u64()).unwrap_or(0);
                let tablet_id = extract_tablet_id_from_key(&key);
                objs.push(S3BucketObject {
                    key,
                    etag,
                    size,
                    tablet_id,
                });
            }
        }
        objs.sort_by(|a, b| b.key.cmp(&a.key));
        return Ok(objs);
    }

    // Local plaintext HTTP S3 endpoint signed with s3-core SigV4.
    let cfg = S3CoreConfig::new(endpoint, bucket, &args.s3_access_key, &args.s3_secret_key)
        .with_region(&args.s3_region)
        .with_virtual_host_style(!args.s3_path_style);
    let signer = S3RequestSigner::new(cfg).map_err(|e| format!("{e}"))?;
    let mut query = vec![("encoding-type", "url"), ("list-type", "2")];
    if !args.s3_prefix.is_empty() {
        query.push(("prefix", args.s3_prefix.as_str()));
    }
    let req = signer
        .build_signed_request(HttpMethod::GET, None, &query, &[], &[])
        .map_err(|e| format!("{e}"))?;
    let (status, _, body) = http_request("GET", &req.url, &req.headers, &[])?;
    if status != 200 {
        return Err(format!("S3 ListObjectsV2 HTTP {status}"));
    }
    let xml = std::str::from_utf8(&body).map_err(|_| String::from("S3 XML non-UTF-8"))?;
    let (items, _) = parse_list_objects_v2_xml(xml).map_err(|e| format!("{e}"))?;
    let mut objs: Vec<S3BucketObject> = items
        .into_iter()
        .map(|m| {
            let tablet_id = extract_tablet_id_from_key(&m.key);
            S3BucketObject {
                key: m.key,
                etag: m.etag,
                size: m.size,
                tablet_id,
            }
        })
        .collect();
    objs.sort_by(|a, b| b.key.cmp(&a.key));
    Ok(objs)
}

fn extract_tablet_id_from_key(key: &str) -> Option<u32> {
    let idx = key.find("tablet-")?;
    let rest = &key[idx + 7..];
    let end = rest.find('/').unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

fn poll_aws_ec2_instances(region: &str, cluster_tag: Option<&str>) -> Option<Vec<AwsInstanceView>> {
    let mut cmd = Command::new("aws");
    cmd.args([
        "ec2",
        "describe-instances",
        "--region",
        region,
        "--output",
        "json",
    ]);
    if let Some(tag) = cluster_tag {
        cmd.args(["--filters", &format!("Name=tag:Cluster,Values={tag}")]);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let mut result = Vec::new();
    for res in val.get("Reservations")?.as_array()? {
        for inst in res.get("Instances")?.as_array()? {
            result.push(AwsInstanceView {
                instance_id: inst
                    .get("InstanceId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                state: inst
                    .get("State")
                    .and_then(|s| s.get("Name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_owned(),
                az: inst
                    .get("Placement")
                    .and_then(|p| p.get("AvailabilityZone"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                instance_type: inst
                    .get("InstanceType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                private_ip: inst
                    .get("PrivateIpAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                public_ip: inst
                    .get("PublicIpAddress")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }
    Some(result)
}

fn handle_client(mut stream: TcpStream, shared: Arc<RwLock<ObserverState>>, args: ObserverArgs) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&req_buf) {
            break pos;
        }
        if req_buf.len() >= 16 * 1024 {
            send_http(&mut stream, "400 Bad Request", "text/plain", b"request header too large\n");
            return;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    };
    let Ok(head) = parse_request_head(&req_buf[..hdr_end]) else {
        send_http(&mut stream, "400 Bad Request", "text/plain", b"malformed HTTP request\n");
        return;
    };
    let method = head.method;
    let path = head.path;

    let routed_path = match strip_base_path(&args.base_path, path) {
        BasePathMatch::ExactPrefixRedirect(loc) => {
            let hdr = format!(
                "HTTP/1.1 302 Found\r\n\
                 Location: {loc}\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.flush();
            return;
        }
        BasePathMatch::Matched(p) => p,
        BasePathMatch::NotFound => {
            send_http(&mut stream, "404 Not Found", "text/plain", b"not found\n");
            return;
        }
    };

    match (method, routed_path) {
        ("GET", "/healthz") => {
            send_http(
                &mut stream,
                "200 OK",
                "application/json",
                b"{\"ok\":true,\"service\":\"glommio-cluster-observer\"}\n",
            );
        }
        ("GET", "/") | ("GET", "/index.html") => {
            send_http(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                UI_HTML.as_bytes(),
            );
        }
        ("GET", "/api/state") => {
            let body = shared
                .read()
                .ok()
                .and_then(|g| serde_json::to_vec(&*g).ok())
                .unwrap_or_else(|| b"{}".to_vec());
            send_http(&mut stream, "200 OK", "application/json", &body);
        }
        ("GET", "/api/stream") => {
            let hdr = "HTTP/1.1 200 OK\r\n\
                       Content-Type: text/event-stream\r\n\
                       Cache-Control: no-cache\r\n\
                       X-Accel-Buffering: no\r\n\
                       Connection: keep-alive\r\n\r\n";
            if stream.write_all(hdr.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
            loop {
                let json = shared
                    .read()
                    .ok()
                    .and_then(|g| serde_json::to_string(&*g).ok())
                    .unwrap_or_else(|| String::from("{}"));
                let frame = format!("data: {json}\n\n");
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(args.poll_ms));
            }
        }
        ("POST", "/api/write-batch") => {
            let result = execute_write_batch(&shared);
            send_http(&mut stream, "200 OK", "application/json", result.as_bytes());
        }
        ("POST", "/api/checkpoint") => {
            let result = execute_cluster_checkpoint(&shared);
            send_http(&mut stream, "200 OK", "application/json", result.as_bytes());
        }
        ("POST", p) if p.starts_with("/api/control/") => {
            if let Some(ref ctrl) = args.control_url {
                let sub = &p["/api/control".len()..];
                let target = format!("{ctrl}{sub}");
                match http_request("POST", &target, &[], &[]) {
                    Ok((code, _, body)) => {
                        let st = if code < 300 {
                            "200 OK"
                        } else {
                            "502 Bad Gateway"
                        };
                        send_http(&mut stream, st, "application/json", &body);
                    }
                    Err(e) => {
                        let body = http1_core::HttpResponse::error_json("502 Bad Gateway", &e).body;
                        send_http(
                            &mut stream,
                            "502 Bad Gateway",
                            "application/json",
                            &body,
                        );
                    }
                }
            } else {
                send_http(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    b"{\"error\":\"local control hook disabled\"}\n",
                );
            }
        }
        _ => {
            send_http(&mut stream, "404 Not Found", "text/plain", b"not found\n");
        }
    }
}

fn execute_write_batch(shared: &Arc<RwLock<ObserverState>>) -> String {
    let app_urls: BTreeMap<u32, String> = {
        let Ok(st) = shared.read() else {
            return String::from("{\"written\":0}\n");
        };
        st.nodes
            .iter()
            .filter(|n| n.online)
            .filter_map(|n| {
                let s = n.snapshot.as_ref()?;
                let host = extract_url_host(&n.admin_url)
                    .map(String::from)
                    .unwrap_or_else(|| format_url_host(&s.ipv4));
                Some((n.node_id, format!("http://{host}:{}", s.app_port)))
            })
            .collect()
    };
    if app_urls.is_empty() {
        return String::from("{\"written\":0,\"error\":\"no online nodes\"}\n");
    }
    let any_url = app_urls.values().next().unwrap().clone();
    let ts = now_unix_ms();
    let mut written = 0u32;
    for i in 0..16u32 {
        let key = format!("tick-{i:02}");
        let val = format!("v-{ts}-{i}");
        let first_url = format!("{any_url}/kv/{key}");
        match http_request("PUT", &first_url, &[], val.as_bytes()) {
            Ok((200, _, _)) => written += 1,
            Ok((409, _, body)) => {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body)
                    && let Some(owner) = v.get("owner_node").and_then(|o| o.as_u64())
                    && let Some(owner_base) = app_urls.get(&(owner as u32))
                {
                    let owner_url = format!("{owner_base}/kv/{key}");
                    if matches!(
                        http_request("PUT", &owner_url, &[], val.as_bytes()),
                        Ok((200, _, _))
                    ) {
                        written += 1;
                    }
                }
            }
            _ => {}
        }
    }
    format!("{{\"written\":{written}}}\n")
}

fn execute_cluster_checkpoint(shared: &Arc<RwLock<ObserverState>>) -> String {
    let app_urls: Vec<String> = {
        let Ok(st) = shared.read() else {
            return String::from("{\"triggered\":0}\n");
        };
        st.nodes
            .iter()
            .filter(|n| n.online)
            .filter_map(|n| {
                let s = n.snapshot.as_ref()?;
                let host = extract_url_host(&n.admin_url)
                    .map(String::from)
                    .unwrap_or_else(|| format_url_host(&s.ipv4));
                Some(format!("http://{host}:{}/checkpoint", s.app_port))
            })
            .collect()
    };
    let mut nodes_ok = 0u32;
    for url in app_urls {
        if matches!(http_request("POST", &url, &[], &[]), Ok((200, _, _))) {
            nodes_ok += 1;
        }
    }
    format!("{{\"nodes_checkpointed\":{nodes_ok}}}\n")
}

fn send_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let mut wire = Vec::with_capacity(128 + body.len());
    encode_response(
        status,
        content_type,
        body,
        false,
        Some("no-cache"),
        &mut wire,
    );
    let _ = stream.write_all(&wire);
    let _ = stream.flush();
}

fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BasePathMatch<'a> {
    Matched(&'a str),
    ExactPrefixRedirect(String),
    NotFound,
}

fn strip_base_path<'a>(base_path: &str, path: &'a str) -> BasePathMatch<'a> {
    if path == "/healthz" {
        return BasePathMatch::Matched("/healthz");
    }
    if base_path.is_empty() {
        return BasePathMatch::Matched(path);
    }
    if path == base_path {
        return BasePathMatch::ExactPrefixRedirect(format!("{base_path}/"));
    }
    if let Some(rest) = path.strip_prefix(base_path)
        && rest.starts_with('/')
    {
        return BasePathMatch::Matched(rest);
    }
    BasePathMatch::NotFound
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn extract_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        &authority[..=end]
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    (!host.is_empty()).then_some(host)
}

fn rewrite_url_host(url: &str, new_host: &str) -> String {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http://", r)
    } else {
        return url.to_owned();
    };
    let (authority, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let port = if authority.starts_with('[') {
        authority
            .find(']')
            .and_then(|end| authority[end + 1..].strip_prefix(':'))
    } else {
        authority.rsplit_once(':').map(|(_, p)| p)
    };
    let formatted_host = format_url_host(new_host);
    if let Some(port) = port {
        format!("{scheme}{formatted_host}:{port}{tail}")
    } else {
        format!("{scheme}{formatted_host}{tail}")
    }
}

/// Parsed HTTP/1.1 response tuple `(status, lowercase_headers, body_bytes)`.
type HttpResponse = (u16, BTreeMap<String, String>, Vec<u8>);

/// Minimal blocking HTTP/1.1 client for localhost / VPC polling backed by [`http1_core`].
fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    let parsed = ParsedUrl::parse(url).map_err(|e| format!("{e}"))?;
    if parsed.is_https {
        return Err(format!("only http:// supported directly: {url}"));
    }
    let addr: SocketAddr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", parsed.authority))?
        .next()
        .ok_or_else(|| format!("no addr for {}", parsed.authority))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, HTTP_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

    let head = encode_request_head(method, &parsed, headers, body.len())
        .map_err(|e| format!("encode req: {e}"))?;
    stream
        .write_all(&head)
        .map_err(|e| format!("write hdr: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }

    let mut decoder = Http1ResponseDecoder::new(method, MAX_HTTP_BODY);
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => {
                let resp = decoder.finish_eof().map_err(|e| format!("{e}"))?;
                return Ok((resp.status, resp.headers, resp.body));
            }
            Ok(n) => {
                if decoder.feed(&tmp[..n]).map_err(|e| format!("{e}"))? {
                    let resp = decoder.into_response().map_err(|e| format!("{e}"))?;
                    return Ok((resp.status, resp.headers, resp.body));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let resp = decoder.finish_eof().map_err(|err| format!("{err}"))?;
                return Ok((resp.status, resp.headers, resp.body));
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                let resp = decoder.finish_eof().map_err(|err| format!("{err}"))?;
                return Ok((resp.status, resp.headers, resp.body));
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    }
}

#[allow(dead_code)]
fn _keep_types_used(_: ClusterEventInspect, _: S3ActivityInspect) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tablet_id_from_s3_snapshot_keys() {
        assert_eq!(
            extract_tablet_id_from_key(
                "clusters/demo/tablets/tablet-0007/epoch-00000003-lsn-00000012.snap"
            ),
            Some(7)
        );
        assert_eq!(
            extract_tablet_id_from_key("clusters/demo/tablets/tablet-0015/"),
            Some(15)
        );
        assert_eq!(extract_tablet_id_from_key("clusters/demo/other.json"), None);
    }

    #[test]
    fn observer_state_serializes_and_loopback_http_client_works() {
        let state = ObserverState::default();
        let json = serde_json::to_string(&state).expect("serialize default ObserverState");
        assert!(json.contains("\"admin_prefix\":\"/_glommio\""));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                send_http(&mut s, "200 OK", "application/json", br#"{"ok":true}"#);
            }
        });
        let (code, hdrs, body) = http_request("GET", &format!("http://{addr}/test"), &[], &[])
            .expect("loopback HTTP request");
        server.join().expect("server thread");
        assert_eq!(code, 200);
        assert_eq!(
            hdrs.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(body, br#"{"ok":true}"#);
    }

    #[test]
    fn rewrites_private_admin_urls_to_public_eip_hosts() {
        assert_eq!(
            extract_url_host("http://172.31.28.245:9644"),
            Some("172.31.28.245")
        );
        assert_eq!(
            extract_url_host("http://13.48.10.20:9644/_glommio/cluster"),
            Some("13.48.10.20")
        );
        assert_eq!(
            rewrite_url_host("http://172.31.28.245:9644", "13.48.10.20"),
            "http://13.48.10.20:9644"
        );
        assert_eq!(
            rewrite_url_host("http://172.31.28.245:9644/_glommio", "13.48.10.20"),
            "http://13.48.10.20:9644/_glommio"
        );
        assert_eq!(extract_url_host("http://[::1]:9644/_glommio"), Some("[::1]"));
        assert_eq!(
            rewrite_url_host("http://[fd00::11]:9644/_glommio", "::1"),
            "http://[::1]:9644/_glommio"
        );
    }

    #[test]
    fn base_path_routing_supports_alb_subpath_and_root() {
        assert_eq!(normalize_base_path("/_observer/"), "/_observer");
        assert_eq!(normalize_base_path("_observer"), "/_observer");
        assert_eq!(normalize_base_path("/"), "");
        assert_eq!(strip_base_path("", "/api/stream"), BasePathMatch::Matched("/api/stream"));
        assert_eq!(
            strip_base_path("/_observer", "/_observer"),
            BasePathMatch::ExactPrefixRedirect(String::from("/_observer/"))
        );
        assert_eq!(
            strip_base_path("/_observer", "/_observer/"),
            BasePathMatch::Matched("/")
        );
        assert_eq!(
            strip_base_path("/_observer", "/_observer/api/stream"),
            BasePathMatch::Matched("/api/stream")
        );
        assert_eq!(
            strip_base_path("/_observer", "/healthz"),
            BasePathMatch::Matched("/healthz")
        );
        assert_eq!(
            strip_base_path("/_observer", "/kv/foo"),
            BasePathMatch::NotFound
        );
    }

    #[test]
    fn decodes_s3_discovery_manifests_for_ipv4_and_ipv6_admin_urls() {
        let entry_v4 = cluster_core::MembershipManifestEntry {
            node_id: 11,
            node_epoch: 1,
            az: String::from("eu-north-1a"),
            control_addr: "10.0.10.11:7948".parse().unwrap(),
            app_addr: "10.0.10.11:8080".parse().unwrap(),
            updated_unix_secs: 1_700_000_000,
        };
        let raw_v4 = cluster_core::encode_membership_entry(&entry_v4);
        let dec_v4 = cluster_core::decode_membership_entry(&raw_v4).expect("decode v4");
        assert_eq!(
            admin_url_from_manifest(&dec_v4, 9644),
            "http://10.0.10.11:9644"
        );

        let entry_v6 = cluster_core::MembershipManifestEntry {
            node_id: 22,
            node_epoch: 2,
            az: String::from("eu-north-1b"),
            control_addr: "[2001:db8::22]:7948".parse().unwrap(),
            app_addr: "[2001:db8::22]:8080".parse().unwrap(),
            updated_unix_secs: 1_700_000_005,
        };
        let raw_v6 = cluster_core::encode_membership_entry(&entry_v6);
        let dec_v6 = cluster_core::decode_membership_entry(&raw_v6).expect("decode v6");
        assert_eq!(
            admin_url_from_manifest(&dec_v6, 9644),
            "http://[2001:db8::22]:9644"
        );
    }
}

//! Pure `#![no_std]` cluster boot configuration parser for EC2 IMDSv2
//! `/latest/user-data` and local QEMU test harnesses.

use alloc::{string::String, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use glommio_cluster_inspect::{AdminConfig, DEFAULT_ADMIN_PORT, DEFAULT_ADMIN_PREFIX};

/// Default SWIM gossip UDP port.
pub const DEFAULT_SWIM_PORT: u16 = 7946;
/// Default Raft consensus and tablet handoff UDP port.
pub const DEFAULT_RAFT_PORT: u16 = 7947;
/// Default application HTTP/KV port.
pub const DEFAULT_APP_PORT: u16 = 8080;
/// Default number of virtual tablets across the cluster.
pub const DEFAULT_NUM_TABLETS: u32 = 16;

/// Seed peer descriptor parsed from `seeds=1@10.0.42.11:7946,...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedPeer {
    /// Expected node ID (`0` if unknown until first SWIM ping).
    pub node_id: u32,
    /// SWIM UDP socket address.
    pub swim_addr: SocketAddr,
}

/// Complete node configuration parsed from EC2 IMDSv2 `/latest/user-data`
/// (`key=value` lines) or constructed programmatically in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterBootConfig {
    /// Logical cluster name (also prefixes S3 snapshot keys).
    pub cluster_name: String,
    /// Optional explicit node ID (`None` derives from the node's IP last octet).
    pub node_id: Option<u32>,
    /// Optional explicit boot epoch (`None` derives from boot UTC Unix seconds).
    pub node_epoch: Option<u64>,
    /// Availability zone label (overridden by IMDSv2 placement metadata when empty).
    pub az: String,
    /// Local compute shard count advertised to `tablet-topology` (`>= 1`).
    pub num_shards: u16,
    /// Total virtual tablets in the cluster (must match across all nodes).
    pub num_tablets: u32,
    /// SWIM gossip UDP port.
    pub swim_port: u16,
    /// Raft consensus and migration UDP port.
    pub raft_port: u16,
    /// Application HTTP data-plane port.
    pub app_port: u16,
    /// Configurable admin HTTP endpoint placement and prefix.
    pub admin: AdminConfig,
    /// Initial Raft voter IDs (`empty` or excluding `node_id` joins as a non-voting learner).
    pub initial_voters: Vec<u32>,
    /// Seed SWIM peers for cluster discovery.
    pub seeds: Vec<SeedPeer>,
    /// Duration a peer must stay SWIM-`Unreachable` before Raft leader quarantines it.
    pub quarantine_grace: Duration,
    /// Interval between automatic S3 checkpoints for dirty tablets.
    pub s3_checkpoint_interval: Duration,
    /// Optional S3 endpoint URL (`http://...` or `https://s3.<region>.amazonaws.com`).
    pub s3_endpoint: String,
    /// Optional S3 bucket name for durable tablet checkpoints and cold-node hydration.
    pub s3_bucket: String,
    /// AWS SigV4 region for S3 signing (default `"eu-north-1"`).
    pub s3_region: String,
    /// Use path-style S3 URLs (`true` for MinIO / local S3, `false` for AWS virtual-host style).
    pub s3_path_style: bool,
    /// Optional static S3 access key (used only when IMDSv2 IAM role is not present).
    pub s3_static_access_key: Option<String>,
    /// Optional static S3 secret key (used only when IMDSv2 IAM role is not present).
    pub s3_static_secret_key: Option<String>,
}

impl Default for ClusterBootConfig {
    fn default() -> Self {
        Self {
            cluster_name: String::from("metal-demo"),
            node_id: None,
            node_epoch: None,
            az: String::from("local"),
            num_shards: 1,
            num_tablets: DEFAULT_NUM_TABLETS,
            swim_port: DEFAULT_SWIM_PORT,
            raft_port: DEFAULT_RAFT_PORT,
            app_port: DEFAULT_APP_PORT,
            admin: AdminConfig::default(),
            initial_voters: Vec::new(),
            seeds: Vec::new(),
            quarantine_grace: Duration::from_millis(2_500),
            s3_checkpoint_interval: Duration::from_secs(4),
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_region: String::from("eu-north-1"),
            s3_path_style: true,
            s3_static_access_key: None,
            s3_static_secret_key: None,
        }
    }
}

impl ClusterBootConfig {
    /// Parses newline-delimited `key=value` cluster configuration (ignoring blank
    /// lines and `#` comments) as supplied via EC2 IMDSv2 `/latest/user-data`.
    #[must_use]
    pub fn parse_user_data(raw: &str) -> Self {
        let mut cfg = Self::default();
        let mut admin_mode_str: Option<&str> = None;
        let mut admin_port: u16 = DEFAULT_ADMIN_PORT;
        let mut admin_prefix = String::from(DEFAULT_ADMIN_PREFIX);

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "cluster" | "cluster_name" if !val.is_empty() => {
                    cfg.cluster_name = String::from(val);
                }
                "node_id" => {
                    if let Ok(n) = val.parse::<u32>()
                        && n > 0
                    {
                        cfg.node_id = Some(n);
                    }
                }
                "node_epoch" => {
                    if let Ok(n) = val.parse::<u64>()
                        && n > 0
                    {
                        cfg.node_epoch = Some(n);
                    }
                }
                "az" if !val.is_empty() => cfg.az = String::from(val),
                "num_shards" => {
                    if let Ok(n) = val.parse::<u16>()
                        && n >= 1
                    {
                        cfg.num_shards = n;
                    }
                }
                "num_tablets" => {
                    if let Ok(n) = val.parse::<u32>()
                        && (1..=1024).contains(&n)
                    {
                        cfg.num_tablets = n;
                    }
                }
                "swim_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.swim_port = p;
                    }
                }
                "raft_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.raft_port = p;
                    }
                }
                "app_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        cfg.app_port = p;
                    }
                }
                "admin_mode" => admin_mode_str = Some(val),
                "admin_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        admin_port = p;
                    }
                }
                "admin_prefix" if !val.is_empty() => admin_prefix = String::from(val),
                "initial_voters" => {
                    cfg.initial_voters.clear();
                    for tok in val.split(',') {
                        if let Ok(id) = tok.trim().parse::<u32>()
                            && id > 0
                            && !cfg.initial_voters.contains(&id)
                        {
                            cfg.initial_voters.push(id);
                        }
                    }
                    cfg.initial_voters.sort_unstable();
                }
                "seeds" => {
                    cfg.seeds.clear();
                    for tok in val.split(',') {
                        if let Some(seed) = parse_seed_peer(tok.trim(), cfg.swim_port) {
                            cfg.seeds.push(seed);
                        }
                    }
                }
                "quarantine_grace_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 200
                    {
                        cfg.quarantine_grace = Duration::from_millis(ms);
                    }
                }
                "s3_checkpoint_interval_ms" => {
                    if let Ok(ms) = val.parse::<u64>()
                        && ms >= 200
                    {
                        cfg.s3_checkpoint_interval = Duration::from_millis(ms);
                    }
                }
                "s3_endpoint" => cfg.s3_endpoint = String::from(val),
                "s3_bucket" => cfg.s3_bucket = String::from(val),
                "s3_region" if !val.is_empty() => cfg.s3_region = String::from(val),
                "s3_path_style" => {
                    cfg.s3_path_style = matches!(val, "1" | "true" | "yes" | "TRUE");
                }
                "s3_static_ak" if !val.is_empty() => {
                    cfg.s3_static_access_key = Some(String::from(val));
                }
                "s3_static_sk" if !val.is_empty() => {
                    cfg.s3_static_secret_key = Some(String::from(val));
                }
                _ => {}
            }
        }

        cfg.admin = match admin_mode_str {
            Some("shared") => AdminConfig::shared(admin_prefix),
            Some("disabled") => AdminConfig::disabled(),
            _ => AdminConfig::dedicated(admin_port, admin_prefix),
        };
        if cfg.admin.validate().is_err() {
            cfg.admin = AdminConfig::default();
        }
        cfg
    }

    /// Resolves this node's numeric ID from `self.node_id` or the last octet of `local_ip`.
    #[must_use]
    pub fn resolve_node_id(&self, local_ip: IpAddr) -> u32 {
        self.node_id
            .unwrap_or_else(|| default_node_id_for_ip(local_ip))
    }

    /// Returns `true` if S3 checkpointing and hydration are configured.
    #[must_use]
    pub fn s3_enabled(&self) -> bool {
        !self.s3_endpoint.is_empty() && !self.s3_bucket.is_empty()
    }
}

fn default_node_id_for_ip(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4.octets()[3]).max(1),
        IpAddr::V6(v6) => u32::from(v6.octets()[15]).max(1),
    }
}

fn parse_seed_peer(tok: &str, default_port: u16) -> Option<SeedPeer> {
    if tok.is_empty() {
        return None;
    }
    let (node_id, host_port) = if let Some((id_str, rest)) = tok.split_once('@') {
        (id_str.parse::<u32>().ok()?, rest)
    } else {
        (0, tok)
    };
    let (ip, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (addr_str, tail) = rest.split_once(']')?;
        let ip = IpAddr::V6(addr_str.parse::<Ipv6Addr>().ok()?);
        let port = if tail.is_empty() {
            default_port
        } else {
            let p = tail.strip_prefix(':')?;
            p.parse::<u16>().ok()?
        };
        (ip, port)
    } else if let Ok(v6) = host_port.parse::<Ipv6Addr>() {
        (IpAddr::V6(v6), default_port)
    } else if let Some((ip_str, p)) = host_port.rsplit_once(':') {
        let ip = IpAddr::V4(ip_str.parse::<Ipv4Addr>().ok()?);
        (ip, p.parse::<u16>().ok()?)
    } else {
        let ip = IpAddr::V4(host_port.parse::<Ipv4Addr>().ok()?);
        (ip, default_port)
    };
    let resolved_id = if node_id > 0 {
        node_id
    } else {
        default_node_id_for_ip(ip)
    };
    Some(SeedPeer {
        node_id: resolved_id,
        swim_addr: SocketAddr::new(ip, port),
    })
}

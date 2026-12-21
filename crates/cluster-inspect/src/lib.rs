//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` cluster
//! inspection schema, configurable admin endpoint layout ([`AdminConfig`]), and
//! Prometheus exposition formatter shared between bare-metal Glommio unikernels,
//! optional host/Linux clusters, and the Flink-inspired cluster observer UI.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Current wire schema version emitted in [`ClusterInspectSnapshot::schema_version`].
pub const CLUSTER_INSPECT_SCHEMA_VERSION: u32 = 1;

/// Default dedicated internal admin HTTP port (isolated from application traffic).
pub const DEFAULT_ADMIN_PORT: u16 = 9644;

/// Default namespaced admin HTTP path prefix avoiding collisions with user APIs.
pub const DEFAULT_ADMIN_PREFIX: &str = "/_glommio";

/// Controls how (or whether) a cluster node exposes its admin HTTP endpoints
/// (`cluster`, `metrics`, and `health`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminMode {
    /// Listen on a dedicated internal management port isolated from application traffic.
    DedicatedPort {
        /// Internal admin TCP port (default `9644`).
        port: u16,
    },
    /// Serve admin routes under [`AdminConfig::prefix`] on the application HTTP listener.
    SharedPort,
    /// Disable admin HTTP endpoints completely.
    Disabled,
}

impl Default for AdminMode {
    fn default() -> Self {
        Self::DedicatedPort {
            port: DEFAULT_ADMIN_PORT,
        }
    }
}

/// Configurable admin listener mode and URL path prefix so cluster inspection
/// and `/metrics` never collide with application routes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminConfig {
    /// Listener placement (`DedicatedPort`, `SharedPort`, or `Disabled`).
    pub mode: AdminMode,
    /// Leading-slash path prefix (default `"/_glommio"`).
    pub prefix: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            mode: AdminMode::default(),
            prefix: String::from(DEFAULT_ADMIN_PREFIX),
        }
    }
}

impl AdminConfig {
    /// Builds a dedicated-port admin configuration with the given `port` and `prefix`.
    #[must_use]
    pub fn dedicated(port: u16, prefix: impl Into<String>) -> Self {
        Self {
            mode: AdminMode::DedicatedPort { port },
            prefix: normalize_prefix(&prefix.into()),
        }
    }

    /// Builds a shared-port admin configuration under `prefix`.
    #[must_use]
    pub fn shared(prefix: impl Into<String>) -> Self {
        Self {
            mode: AdminMode::SharedPort,
            prefix: normalize_prefix(&prefix.into()),
        }
    }

    /// Disables admin HTTP endpoints completely.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            mode: AdminMode::Disabled,
            prefix: String::from(DEFAULT_ADMIN_PREFIX),
        }
    }

    /// Validates port non-zero (when dedicated) and prefix syntax.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let AdminMode::DedicatedPort { port: 0 } = self.mode {
            return Err("dedicated admin port must be non-zero");
        }
        if !matches!(self.mode, AdminMode::Disabled) {
            if !self.prefix.starts_with('/') {
                return Err("admin prefix must start with '/'");
            }
            if self
                .prefix
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
            {
                return Err("admin prefix contains invalid characters");
            }
        }
        Ok(())
    }

    /// Returns the active admin port given the node's application HTTP port,
    /// or `None` when [`AdminMode::Disabled`].
    #[must_use]
    pub const fn effective_port(&self, app_port: u16) -> Option<u16> {
        match self.mode {
            AdminMode::DedicatedPort { port } => Some(port),
            AdminMode::SharedPort => Some(app_port),
            AdminMode::Disabled => None,
        }
    }

    /// Returns the normalized prefix without trailing slash (or `""` for root `"/"`).
    #[must_use]
    pub fn normalized_prefix(&self) -> &str {
        let trimmed = self.prefix.trim_end_matches('/');
        if trimmed.is_empty() { "" } else { trimmed }
    }

    /// Full path for the JSON cluster inspection endpoint (default `"/_glommio/cluster"`).
    #[must_use]
    pub fn cluster_path(&self) -> String {
        format!("{}/cluster", self.normalized_prefix())
    }

    /// Full path for the Prometheus metrics endpoint (default `"/_glommio/metrics"`).
    #[must_use]
    pub fn metrics_path(&self) -> String {
        format!("{}/metrics", self.normalized_prefix())
    }

    /// Full path for the admin health probe endpoint (default `"/_glommio/health"`).
    #[must_use]
    pub fn health_path(&self) -> String {
        format!("{}/health", self.normalized_prefix())
    }

    /// Classifies an incoming HTTP request path against this admin configuration.
    #[must_use]
    pub fn match_route(&self, path: &str) -> Option<AdminRoute> {
        if matches!(self.mode, AdminMode::Disabled) {
            return None;
        }
        let base = self.normalized_prefix();
        let rest = path.strip_prefix(base)?;
        match rest {
            "/cluster" => Some(AdminRoute::Cluster),
            "/metrics" => Some(AdminRoute::Metrics),
            "/health" => Some(AdminRoute::Health),
            _ => None,
        }
    }
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return String::from("/");
    }
    let no_trail = trimmed.trim_end_matches('/');
    if no_trail.starts_with('/') {
        String::from(no_trail)
    } else {
        format!("/{no_trail}")
    }
}

/// Matched admin HTTP route returned by [`AdminConfig::match_route`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRoute {
    /// JSON [`ClusterInspectSnapshot`] (`<prefix>/cluster`).
    Cluster,
    /// Prometheus exposition text (`<prefix>/metrics`).
    Metrics,
    /// Lightweight JSON liveness response (`<prefix>/health`).
    Health,
}

/// Replicated Raft consensus state snapshot for one node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftInspectState {
    /// `"Leader"`, `"Follower"`, or `"Candidate"`.
    pub role: String,
    /// Current Raft election term.
    pub term: u64,
    /// Known leader node ID, if any.
    pub leader_id: Option<u32>,
    /// Highest committed 1-based Raft log index.
    pub commit_index: u64,
    /// Highest applied 1-based Raft log index.
    pub last_applied: u64,
    /// Latest compacted Raft snapshot index (`0` if none).
    pub snapshot_index: u64,
    /// Current sorted Raft voting quorum.
    pub voters: Vec<u32>,
    /// `true` if this node is a voting member of the quorum.
    pub is_voter: bool,
    /// `true` if this node joined as a learner and is awaiting its initial `InstallSnapshot`.
    pub awaiting_snapshot: bool,
}

/// SWIM gossip membership record for one cluster member.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SwimMemberInspect {
    /// Cluster node identifier.
    pub node_id: u32,
    /// Monotonic boot epoch of this node incarnation.
    pub node_epoch: u64,
    /// SWIM UDP socket address (`ip:port`).
    pub swim_addr: String,
    /// Admin HTTP base URL (`http://ip:admin_port`) for observer discovery, if enabled.
    pub admin_base_url: Option<String>,
    /// SWIM status (`"Alive"`, `"Suspect"`, `"Unreachable"`, or `"Quarantined"`).
    pub status: String,
    /// Monotonic SWIM incarnation number.
    pub incarnation: u64,
    /// Local compute shard count advertised by this node.
    pub num_shards: u16,
    /// Current Phi-accrual suspicion score (`None` for the local node or before first heartbeat).
    pub phi: Option<f64>,
}

/// Ownership, migration, and S3 checkpoint state for one virtual tablet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletInspect {
    /// Virtual tablet identifier (`0..num_tablets`).
    pub tablet_id: u32,
    /// Authoritative owning node ID.
    pub owner_node: u32,
    /// Owning shard index on `owner_node`.
    pub owner_shard: u16,
    /// Monotonic ownership fencing epoch.
    pub epoch: u64,
    /// `"Active"`, `"Draining"`, or `"Hydrating"`.
    pub state: String,
    /// Destination node ID while in Phase 1 `Draining`, if migrating.
    pub migrating_to: Option<u32>,
    /// Number of keys currently stored in this tablet (populated on the owning node).
    pub key_count: u64,
    /// Local monotonic mutation sequence number (populated on the owning node).
    pub lsn: u64,
    /// Latest S3 snapshot object key written or hydrated for this tablet, if any.
    pub last_s3_key: Option<String>,
    /// Normalized ETag of `last_s3_key`, if any.
    pub last_s3_etag: Option<String>,
}

/// Local NVMe / block WAL telemetry reported by a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeInspect {
    /// `true` if a local NVMe / VirtIO block device is attached for durable WAL.
    pub enabled: bool,
    /// Total CRC32C WAL frames persisted since boot (including recovered frames).
    pub wal_frames: u64,
    /// Total WAL payload bytes persisted since boot.
    pub wal_bytes: u64,
    /// Last durable FUA / flush write latency in microseconds.
    pub last_fua_us: u64,
    /// Peak observed durable FUA / flush write latency in microseconds.
    pub max_fua_us: u64,
}

/// Single recent S3 upload, download, or prefix-list operation observed on a node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ActivityInspect {
    /// Node-local monotonic sequence number.
    pub seq: u64,
    /// Node monotonic uptime in milliseconds when the operation completed.
    pub uptime_ms: u64,
    /// `"PUT"`, `"GET"`, or `"LIST"`.
    pub op: String,
    /// Associated virtual tablet ID, if applicable.
    pub tablet_id: Option<u32>,
    /// S3 object key or prefix.
    pub key: String,
    /// Payload size in bytes.
    pub bytes: u64,
    /// End-to-end HTTP/TLS round-trip duration in milliseconds.
    pub latency_ms: u64,
    /// `true` if the S3 call succeeded.
    pub ok: bool,
    /// Normalized S3 ETag on success, if returned.
    pub etag: Option<String>,
    /// Error summary on failure.
    pub error: Option<String>,
}

/// Timestamped cluster lifecycle transition emitted into the observer timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterEventInspect {
    /// Node-local monotonic event sequence number.
    pub seq: u64,
    /// Node monotonic uptime in milliseconds.
    pub uptime_ms: u64,
    /// Machine-readable category (`"swim"`, `"raft"`, `"migration"`, `"s3"`, `"boot"`).
    pub kind: String,
    /// Concise human-readable description.
    pub message: String,
}

/// Complete point-in-time cluster and node inspection document served at
/// `<admin_prefix>/cluster` (`application/json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClusterInspectSnapshot {
    /// Wire schema version ([`CLUSTER_INSPECT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Logical cluster name.
    pub cluster_name: String,
    /// Local node identifier.
    pub node_id: u32,
    /// Local monotonic boot epoch.
    pub node_epoch: u64,
    /// CPU architecture label (`"x86_64"`, `"aarch64"`, or `"sim"`).
    pub arch: String,
    /// Availability zone or environment tag (e.g. `"eu-north-1a"` or `"qemu-local"`).
    pub az: String,
    /// Node IPv4 address string.
    pub ipv4: String,
    /// Application HTTP port.
    pub app_port: u16,
    /// Effective admin HTTP port (`0` when disabled).
    pub admin_port: u16,
    /// Configured admin HTTP path prefix.
    pub admin_prefix: String,
    /// SWIM UDP gossip port.
    pub swim_port: u16,
    /// Raft / migration UDP port.
    pub raft_port: u16,
    /// Monotonic node uptime in milliseconds.
    pub uptime_ms: u64,
    /// Calibrated UTC Unix wall-clock seconds.
    pub unix_secs: u64,
    /// Active compute cores / shards on this node.
    pub cores: u16,
    /// NIC driver label (`"aws-ena"`, `"virtio-net"`, or `"sim"`).
    pub nic_driver: String,
    /// Configured S3 bucket name (empty when S3 is disabled).
    pub s3_bucket: String,
    /// Configured S3 endpoint URL (empty when S3 is disabled).
    pub s3_endpoint: String,
    /// Replicated Raft consensus state.
    pub raft: RaftInspectState,
    /// SWIM cluster membership view (including this node).
    pub members: Vec<SwimMemberInspect>,
    /// Monotonic `tablet-topology` routing epoch.
    pub topology_epoch: u64,
    /// Total number of virtual tablets in the cluster.
    pub num_tablets: u32,
    /// Full virtual-tablet ownership and migration table.
    pub tablets: Vec<TabletInspect>,
    /// Local NVMe / block WAL durability stats.
    pub nvme: NvmeInspect,
    /// Bounded recent S3 operations executed by this node.
    pub s3_ops: Vec<S3ActivityInspect>,
    /// Bounded recent cluster lifecycle events observed by this node.
    pub events: Vec<ClusterEventInspect>,
    /// Total NIC RX packets observed on this node.
    pub net_rx_packets: u64,
    /// Total NIC TX packets observed on this node.
    pub net_tx_packets: u64,
    /// Total NIC TX drops observed on this node.
    pub net_tx_drops: u64,
    /// Total application HTTP requests served on this node.
    pub app_requests: u64,
}

/// Formats [`ClusterInspectSnapshot`] into standard Prometheus text exposition
/// format (`text/plain; version=0.0.4`).
#[must_use]
pub fn format_prometheus_metrics(snap: &ClusterInspectSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let owned = snap
        .tablets
        .iter()
        .filter(|t| t.owner_node == snap.node_id && t.state == "Active")
        .count();
    let draining = snap
        .tablets
        .iter()
        .filter(|t| t.state == "Draining")
        .count();
    let hydrating = snap
        .tablets
        .iter()
        .filter(|t| t.state == "Hydrating")
        .count();
    let alive = snap.members.iter().filter(|m| m.status == "Alive").count();
    let is_leader = u8::from(snap.raft.role == "Leader");
    let s3_ok = snap.s3_ops.iter().filter(|o| o.ok).count();
    let s3_err = snap.s3_ops.iter().filter(|o| !o.ok).count();

    let _ = writeln!(out, "# TYPE glommio_cluster_uptime_ms counter");
    let _ = writeln!(out, "glommio_cluster_uptime_ms {}", snap.uptime_ms);
    let _ = writeln!(out, "# TYPE glommio_raft_term gauge");
    let _ = writeln!(out, "glommio_raft_term {}", snap.raft.term);
    let _ = writeln!(out, "# TYPE glommio_raft_is_leader gauge");
    let _ = writeln!(out, "glommio_raft_is_leader {is_leader}");
    let _ = writeln!(out, "# TYPE glommio_raft_commit_index counter");
    let _ = writeln!(out, "glommio_raft_commit_index {}", snap.raft.commit_index);
    let _ = writeln!(out, "# TYPE glommio_raft_voters gauge");
    let _ = writeln!(out, "glommio_raft_voters {}", snap.raft.voters.len());
    let _ = writeln!(out, "# TYPE glommio_swim_members_alive gauge");
    let _ = writeln!(out, "glommio_swim_members_alive {alive}");
    let _ = writeln!(out, "# TYPE glommio_topology_epoch gauge");
    let _ = writeln!(out, "glommio_topology_epoch {}", snap.topology_epoch);
    let _ = writeln!(out, "# TYPE glommio_tablets_owned gauge");
    let _ = writeln!(out, "glommio_tablets_owned {owned}");
    let _ = writeln!(out, "# TYPE glommio_tablets_draining gauge");
    let _ = writeln!(out, "glommio_tablets_draining {draining}");
    let _ = writeln!(out, "# TYPE glommio_tablets_hydrating gauge");
    let _ = writeln!(out, "glommio_tablets_hydrating {hydrating}");
    let _ = writeln!(out, "# TYPE glommio_nvme_wal_frames_total counter");
    let _ = writeln!(
        out,
        "glommio_nvme_wal_frames_total {}",
        snap.nvme.wal_frames
    );
    let _ = writeln!(out, "# TYPE glommio_nvme_fua_last_us gauge");
    let _ = writeln!(out, "glommio_nvme_fua_last_us {}", snap.nvme.last_fua_us);
    let _ = writeln!(out, "# TYPE glommio_s3_recent_ok gauge");
    let _ = writeln!(out, "glommio_s3_recent_ok {s3_ok}");
    let _ = writeln!(out, "# TYPE glommio_s3_recent_err gauge");
    let _ = writeln!(out, "glommio_s3_recent_err {s3_err}");
    let _ = writeln!(out, "# TYPE glommio_net_rx_packets_total counter");
    let _ = writeln!(out, "glommio_net_rx_packets_total {}", snap.net_rx_packets);
    let _ = writeln!(out, "# TYPE glommio_net_tx_packets_total counter");
    let _ = writeln!(out, "glommio_net_tx_packets_total {}", snap.net_tx_packets);
    let _ = writeln!(out, "# TYPE glommio_net_tx_drops_total counter");
    let _ = writeln!(out, "glommio_net_tx_drops_total {}", snap.net_tx_drops);
    let _ = writeln!(out, "# TYPE glommio_app_requests_total counter");
    let _ = writeln!(out, "glommio_app_requests_total {}", snap.app_requests);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_config_routes_dedicated_shared_custom_prefix_and_disabled() {
        let def = AdminConfig::default();
        assert!(def.validate().is_ok());
        assert_eq!(def.effective_port(8080), Some(9644));
        assert_eq!(def.cluster_path(), "/_glommio/cluster");
        assert_eq!(def.metrics_path(), "/_glommio/metrics");
        assert_eq!(def.health_path(), "/_glommio/health");
        assert_eq!(
            def.match_route("/_glommio/cluster"),
            Some(AdminRoute::Cluster)
        );
        assert_eq!(
            def.match_route("/_glommio/metrics"),
            Some(AdminRoute::Metrics)
        );
        assert_eq!(
            def.match_route("/_glommio/health"),
            Some(AdminRoute::Health)
        );
        assert_eq!(def.match_route("/api/cluster"), None);

        let custom = AdminConfig::shared("/ops/internal/");
        assert!(custom.validate().is_ok());
        assert_eq!(custom.effective_port(8080), Some(8080));
        assert_eq!(custom.cluster_path(), "/ops/internal/cluster");
        assert_eq!(
            custom.match_route("/ops/internal/cluster"),
            Some(AdminRoute::Cluster)
        );

        let root = AdminConfig::dedicated(9100, "/");
        assert_eq!(root.cluster_path(), "/cluster");
        assert_eq!(root.match_route("/metrics"), Some(AdminRoute::Metrics));

        let disabled = AdminConfig::disabled();
        assert!(disabled.validate().is_ok());
        assert_eq!(disabled.effective_port(8080), None);
        assert_eq!(disabled.match_route("/_glommio/cluster"), None);

        let bad_port = AdminConfig::dedicated(0, "/_glommio");
        assert!(bad_port.validate().is_err());
    }
}

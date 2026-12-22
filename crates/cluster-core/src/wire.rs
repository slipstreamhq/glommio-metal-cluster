//! Pure `#![no_std]` CRC32C-verified binary wire codecs for SWIM gossip UDP
//! (`:7946`), Raft consensus + tablet migration RPCs (`:7947`), and durable
//! Raft `PersistentState` NVMe serialization.

use alloc::{string::String, vec::Vec};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use journal_core::crc32c;
use raft_fsm::{EntryPayload, LogEntry, PersistentState, RaftSnapshot};
use swim_gossip::{MemberRecord, MemberStatus};
use tablet_topology::{
    NodeSlotInfo, RouteEpoch, TabletId, TabletMigration, TabletOwner, TabletTable, TopologyCommand,
    TopologySnapshot,
};

const WIRE_MAGIC_V1: [u8; 4] = *b"GMC1";
const WIRE_MAGIC_V2: [u8; 4] = *b"GMC2";
const MAX_WIRE_STRING_BYTES: usize = 512;
const MAX_WIRE_ITEMS: usize = 2048;

/// Peer metadata carried inside every SWIM [`MemberRecord`] so every node and
/// observer learns peer Raft, app, and admin ports via gossip with zero static tables.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PeerMeta {
    /// Local compute shard count advertised by this node.
    pub num_shards: u16,
    /// Raft/migration UDP port.
    pub raft_port: u16,
    /// Effective admin HTTP port (`0` when disabled).
    pub admin_port: u16,
    /// Application HTTP port.
    pub app_port: u16,
}

/// SWIM gossip UDP wire message exchanged on `swim_port` (`:7946`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwimWireMsg {
    /// Direct SWIM liveness probe carrying a bounded gossip digest.
    Ping {
        /// Probe sequence number.
        seq: u64,
        /// Sender's own [`MemberRecord`].
        sender: MemberRecord<u32, PeerMeta>,
        /// Piggybacked membership digest.
        digest: Vec<MemberRecord<u32, PeerMeta>>,
    },
    /// Direct reply to [`Self::Ping`].
    Ack {
        /// Matching probe sequence number.
        seq: u64,
        /// Responder's own [`MemberRecord`].
        sender: MemberRecord<u32, PeerMeta>,
        /// Piggybacked membership digest.
        digest: Vec<MemberRecord<u32, PeerMeta>>,
    },
    /// Indirect probe request asking a proxy peer to ping `target`.
    PingReq {
        /// Probe sequence number.
        seq: u64,
        /// Original requester node ID.
        requester_id: u32,
        /// Original requester SWIM UDP address.
        requester_addr: SocketAddr,
        /// Suspected target node ID.
        target_id: u32,
        /// Suspected target SWIM UDP address.
        target_addr: SocketAddr,
    },
    /// Indirect probe result returned from proxy back to requester.
    PingReqAck {
        /// Matching probe sequence number.
        seq: u64,
        /// Probed target node ID.
        target_id: u32,
        /// Observed boot epoch of `target_id`.
        target_epoch: u64,
        /// `true` if the target responded alive.
        ok: bool,
    },
}

/// Raft consensus and tablet-handoff UDP wire message exchanged on `raft_port` (`:7947`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaftWireMsg {
    /// Raft `RequestVote` RPC.
    RequestVote {
        /// Candidate's current term.
        term: u64,
        /// Candidate node ID.
        candidate_id: u32,
        /// Candidate's last log index.
        last_log_index: u64,
        /// Candidate's last log term.
        last_log_term: u64,
    },
    /// Raft `RequestVote` reply.
    RequestVoteResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if vote was granted.
        vote_granted: bool,
    },
    /// Raft `AppendEntries` heartbeat or replication batch.
    AppendEntries {
        /// Leader's current term.
        term: u64,
        /// Leader node ID.
        leader_id: u32,
        /// Index immediately preceding `entries`.
        prev_log_index: u64,
        /// Term at `prev_log_index`.
        prev_log_term: u64,
        /// Replicated log entries.
        entries: Vec<LogEntry<TopologyCommand<u32>, u32>>,
        /// Leader's committed log index.
        leader_commit: u64,
    },
    /// Raft `AppendEntries` reply.
    AppendEntriesResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if log prefix matched.
        success: bool,
        /// Highest matched index (or backtrack hint).
        match_index: u64,
    },
    /// Raft `InstallSnapshot` RPC carrying a full committed [`TopologySnapshot`].
    InstallSnapshot {
        /// Leader's current term.
        term: u64,
        /// Leader node ID.
        leader_id: u32,
        /// Complete committed Raft topology snapshot.
        snapshot: RaftSnapshot<TopologySnapshot<u32>, u32>,
    },
    /// Raft `InstallSnapshot` reply.
    InstallSnapshotResp {
        /// Responder's node ID.
        from: u32,
        /// Responder's current term.
        term: u64,
        /// `true` if snapshot was installed or already superseded.
        success: bool,
        /// Follower's resulting matched log index.
        match_index: u64,
    },
    /// Sent by a newly booted learner requesting admission and tablet placement.
    JoinRequest {
        /// Joining node ID.
        node_id: u32,
        /// Joining node's monotonic boot epoch.
        node_epoch: u64,
        /// Joining node's SWIM UDP socket address.
        swim_addr: SocketAddr,
        /// Joining node's advertised ports and shard count.
        meta: PeerMeta,
    },
    /// Sent by an outgoing tablet owner after flushing its final S3 checkpoint during Phase 1 drain.
    DrainComplete {
        /// Outgoing owner node ID.
        from: u32,
        /// Drained virtual tablet ID.
        tablet_id: u32,
        /// Exact Phase 1 `drain_epoch` completed.
        drain_epoch: u64,
        /// S3 snapshot object key written before drain completion.
        s3_key: String,
    },
}

struct Writer(Vec<u8>);

impl Writer {
    fn new(cap: usize) -> Self {
        let mut v = Vec::with_capacity(cap + 8);
        v.extend_from_slice(&WIRE_MAGIC_V2);
        Self(v)
    }

    fn new_v1(cap: usize) -> Self {
        let mut v = Vec::with_capacity(cap + 8);
        v.extend_from_slice(&WIRE_MAGIC_V1);
        Self(v)
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = bytes.len().min(MAX_WIRE_STRING_BYTES) as u16;
        self.u16(len);
        self.0.extend_from_slice(&bytes[..usize::from(len)]);
    }

    fn sock_addr(&mut self, addr: SocketAddr) {
        match addr {
            SocketAddr::V4(v4) => {
                self.u8(4);
                self.0.extend_from_slice(&v4.ip().octets());
                self.u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                self.u8(6);
                self.0.extend_from_slice(&v6.ip().octets());
                self.u16(v6.port());
            }
        }
    }

    fn peer_meta(&mut self, m: PeerMeta) {
        self.u16(m.num_shards);
        self.u16(m.raft_port);
        self.u16(m.admin_port);
        self.u16(m.app_port);
    }

    fn member(&mut self, rec: &MemberRecord<u32, PeerMeta>) {
        self.u32(rec.node_id);
        self.u64(rec.node_epoch);
        self.sock_addr(rec.addr);
        self.peer_meta(rec.meta);
        self.u8(rec.status as u8);
        self.u64(rec.incarnation);
    }

    fn topology_cmd(&mut self, cmd: &TopologyCommand<u32>) {
        match *cmd {
            TopologyCommand::Noop => self.u8(0),
            TopologyCommand::RegisterNode {
                node_id,
                num_shards,
            } => {
                self.u8(1);
                self.u32(node_id);
                self.u16(num_shards);
            }
            TopologyCommand::QuarantineNode {
                node_id,
                node_epoch,
            } => {
                self.u8(2);
                self.u32(node_id);
                self.u64(node_epoch);
            }
            TopologyCommand::BeginMigration {
                tablet,
                to_node,
                to_shard,
            } => {
                self.u8(3);
                self.u32(tablet.as_u32());
                self.u32(to_node);
                self.u16(to_shard);
            }
            TopologyCommand::CommitMigration {
                tablet,
                drain_epoch,
            } => {
                self.u8(4);
                self.u32(tablet.as_u32());
                self.u64(drain_epoch.as_u64());
            }
            TopologyCommand::AbortMigration {
                tablet,
                drain_epoch,
            } => {
                self.u8(5);
                self.u32(tablet.as_u32());
                self.u64(drain_epoch.as_u64());
            }
        }
    }

    fn log_entry(&mut self, e: &LogEntry<TopologyCommand<u32>, u32>) {
        self.u64(e.term);
        self.u64(e.index);
        match &e.payload {
            EntryPayload::Noop => self.u8(0),
            EntryPayload::Command(cmd) => {
                self.u8(1);
                self.topology_cmd(cmd);
            }
            EntryPayload::AddVoter(n) => {
                self.u8(2);
                self.u32(*n);
            }
            EntryPayload::RemoveVoter(n) => {
                self.u8(3);
                self.u32(*n);
            }
        }
    }

    fn topology_snapshot(&mut self, snap: &TopologySnapshot<u32>) {
        self.u64(snap.table.topology_epoch().as_u64());
        let owners = snap.table.owners();
        self.u16(owners.len() as u16);
        for o in owners {
            self.u32(o.node);
            self.u16(o.shard);
            self.u64(o.epoch.as_u64());
        }
        self.u16(snap.draining.len() as u16);
        for m in &snap.draining {
            self.u32(m.tablet.as_u32());
            self.u32(m.from_node);
            self.u16(m.from_shard);
            self.u32(m.to_node);
            self.u16(m.to_shard);
            self.u64(m.drain_epoch.as_u64());
            self.u64(m.target_epoch.as_u64());
        }
        self.u16(snap.nodes.len() as u16);
        for n in &snap.nodes {
            self.u32(n.node_id);
            self.u16(n.num_shards);
            self.u8(u8::from(n.active));
            match n.quarantined_epoch {
                Some(ep) => {
                    self.u8(1);
                    self.u64(ep);
                }
                None => self.u8(0),
            }
        }
        self.u64(snap.next_epoch);
    }

    fn raft_snapshot(&mut self, snap: &RaftSnapshot<TopologySnapshot<u32>, u32>) {
        self.u64(snap.last_included_index);
        self.u64(snap.last_included_term);
        self.u16(snap.voters.len() as u16);
        for &v in &snap.voters {
            self.u32(v);
        }
        self.topology_snapshot(&snap.data);
    }

    fn finish(mut self) -> Vec<u8> {
        let crc = crc32c(&self.0);
        self.0.extend_from_slice(&crc.to_le_bytes());
        self.0
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    v2: bool,
}

impl<'a> Reader<'a> {
    fn verify_frame(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 9 {
            return None;
        }
        let v2 = if raw[..4] == WIRE_MAGIC_V2 {
            true
        } else if raw[..4] == WIRE_MAGIC_V1 {
            false
        } else {
            return None;
        };
        let body_len = raw.len() - 4;
        let expected_crc = u32::from_le_bytes(raw[body_len..].try_into().ok()?);
        if crc32c(&raw[..body_len]) != expected_crc {
            return None;
        }
        Some(Self {
            buf: &raw[..body_len],
            pos: 4,
            v2,
        })
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn str(&mut self) -> Option<String> {
        let len = usize::from(self.u16()?);
        if len > MAX_WIRE_STRING_BYTES {
            return None;
        }
        let bytes = self.take(len)?;
        Some(String::from(core::str::from_utf8(bytes).ok()?))
    }

    fn sock_addr(&mut self) -> Option<SocketAddr> {
        if !self.v2 {
            let ip = self.take(4)?;
            let port = self.u16()?;
            return Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                port,
            )));
        }
        match self.u8()? {
            4 => {
                let ip = self.take(4)?;
                let port = self.u16()?;
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                    port,
                )))
            }
            6 => {
                let ip = self.take(16)?;
                let octets: [u8; 16] = ip.try_into().ok()?;
                let port = self.u16()?;
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                )))
            }
            _ => None,
        }
    }

    fn peer_meta(&mut self) -> Option<PeerMeta> {
        Some(PeerMeta {
            num_shards: self.u16()?,
            raft_port: self.u16()?,
            admin_port: self.u16()?,
            app_port: self.u16()?,
        })
    }

    fn member(&mut self) -> Option<MemberRecord<u32, PeerMeta>> {
        let node_id = self.u32()?;
        let node_epoch = self.u64()?;
        let addr = self.sock_addr()?;
        let meta = self.peer_meta()?;
        let status = MemberStatus::from_u8(self.u8()?)?;
        let incarnation = self.u64()?;
        Some(MemberRecord {
            node_id,
            node_epoch,
            addr,
            meta,
            status,
            incarnation,
        })
    }

    fn topology_cmd(&mut self) -> Option<TopologyCommand<u32>> {
        match self.u8()? {
            0 => Some(TopologyCommand::Noop),
            1 => Some(TopologyCommand::RegisterNode {
                node_id: self.u32()?,
                num_shards: self.u16()?,
            }),
            2 => Some(TopologyCommand::QuarantineNode {
                node_id: self.u32()?,
                node_epoch: self.u64()?,
            }),
            3 => Some(TopologyCommand::BeginMigration {
                tablet: TabletId(self.u32()?),
                to_node: self.u32()?,
                to_shard: self.u16()?,
            }),
            4 => Some(TopologyCommand::CommitMigration {
                tablet: TabletId(self.u32()?),
                drain_epoch: RouteEpoch(self.u64()?),
            }),
            5 => Some(TopologyCommand::AbortMigration {
                tablet: TabletId(self.u32()?),
                drain_epoch: RouteEpoch(self.u64()?),
            }),
            _ => None,
        }
    }

    fn log_entry(&mut self) -> Option<LogEntry<TopologyCommand<u32>, u32>> {
        let term = self.u64()?;
        let index = self.u64()?;
        let payload = match self.u8()? {
            0 => EntryPayload::Noop,
            1 => EntryPayload::Command(self.topology_cmd()?),
            2 => EntryPayload::AddVoter(self.u32()?),
            3 => EntryPayload::RemoveVoter(self.u32()?),
            _ => return None,
        };
        Some(LogEntry {
            term,
            index,
            payload,
        })
    }

    fn topology_snapshot(&mut self) -> Option<TopologySnapshot<u32>> {
        let topo_epoch = RouteEpoch(self.u64()?);
        let num_owners = usize::from(self.u16()?);
        if num_owners == 0 || num_owners > MAX_WIRE_ITEMS {
            return None;
        }
        let mut owners = Vec::with_capacity(num_owners);
        for _ in 0..num_owners {
            owners.push(TabletOwner {
                node: self.u32()?,
                shard: self.u16()?,
                epoch: RouteEpoch(self.u64()?),
            });
        }
        let table = TabletTable::try_new(topo_epoch, owners).ok()?;

        let num_draining = usize::from(self.u16()?);
        if num_draining > MAX_WIRE_ITEMS {
            return None;
        }
        let mut draining = Vec::with_capacity(num_draining);
        for _ in 0..num_draining {
            draining.push(TabletMigration {
                tablet: TabletId(self.u32()?),
                from_node: self.u32()?,
                from_shard: self.u16()?,
                to_node: self.u32()?,
                to_shard: self.u16()?,
                drain_epoch: RouteEpoch(self.u64()?),
                target_epoch: RouteEpoch(self.u64()?),
            });
        }

        let num_nodes = usize::from(self.u16()?);
        if num_nodes > MAX_WIRE_ITEMS {
            return None;
        }
        let mut nodes = Vec::with_capacity(num_nodes);
        for _ in 0..num_nodes {
            let node_id = self.u32()?;
            let num_shards = self.u16()?;
            let active = self.u8()? != 0;
            let quarantined_epoch = match self.u8()? {
                0 => None,
                1 => Some(self.u64()?),
                _ => return None,
            };
            nodes.push(NodeSlotInfo {
                node_id,
                num_shards,
                active,
                quarantined_epoch,
            });
        }
        let next_epoch = self.u64()?;
        Some(TopologySnapshot {
            table,
            draining,
            nodes,
            next_epoch,
        })
    }

    fn raft_snapshot(&mut self) -> Option<RaftSnapshot<TopologySnapshot<u32>, u32>> {
        let last_included_index = self.u64()?;
        let last_included_term = self.u64()?;
        let n_voters = usize::from(self.u16()?);
        if n_voters > MAX_WIRE_ITEMS {
            return None;
        }
        let mut voters = Vec::with_capacity(n_voters);
        for _ in 0..n_voters {
            voters.push(self.u32()?);
        }
        let data = self.topology_snapshot()?;
        Some(RaftSnapshot {
            last_included_index,
            last_included_term,
            voters,
            data,
        })
    }
}

/// Encodes a [`SwimWireMsg`] into a CRC32C-authenticated UDP datagram payload.
#[must_use]
pub fn encode_swim_msg(msg: &SwimWireMsg) -> Vec<u8> {
    let mut w = Writer::new(256);
    match msg {
        SwimWireMsg::Ping {
            seq,
            sender,
            digest,
        } => {
            w.u8(1);
            w.u64(*seq);
            w.member(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member(rec);
            }
        }
        SwimWireMsg::Ack {
            seq,
            sender,
            digest,
        } => {
            w.u8(2);
            w.u64(*seq);
            w.member(sender);
            let n = digest.len().min(32) as u16;
            w.u16(n);
            for rec in digest.iter().take(usize::from(n)) {
                w.member(rec);
            }
        }
        SwimWireMsg::PingReq {
            seq,
            requester_id,
            requester_addr,
            target_id,
            target_addr,
        } => {
            w.u8(3);
            w.u64(*seq);
            w.u32(*requester_id);
            w.sock_addr(*requester_addr);
            w.u32(*target_id);
            w.sock_addr(*target_addr);
        }
        SwimWireMsg::PingReqAck {
            seq,
            target_id,
            target_epoch,
            ok,
        } => {
            w.u8(4);
            w.u64(*seq);
            w.u32(*target_id);
            w.u64(*target_epoch);
            w.u8(u8::from(*ok));
        }
    }
    w.finish()
}

/// Decodes and verifies a CRC32C-authenticated [`SwimWireMsg`].
#[must_use]
pub fn decode_swim_msg(raw: &[u8]) -> Option<SwimWireMsg> {
    let mut r = Reader::verify_frame(raw)?;
    match r.u8()? {
        1 => {
            let seq = r.u64()?;
            let sender = r.member()?;
            let n = usize::from(r.u16()?);
            if n > 64 {
                return None;
            }
            let mut digest = Vec::with_capacity(n);
            for _ in 0..n {
                digest.push(r.member()?);
            }
            Some(SwimWireMsg::Ping {
                seq,
                sender,
                digest,
            })
        }
        2 => {
            let seq = r.u64()?;
            let sender = r.member()?;
            let n = usize::from(r.u16()?);
            if n > 64 {
                return None;
            }
            let mut digest = Vec::with_capacity(n);
            for _ in 0..n {
                digest.push(r.member()?);
            }
            Some(SwimWireMsg::Ack {
                seq,
                sender,
                digest,
            })
        }
        3 => Some(SwimWireMsg::PingReq {
            seq: r.u64()?,
            requester_id: r.u32()?,
            requester_addr: r.sock_addr()?,
            target_id: r.u32()?,
            target_addr: r.sock_addr()?,
        }),
        4 => Some(SwimWireMsg::PingReqAck {
            seq: r.u64()?,
            target_id: r.u32()?,
            target_epoch: r.u64()?,
            ok: r.u8()? != 0,
        }),
        _ => None,
    }
}

/// Encodes a [`RaftWireMsg`] into a CRC32C-authenticated UDP datagram payload.
#[must_use]
pub fn encode_raft_msg(msg: &RaftWireMsg) -> Vec<u8> {
    let mut w = Writer::new(256);
    match msg {
        RaftWireMsg::RequestVote {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            w.u8(10);
            w.u64(*term);
            w.u32(*candidate_id);
            w.u64(*last_log_index);
            w.u64(*last_log_term);
        }
        RaftWireMsg::RequestVoteResp {
            from,
            term,
            vote_granted,
        } => {
            w.u8(11);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*vote_granted));
        }
        RaftWireMsg::AppendEntries {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
        } => {
            w.u8(12);
            w.u64(*term);
            w.u32(*leader_id);
            w.u64(*prev_log_index);
            w.u64(*prev_log_term);
            let n = entries.len().min(32) as u16;
            w.u16(n);
            for e in entries.iter().take(usize::from(n)) {
                w.log_entry(e);
            }
            w.u64(*leader_commit);
        }
        RaftWireMsg::AppendEntriesResp {
            from,
            term,
            success,
            match_index,
        } => {
            w.u8(13);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*success));
            w.u64(*match_index);
        }
        RaftWireMsg::InstallSnapshot {
            term,
            leader_id,
            snapshot,
        } => {
            w.u8(14);
            w.u64(*term);
            w.u32(*leader_id);
            w.raft_snapshot(snapshot);
        }
        RaftWireMsg::InstallSnapshotResp {
            from,
            term,
            success,
            match_index,
        } => {
            w.u8(15);
            w.u32(*from);
            w.u64(*term);
            w.u8(u8::from(*success));
            w.u64(*match_index);
        }
        RaftWireMsg::JoinRequest {
            node_id,
            node_epoch,
            swim_addr,
            meta,
        } => {
            w.u8(16);
            w.u32(*node_id);
            w.u64(*node_epoch);
            w.sock_addr(*swim_addr);
            w.peer_meta(*meta);
        }
        RaftWireMsg::DrainComplete {
            from,
            tablet_id,
            drain_epoch,
            s3_key,
        } => {
            w.u8(17);
            w.u32(*from);
            w.u32(*tablet_id);
            w.u64(*drain_epoch);
            w.str(s3_key);
        }
    }
    w.finish()
}

/// Decodes and verifies a CRC32C-authenticated [`RaftWireMsg`].
#[must_use]
pub fn decode_raft_msg(raw: &[u8]) -> Option<RaftWireMsg> {
    let mut r = Reader::verify_frame(raw)?;
    match r.u8()? {
        10 => Some(RaftWireMsg::RequestVote {
            term: r.u64()?,
            candidate_id: r.u32()?,
            last_log_index: r.u64()?,
            last_log_term: r.u64()?,
        }),
        11 => Some(RaftWireMsg::RequestVoteResp {
            from: r.u32()?,
            term: r.u64()?,
            vote_granted: r.u8()? != 0,
        }),
        12 => {
            let term = r.u64()?;
            let leader_id = r.u32()?;
            let prev_log_index = r.u64()?;
            let prev_log_term = r.u64()?;
            let n = usize::from(r.u16()?);
            if n > 128 {
                return None;
            }
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                entries.push(r.log_entry()?);
            }
            let leader_commit = r.u64()?;
            Some(RaftWireMsg::AppendEntries {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            })
        }
        13 => Some(RaftWireMsg::AppendEntriesResp {
            from: r.u32()?,
            term: r.u64()?,
            success: r.u8()? != 0,
            match_index: r.u64()?,
        }),
        14 => Some(RaftWireMsg::InstallSnapshot {
            term: r.u64()?,
            leader_id: r.u32()?,
            snapshot: r.raft_snapshot()?,
        }),
        15 => Some(RaftWireMsg::InstallSnapshotResp {
            from: r.u32()?,
            term: r.u64()?,
            success: r.u8()? != 0,
            match_index: r.u64()?,
        }),
        16 => Some(RaftWireMsg::JoinRequest {
            node_id: r.u32()?,
            node_epoch: r.u64()?,
            swim_addr: r.sock_addr()?,
            meta: r.peer_meta()?,
        }),
        17 => Some(RaftWireMsg::DrainComplete {
            from: r.u32()?,
            tablet_id: r.u32()?,
            drain_epoch: r.u64()?,
            s3_key: r.str()?,
        }),
        _ => None,
    }
}

/// Serializes durable Raft [`PersistentState`] into a CRC32C-verified binary
/// blob suitable for NVMe WAL persistence.
#[must_use]
pub fn encode_persistent_state(
    state: &PersistentState<TopologyCommand<u32>, TopologySnapshot<u32>, u32>,
) -> Vec<u8> {
    let mut w = Writer::new_v1(512);
    w.u8(1); // version
    w.u64(state.current_term);
    match state.voted_for {
        Some(v) => {
            w.u8(1);
            w.u32(v);
        }
        None => w.u8(0),
    }
    match &state.snapshot {
        Some(s) => {
            w.u8(1);
            w.raft_snapshot(s);
        }
        None => w.u8(0),
    }
    w.u32(state.log.len() as u32);
    for e in &state.log {
        w.log_entry(e);
    }
    w.finish()
}

/// Decodes and verifies a CRC32C-authenticated Raft [`PersistentState`] blob.
#[must_use]
pub fn decode_persistent_state(
    raw: &[u8],
) -> Option<PersistentState<TopologyCommand<u32>, TopologySnapshot<u32>, u32>> {
    let mut r = Reader::verify_frame(raw)?;
    if r.u8()? != 1 {
        return None;
    }
    let current_term = r.u64()?;
    let voted_for = match r.u8()? {
        0 => None,
        1 => Some(r.u32()?),
        _ => return None,
    };
    let snapshot = match r.u8()? {
        0 => None,
        1 => Some(r.raft_snapshot()?),
        _ => return None,
    };
    let log_len = r.u32()? as usize;
    if log_len > MAX_WIRE_ITEMS {
        return None;
    }
    let mut log = Vec::with_capacity(log_len);
    for _ in 0..log_len {
        log.push(r.log_entry()?);
    }
    Some(PersistentState {
        current_term,
        voted_for,
        snapshot,
        log,
    })
}

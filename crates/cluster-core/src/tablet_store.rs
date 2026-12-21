//! Pure `#![no_std]` virtual-tablet key-value data store with `journal-core`
//! CRC32C snapshot encoding/decoding for S3 checkpointing and cold-node hydration.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use journal_core::{decode_snapshot, encode_snapshot};

const TABLET_SNAP_MAGIC: [u8; 4] = *b"TSN1";
const MAX_TABLET_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TABLET_KEYS: usize = 4096;
const MAX_KEY_BYTES: usize = 256;
const MAX_VAL_BYTES: usize = 16 * 1024;

/// Local in-memory state of one hosted virtual tablet (`0..num_tablets`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabletData {
    /// Stored key-value entries belonging to this virtual tablet.
    pub entries: BTreeMap<String, Vec<u8>>,
    /// Monotonic mutation sequence number for this tablet.
    pub lsn: u64,
    /// `true` if mutated since the last successful S3 checkpoint.
    pub dirty: bool,
    /// `true` while a newly assigned owner is hydrating this tablet from S3.
    pub hydrating: bool,
    /// Monotonic uptime (ns) of the last S3 checkpoint attempt or completion.
    pub last_checkpoint_ns: u64,
    /// Latest S3 snapshot object key written or loaded for this tablet.
    pub last_s3_key: Option<String>,
    /// Normalized ETag of [`Self::last_s3_key`].
    pub last_s3_etag: Option<String>,
}

/// Collection of locally hosted virtual tablets keyed by `tablet_id`.
#[derive(Clone, Debug, Default)]
pub struct TabletStore {
    tablets: BTreeMap<u32, TabletData>,
}

impl TabletStore {
    /// Creates an empty [`TabletStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tablets: BTreeMap::new(),
        }
    }

    /// Borrows the state for `tablet_id`, if hosted locally.
    #[inline]
    #[must_use]
    pub fn get_tablet(&self, tablet_id: u32) -> Option<&TabletData> {
        self.tablets.get(&tablet_id)
    }

    /// Mutably borrows or initializes local state for `tablet_id`.
    #[inline]
    pub fn tablet_mut(&mut self, tablet_id: u32) -> &mut TabletData {
        self.tablets.entry(tablet_id).or_default()
    }

    /// Inserts or updates `(key, value)` in `tablet_id`, returning the new `lsn`.
    pub fn put(&mut self, tablet_id: u32, key: String, value: Vec<u8>) -> u64 {
        let t = self.tablet_mut(tablet_id);
        t.entries.insert(key, value);
        t.lsn = t.lsn.saturating_add(1);
        t.dirty = true;
        t.lsn
    }

    /// Reads `key` from `tablet_id`.
    #[must_use]
    pub fn get(&self, tablet_id: u32, key: &str) -> Option<&[u8]> {
        self.tablets
            .get(&tablet_id)
            .and_then(|t| t.entries.get(key))
            .map(Vec::as_slice)
    }

    /// Marks `tablet_id` as currently hydrating from S3.
    pub fn mark_hydrating(&mut self, tablet_id: u32) {
        let t = self.tablet_mut(tablet_id);
        t.hydrating = true;
    }

    /// Removes local state for a tablet that has finished draining to another node.
    pub fn drop_tablet(&mut self, tablet_id: u32) {
        self.tablets.remove(&tablet_id);
    }

    /// Returns all currently hosted `(tablet_id, &TabletData)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &TabletData)> {
        self.tablets.iter().map(|(&id, data)| (id, data))
    }

    /// Encodes `tablet_id` into a CRC32C-authenticated `journal-core` snapshot blob.
    #[must_use]
    pub fn encode_tablet_snapshot(&self, tablet_id: u32) -> (u64, Vec<u8>) {
        let persistence_id = format!("tablet-{tablet_id:04}");
        let (lsn, payload) = match self.tablets.get(&tablet_id) {
            Some(t) => (t.lsn, encode_entries_payload(&t.entries)),
            None => (0, encode_entries_payload(&BTreeMap::new())),
        };
        let mut out = Vec::with_capacity(64 + payload.len());
        let _ = encode_snapshot(
            &persistence_id,
            lsn,
            0,
            &payload,
            MAX_TABLET_SNAPSHOT_BYTES,
            &mut out,
        );
        (lsn, out)
    }

    /// Decodes and CRC32C-verifies a `journal-core` tablet snapshot blob and
    /// installs it into `tablet_id` (clearing `hydrating` and `dirty`).
    pub fn install_tablet_snapshot(
        &mut self,
        tablet_id: u32,
        raw_snapshot: &[u8],
        s3_key: Option<String>,
        s3_etag: Option<String>,
        now_ns: u64,
    ) -> Result<u64, &'static str> {
        let decoded = decode_snapshot(raw_snapshot, MAX_TABLET_SNAPSHOT_BYTES)
            .map_err(|_| "corrupt tablet snapshot CRC32C")?;
        let entries = decode_entries_payload(decoded.payload)?;
        let lsn = decoded.seq_nr;
        let t = self.tablet_mut(tablet_id);
        t.entries = entries;
        t.lsn = lsn;
        t.dirty = false;
        t.hydrating = false;
        t.last_checkpoint_ns = now_ns;
        t.last_s3_key = s3_key;
        t.last_s3_etag = s3_etag;
        Ok(lsn)
    }
}

/// Builds the lexicographically sortable S3 prefix for all snapshots of `tablet_id`.
#[must_use]
pub fn tablet_snapshot_prefix(cluster_name: &str, tablet_id: u32) -> String {
    format!("clusters/{cluster_name}/tablets/tablet-{tablet_id:04}/")
}

/// Builds the exact lexicographically sortable S3 object key for a tablet checkpoint.
#[must_use]
pub fn tablet_snapshot_key(cluster_name: &str, tablet_id: u32, epoch: u64, lsn: u64) -> String {
    format!(
        "clusters/{cluster_name}/tablets/tablet-{tablet_id:04}/epoch-{epoch:08}-lsn-{lsn:08}.snap"
    )
}

fn encode_entries_payload(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + entries.len() * 32);
    out.extend_from_slice(&TABLET_SNAP_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (k, v) in entries {
        let kb = k.as_bytes();
        out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

fn decode_entries_payload(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    if raw.len() < 8 || raw[..4] != TABLET_SNAP_MAGIC {
        return Err("invalid tablet snapshot payload magic");
    }
    let count = u32::from_le_bytes(raw[4..8].try_into().map_err(|_| "truncated count")?) as usize;
    if count > MAX_TABLET_KEYS {
        return Err("tablet snapshot exceeds max key limit");
    }
    let mut pos = 8usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        if pos + 2 > raw.len() {
            return Err("truncated tablet key length");
        }
        let klen = usize::from(u16::from_le_bytes(
            raw[pos..pos + 2].try_into().map_err(|_| "klen")?,
        ));
        pos += 2;
        if klen > MAX_KEY_BYTES || pos + klen > raw.len() {
            return Err("invalid tablet key slice");
        }
        let key = String::from(
            core::str::from_utf8(&raw[pos..pos + klen]).map_err(|_| "non-UTF-8 tablet key")?,
        );
        pos += klen;
        if pos + 4 > raw.len() {
            return Err("truncated tablet value length");
        }
        let vlen = u32::from_le_bytes(raw[pos..pos + 4].try_into().map_err(|_| "vlen")?) as usize;
        pos += 4;
        if vlen > MAX_VAL_BYTES || pos + vlen > raw.len() {
            return Err("invalid tablet value slice");
        }
        let val = raw[pos..pos + vlen].to_vec();
        pos += vlen;
        map.insert(key, val);
    }
    Ok(map)
}

//! Per-core disjoint CRC32C NVMe / VirtIO-Blk WAL slices (`ClusterWalStore`).
//!
//! Layout on the block device (`0..total_pages`, 4 KiB pages):
//! - Pages `0..16`: double-buffered Raft `PersistentState` (2 slots x 8 pages = 32 KiB per slot,
//!   owned exclusively by Core 0; trailing pages written first and page 0 header written last with FUA)
//! - Pages `16..limit`: divided into `K` strictly disjoint contiguous slices
//!   (`slice_len = (limit - 16) / K`), where Core `q` (`0..K`) writes lock-free
//!   to its own hardware NVMe queue with zero LBA overlap across cores
//! - Final page (`total_pages - 1`): reserved for `glommio_metal_drivers::CrashStore`

use alloc::{string::String, vec, vec::Vec};

use cluster_core::{TabletWalRecord, decode_tablet_wal_body, encode_tablet_wal_body};
use glommio_cluster_inspect::NvmeInspect;
use glommio_metal_drivers::MetalBlockDevice;
use glommio_metal_runtime::now;
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, WAL_SEGMENT_HEADER_LEN, WalRecordKind, decode_segment_header,
    decode_single_frame, encode_event_frame, encode_segment_header,
};

/// Number of 4 KiB pages per double-buffered Raft state slot (8 pages = 32 KiB).
pub(crate) const RAFT_SLOT_PAGES: u64 = 8;

/// Number of double-buffered Raft state slots (ping-pong slots 0 and 1).
const RAFT_SLOTS: u64 = 2;

/// Total leading 4 KiB NVMe pages reserved for double-buffered Raft state (`2 * 8 = 16`).
pub(crate) const RAFT_STATE_PAGES: u64 = RAFT_SLOT_PAGES * RAFT_SLOTS;

/// Maximum serialized Raft WAL frame bytes fitting in one 8-page slot (32 KiB).
const MAX_RAFT_SLOT_BYTES: usize = (RAFT_SLOT_PAGES as usize) * 4096;

/// Maximum tablet WAL pages scanned per slice on cold boot.
const TABLET_WAL_SCAN_MAX_PAGES: u64 = 1024;

/// Persistent CRC32C NVMe / VirtIO-Blk WAL owning a disjoint LBA page range
/// `[slice_start..slice_end)` (and double-buffered Raft pages `0..16` on Core 0).
pub(crate) struct ClusterWalStore {
    disk: Option<MetalBlockDevice>,
    pub(crate) label: String,
    raft_seq: u64,
    tablet_wal_seq: u64,
    slice_start: u64,
    slice_end: u64,
    next_tablet_page: u64,
    pub(crate) writes_total: u64,
    pub(crate) bytes_written: u64,
    pub(crate) recovered_frames: u64,
    pub(crate) last_fua_us: u64,
    pub(crate) max_fua_us: u64,
}

impl ClusterWalStore {
    #[inline]
    fn wal_page_limit(dev: &MetalBlockDevice) -> u64 {
        let total = dev.page_count();
        if total >= 2 { total - 1 } else { total }
    }

    #[inline]
    fn slice_bounds(limit: u64, slice_index: usize, total_slices: usize) -> (u64, u64) {
        let usable = limit.saturating_sub(RAFT_STATE_PAGES);
        let slices = (total_slices.max(1)) as u64;
        let per_slice = usable / slices;
        if per_slice == 0 {
            return if slice_index == 0 {
                (RAFT_STATE_PAGES, limit)
            } else {
                (limit, limit)
            };
        }
        let start = RAFT_STATE_PAGES.saturating_add((slice_index as u64).saturating_mul(per_slice));
        let end = start.saturating_add(per_slice).min(limit);
        (start, end)
    }

    /// Opens Core 0's WAL slice (`slice_index = 0` of `total_slices`),
    /// recovering double-buffered Raft state from pages `0..16` and scanning
    /// Core 0's tablet WAL slice into ordered [`TabletWalRecord`]s.
    pub(crate) fn open_primary_and_recover(
        mut disk: Option<MetalBlockDevice>,
        total_slices: usize,
    ) -> (Self, Option<Vec<u8>>, Vec<TabletWalRecord>) {
        let label = match &disk {
            Some(d) => String::from(d.label()),
            None => String::from("in-memory (no NVMe WAL disk)"),
        };
        let mut best_raft_seq = 0u64;
        let mut best_raft_bytes: Option<Vec<u8>> = None;
        let mut recovered_frames = 0u64;
        let mut tablet_wal_seq = 0u64;
        let mut recovered_records = Vec::new();
        let mut slice_start = RAFT_STATE_PAGES;
        let mut slice_end = RAFT_STATE_PAGES;
        let mut next_tablet_page = RAFT_STATE_PAGES;

        if let Some(dev) = &mut disk {
            let limit = Self::wal_page_limit(dev);
            let (s_start, s_end) = Self::slice_bounds(limit, 0, total_slices);
            slice_start = s_start;
            slice_end = s_end;
            let mut slot_buf = vec![0u8; MAX_RAFT_SLOT_BYTES];
            let mut page_buf = [0u8; 4096];

            if limit >= RAFT_STATE_PAGES {
                for slot in 0..RAFT_SLOTS {
                    let base_page = slot * RAFT_SLOT_PAGES;
                    let mut read_ok = true;
                    for p in 0..RAFT_SLOT_PAGES {
                        let off = (p as usize) * 4096;
                        if dev.read_page(base_page + p, &mut page_buf).is_err() {
                            read_ok = false;
                            break;
                        }
                        slot_buf[off..off + 4096].copy_from_slice(&page_buf);
                    }
                    if !read_ok || decode_segment_header(&slot_buf).is_err() {
                        continue;
                    }
                    if let Ok(frame) = decode_single_frame(
                        &slot_buf[WAL_SEGMENT_HEADER_LEN..],
                        WAL_SEGMENT_HEADER_LEN,
                        DEFAULT_MAX_FRAME_BYTES,
                    ) && frame.kind == WalRecordKind::Event
                        && frame.persistence_id == "raft-state"
                        && frame.seq_nr >= best_raft_seq
                    {
                        best_raft_seq = frame.seq_nr;
                        best_raft_bytes = Some(frame.payload.to_vec());
                        recovered_frames += 1;
                    }
                }
            }

            let (scanned, highest_seq, next_pg, recs) =
                Self::scan_tablet_slice(dev, slice_start, slice_end);
            recovered_frames = recovered_frames.saturating_add(scanned);
            tablet_wal_seq = highest_seq;
            next_tablet_page = next_pg;
            recovered_records = recs;
        }

        (
            Self {
                disk,
                label,
                raft_seq: best_raft_seq,
                tablet_wal_seq,
                slice_start,
                slice_end,
                next_tablet_page,
                writes_total: 0,
                bytes_written: 0,
                recovered_frames,
                last_fua_us: 0,
                max_fua_us: 0,
            },
            best_raft_bytes,
            recovered_records,
        )
    }

    /// Opens a disjoint per-core NVMe WAL slice (`slice_index >= 1`) on an AP
    /// RSS worker core using its own dedicated hardware NVMe I/O queue.
    pub(crate) fn open_worker_slice(
        mut disk: Option<MetalBlockDevice>,
        slice_index: usize,
        total_slices: usize,
    ) -> (Self, Vec<TabletWalRecord>) {
        let label = match &disk {
            Some(d) => String::from(d.label()),
            None => String::from("core0-wal-fallback"),
        };
        let mut slice_start = RAFT_STATE_PAGES;
        let mut slice_end = RAFT_STATE_PAGES;
        let mut next_tablet_page = RAFT_STATE_PAGES;
        let mut recovered_frames = 0u64;
        let mut tablet_wal_seq = 0u64;
        let mut recovered_records = Vec::new();

        if let Some(dev) = &mut disk {
            let limit = Self::wal_page_limit(dev);
            let (s_start, s_end) = Self::slice_bounds(limit, slice_index, total_slices);
            slice_start = s_start;
            slice_end = s_end;
            let (scanned, highest_seq, next_pg, recs) =
                Self::scan_tablet_slice(dev, slice_start, slice_end);
            recovered_frames = scanned;
            tablet_wal_seq = highest_seq;
            next_tablet_page = next_pg;
            recovered_records = recs;
        }

        (
            Self {
                disk,
                label,
                raft_seq: 0,
                tablet_wal_seq,
                slice_start,
                slice_end,
                next_tablet_page,
                writes_total: 0,
                bytes_written: 0,
                recovered_frames,
                last_fua_us: 0,
                max_fua_us: 0,
            },
            recovered_records,
        )
    }

    fn scan_tablet_slice(
        dev: &mut MetalBlockDevice,
        start: u64,
        end: u64,
    ) -> (u64, u64, u64, Vec<TabletWalRecord>) {
        if end <= start {
            return (0, 0, start, Vec::new());
        }
        let scan_end = end.min(start.saturating_add(TABLET_WAL_SCAN_MAX_PAGES));
        let mut page_buf = [0u8; 4096];
        let mut recovered = 0u64;
        let mut highest_seq = 0u64;
        let mut highest_page = start;
        let mut seq_records: Vec<(u64, TabletWalRecord)> = Vec::new();
        for page_idx in start..scan_end {
            if dev.read_page(page_idx, &mut page_buf).is_err() {
                break;
            }
            if decode_segment_header(&page_buf).is_err() {
                break;
            }
            if let Ok(frame) = decode_single_frame(
                &page_buf[WAL_SEGMENT_HEADER_LEN..],
                WAL_SEGMENT_HEADER_LEN,
                DEFAULT_MAX_FRAME_BYTES,
            ) && frame.kind == WalRecordKind::Event
                && frame.persistence_id == "tablet-wal"
            {
                recovered += 1;
                if frame.seq_nr >= highest_seq {
                    highest_seq = frame.seq_nr;
                    highest_page = page_idx;
                }
                if let Ok(rec) = decode_tablet_wal_body(frame.payload) {
                    seq_records.push((frame.seq_nr, rec));
                }
            }
        }
        seq_records.sort_by_key(|(seq, _)| *seq);
        let records: Vec<TabletWalRecord> = seq_records.into_iter().map(|(_, r)| r).collect();
        let usable = end - start;
        let next_page = if highest_seq > 0 {
            start + ((highest_page - start + 1) % usable)
        } else {
            start
        };
        (recovered, highest_seq, next_page, records)
    }

    /// Returns `true` if this core owns a local hardware block queue with at
    /// least one writable tablet WAL page.
    #[inline]
    pub(crate) fn has_local_disk(&self) -> bool {
        self.disk.is_some() && self.slice_end > self.slice_start
    }

    pub(crate) fn persist_raft_state(&mut self, bytes: &[u8], now_ns: u64) -> bool {
        let Some(dev) = &mut self.disk else {
            return false;
        };
        let limit = Self::wal_page_limit(dev);
        if limit < RAFT_STATE_PAGES {
            return false;
        }
        let seq = self.raft_seq.saturating_add(1);
        let slot = seq % RAFT_SLOTS;
        let base_page = slot * RAFT_SLOT_PAGES;
        let mut frame = Vec::with_capacity(bytes.len() + 96);
        frame.extend_from_slice(&encode_segment_header());
        if encode_event_frame(
            "raft-state",
            seq,
            now_ns,
            bytes,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .is_err()
        {
            return false;
        }
        if frame.len() > MAX_RAFT_SLOT_BYTES {
            return false;
        }
        let pages_needed = frame.len().div_ceil(4096).max(1);
        let t0 = now().as_nanos();
        // Write trailing pages (`1..pages_needed`) FIRST and commit page `0`
        // (segment header + frame length/CRC32C) LAST with FUA so a power loss
        // mid-write never leaves a torn new header; the alternate double-buffer
        // slot remains 100% intact for recovery.
        for p in (1..pages_needed).rev() {
            let start = p * 4096;
            let end = (start + 4096).min(frame.len());
            if dev
                .write_page_and_flush(base_page + (p as u64), &frame[start..end])
                .is_err()
            {
                return false;
            }
        }
        let head_end = 4096.min(frame.len());
        if dev.write_page_and_flush(base_page, &frame[..head_end]).is_ok() {
            let dt_us = now().as_nanos().saturating_sub(t0) / 1_000;
            self.raft_seq = seq;
            self.writes_total = self.writes_total.saturating_add(1);
            self.bytes_written = self.bytes_written.saturating_add(frame.len() as u64);
            self.last_fua_us = dt_us;
            self.max_fua_us = self.max_fua_us.max(dt_us);
            true
        } else {
            false
        }
    }

    pub(crate) fn persist_tablet_wal(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> bool {
        let Some(dev) = &mut self.disk else {
            return false;
        };
        if self.slice_end <= self.slice_start {
            return false;
        }
        let body = encode_tablet_wal_body(tablet_id, epoch, lsn, payload);
        let next_seq = self.tablet_wal_seq.saturating_add(1);

        let mut frame = Vec::with_capacity(body.len() + 96);
        frame.extend_from_slice(&encode_segment_header());
        if encode_event_frame(
            "tablet-wal",
            next_seq,
            now_ns,
            &body,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .is_err()
        {
            return false;
        }
        if frame.len() > 4096 {
            return false;
        }
        let usable = self.slice_end - self.slice_start;
        let page_idx = self.next_tablet_page;
        let t0 = now().as_nanos();
        if dev.write_page_and_flush(page_idx, &frame).is_ok() {
            let dt_us = now().as_nanos().saturating_sub(t0) / 1_000;
            self.tablet_wal_seq = next_seq;
            self.writes_total = self.writes_total.saturating_add(1);
            self.bytes_written = self.bytes_written.saturating_add(frame.len() as u64);
            self.last_fua_us = dt_us;
            self.max_fua_us = self.max_fua_us.max(dt_us);
            self.next_tablet_page =
                self.slice_start + ((page_idx - self.slice_start + 1) % usable);
            true
        } else {
            false
        }
    }

    pub(crate) fn inspect(&self) -> NvmeInspect {
        NvmeInspect {
            enabled: self.disk.is_some(),
            wal_frames: self.writes_total.saturating_add(self.recovered_frames),
            wal_bytes: self.bytes_written,
            last_fua_us: self.last_fua_us,
            max_fua_us: self.max_fua_us,
        }
    }
}

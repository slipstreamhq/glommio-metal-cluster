//! Non-blocking Linux `io_uring` WAL (`GlommioAsyncWal`) over
//! [`glommio::io::BufferedFile`] (`write_at` + `fdatasync` + `truncate` +
//! crash-atomic `rename`) with zero blocking `std::fs::File::sync_data()` calls
//! on the reactor thread and zero Tokio dependencies.
//!
//! Stores `raft.wal` and `tablet.wal` in exact [`journal_core`] + `TWR1`
//! format interoperable with [`cluster_core::LocalWalStore`], failing closed
//! (`io::ErrorKind::InvalidData`) on corrupt non-empty segment headers.

use std::{
    cell::Cell,
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use cluster_core::{
    RecoveredLocalWal, decode_tablet_wal_body, encode_tablet_wal_body,
};
use glommio::{
    channels::local_channel::{self, LocalReceiver, LocalSender},
    io::{BufferedFile, Directory, OpenOptions, remove, rename},
};
use glommio_cluster_inspect::NvmeInspect;
use journal_core::{
    DEFAULT_MAX_FRAME_BYTES, RecoveryMode, WAL_SEGMENT_HEADER_LEN, encode_event_frame,
    encode_segment_header, scan_segment,
};

const RAFT_WAL_COMPACT_FRAMES: u64 = 256;
const RAFT_WAL_COMPACT_BYTES: u64 = 512 * 1024;
const TABLET_WAL_COMPACT_FRAMES: u64 = 64;
const TABLET_WAL_COMPACT_BYTES: u64 = 256 * 1024;

#[derive(Clone, Copy, Default)]
struct WalMetrics {
    wal_frames: u64,
    wal_bytes: u64,
    last_fua_us: u64,
    max_fua_us: u64,
}

impl WalMetrics {
    fn inspect(self) -> NvmeInspect {
        NvmeInspect {
            enabled: true,
            wal_frames: self.wal_frames,
            wal_bytes: self.wal_bytes,
            last_fua_us: self.last_fua_us,
            max_fua_us: self.max_fua_us,
        }
    }
}

enum WalCmd {
    AppendRaft {
        bytes: Vec<u8>,
        now_ns: u64,
        reply: LocalSender<io::Result<()>>,
    },
    AppendTablet {
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: Vec<u8>,
        now_ns: u64,
        reply: LocalSender<io::Result<()>>,
    },
    CompactTablet {
        tablet_id: u32,
        epoch: u64,
        checkpointed_lsn: u64,
    },
}

struct GlommioWalInner {
    dir: PathBuf,
    raft_path: PathBuf,
    tablet_path: PathBuf,
    raft_file: BufferedFile,
    tablet_file: BufferedFile,
    raft_offset: u64,
    tablet_offset: u64,
    raft_seq: u64,
    tablet_seq: u64,
    raft_frames_since_compact: u64,
    raft_bytes_since_compact: u64,
    tablet_frames_since_compact: u64,
    tablet_bytes_since_compact: u64,
    latest_raft_payload: Option<Vec<u8>>,
    checkpointed_watermarks: BTreeMap<u32, (u64, u64)>,
    metrics: Rc<Cell<WalMetrics>>,
}

/// Non-blocking single-shard `io_uring` WAL handle driving a sequential FIFO
/// `BufferedFile` worker task on the local Glommio executor.
#[derive(Clone)]
pub(crate) struct GlommioAsyncWal {
    tx: Rc<LocalSender<WalCmd>>,
    metrics: Rc<Cell<WalMetrics>>,
}

impl GlommioAsyncWal {
    /// Opens and recovers `raft.wal` + `tablet.wal` asynchronously via
    /// `io_uring`, returning the handle, recovered Raft/tablet WAL state, and
    /// the local FIFO worker task handle to await on shutdown.
    pub(crate) async fn open(
        dir: &Path,
    ) -> io::Result<(Self, RecoveredLocalWal, glommio::Task<()>)> {
        std::fs::create_dir_all(dir)?;
        let raft_path = dir.join("raft.wal");
        let tablet_path = dir.join("tablet.wal");
        let _ = remove(dir.join("raft.wal.tmp")).await;
        let _ = remove(dir.join("tablet.wal.tmp")).await;

        let raft = open_or_recover_uring_wal(&raft_path).await?;
        let tablet = open_or_recover_uring_wal(&tablet_path).await?;

        let mut tablet_records = Vec::with_capacity(tablet.payloads.len());
        for raw in &tablet.payloads {
            if let Ok(rec) = decode_tablet_wal_body(raw) {
                tablet_records.push(rec);
            }
        }
        let latest_raft = raft.payloads.last().cloned();
        let metrics = Rc::new(Cell::new(WalMetrics {
            wal_frames: raft.frames.saturating_add(tablet.frames),
            wal_bytes: raft.offset.saturating_add(tablet.offset),
            last_fua_us: 0,
            max_fua_us: 0,
        }));

        let inner = GlommioWalInner {
            dir: dir.to_path_buf(),
            raft_path,
            tablet_path,
            raft_file: raft.file,
            tablet_file: tablet.file,
            raft_offset: raft.offset,
            tablet_offset: tablet.offset,
            raft_seq: raft.max_seq,
            tablet_seq: tablet.max_seq,
            raft_frames_since_compact: raft.frames,
            raft_bytes_since_compact: raft.offset,
            tablet_frames_since_compact: tablet.frames,
            tablet_bytes_since_compact: tablet.offset,
            latest_raft_payload: latest_raft.clone(),
            checkpointed_watermarks: BTreeMap::new(),
            metrics: Rc::clone(&metrics),
        };

        let (tx, rx) = local_channel::new_unbounded::<WalCmd>();
        let worker = glommio::spawn_local(wal_worker_loop(inner, rx));
        Ok((
            Self {
                tx: Rc::new(tx),
                metrics,
            },
            RecoveredLocalWal {
                raft_state: latest_raft,
                tablet_records,
            },
            worker,
        ))
    }

    pub(crate) async fn append_raft(&self, bytes: Vec<u8>, now_ns: u64) -> io::Result<()> {
        let (reply_tx, reply_rx) = local_channel::new_bounded::<io::Result<()>>(1);
        self.tx
            .try_send(WalCmd::AppendRaft {
                bytes,
                now_ns,
                reply: reply_tx,
            })
            .map_err(|_| io::Error::other("glommio wal worker closed"))?;
        reply_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::other("glommio wal worker dropped"))?
    }

    pub(crate) async fn append_tablet(
        &self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: Vec<u8>,
        now_ns: u64,
    ) -> io::Result<()> {
        let (reply_tx, reply_rx) = local_channel::new_bounded::<io::Result<()>>(1);
        self.tx
            .try_send(WalCmd::AppendTablet {
                tablet_id,
                epoch,
                lsn,
                payload,
                now_ns,
                reply: reply_tx,
            })
            .map_err(|_| io::Error::other("glommio wal worker closed"))?;
        reply_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::other("glommio wal worker dropped"))?
    }

    pub(crate) fn compact_tablet(&self, tablet_id: u32, epoch: u64, checkpointed_lsn: u64) {
        let _ = self.tx.try_send(WalCmd::CompactTablet {
            tablet_id,
            epoch,
            checkpointed_lsn,
        });
    }

    pub(crate) fn inspect(&self) -> NvmeInspect {
        self.metrics.get().inspect()
    }
}

async fn wal_worker_loop(mut inner: GlommioWalInner, rx: LocalReceiver<WalCmd>) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            WalCmd::AppendRaft {
                bytes,
                now_ns,
                reply,
            } => {
                let res = inner.append_raft(&bytes, now_ns).await;
                let _ = reply.try_send(res);
            }
            WalCmd::AppendTablet {
                tablet_id,
                epoch,
                lsn,
                payload,
                now_ns,
                reply,
            } => {
                let res = inner
                    .append_tablet(tablet_id, epoch, lsn, &payload, now_ns)
                    .await;
                let _ = reply.try_send(res);
            }
            WalCmd::CompactTablet {
                tablet_id,
                epoch,
                checkpointed_lsn,
            } => {
                let _ = inner
                    .record_tablet_checkpoint(tablet_id, epoch, checkpointed_lsn)
                    .await;
            }
        }
    }
    let _ = inner.raft_file.close().await;
    let _ = inner.tablet_file.close().await;
}

impl GlommioWalInner {
    async fn append_raft(&mut self, bytes: &[u8], now_ns: u64) -> io::Result<()> {
        self.raft_seq = self.raft_seq.saturating_add(1);
        let mut frame = Vec::with_capacity(bytes.len() + 64);
        encode_event_frame(
            "raft",
            self.raft_seq,
            now_ns,
            bytes,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("raft wal encode: {e}")))?;
        let frame_len = frame.len() as u64;
        let started = Instant::now();
        write_all_at(&self.raft_file, frame, self.raft_offset).await?;
        self.raft_file
            .fdatasync()
            .await
            .map_err(glommio_err_to_io)?;
        self.raft_offset = self.raft_offset.saturating_add(frame_len);
        self.record_sync(frame_len, started.elapsed());
        self.latest_raft_payload = Some(bytes.to_vec());
        self.raft_frames_since_compact = self.raft_frames_since_compact.saturating_add(1);
        self.raft_bytes_since_compact = self.raft_bytes_since_compact.saturating_add(frame_len);
        if self.raft_frames_since_compact >= RAFT_WAL_COMPACT_FRAMES
            || self.raft_bytes_since_compact >= RAFT_WAL_COMPACT_BYTES
        {
            let _ = self.compact_raft_wal(now_ns).await;
        }
        Ok(())
    }

    async fn append_tablet(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        lsn: u64,
        payload: &[u8],
        now_ns: u64,
    ) -> io::Result<()> {
        self.tablet_seq = self.tablet_seq.saturating_add(1);
        let pid = format!("t-{tablet_id}");
        let body = encode_tablet_wal_body(tablet_id, epoch, lsn, payload);
        let mut frame = Vec::with_capacity(body.len() + 64);
        encode_event_frame(
            &pid,
            self.tablet_seq,
            now_ns,
            &body,
            DEFAULT_MAX_FRAME_BYTES,
            &mut frame,
        )
        .map_err(|e| io::Error::other(format!("tablet wal encode: {e}")))?;
        let frame_len = frame.len() as u64;
        let started = Instant::now();
        write_all_at(&self.tablet_file, frame, self.tablet_offset).await?;
        self.tablet_file
            .fdatasync()
            .await
            .map_err(glommio_err_to_io)?;
        self.tablet_offset = self.tablet_offset.saturating_add(frame_len);
        self.record_sync(frame_len, started.elapsed());
        self.tablet_frames_since_compact = self.tablet_frames_since_compact.saturating_add(1);
        self.tablet_bytes_since_compact =
            self.tablet_bytes_since_compact.saturating_add(frame_len);
        Ok(())
    }

    async fn record_tablet_checkpoint(
        &mut self,
        tablet_id: u32,
        epoch: u64,
        checkpointed_lsn: u64,
    ) -> io::Result<()> {
        let entry = self
            .checkpointed_watermarks
            .entry(tablet_id)
            .or_insert((0, 0));
        if (epoch, checkpointed_lsn) > *entry {
            *entry = (epoch, checkpointed_lsn);
        }
        if self.tablet_frames_since_compact >= TABLET_WAL_COMPACT_FRAMES
            || self.tablet_bytes_since_compact >= TABLET_WAL_COMPACT_BYTES
        {
            self.compact_tablet_wal().await?;
        }
        Ok(())
    }

    async fn compact_tablet_wal(&mut self) -> io::Result<()> {
        let raw = read_entire_file(&self.tablet_file, self.tablet_offset).await?;
        let mut retained = Vec::new();
        if raw.len() >= WAL_SEGMENT_HEADER_LEN
            && let Ok(scan) = scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail)
        {
            for f in scan.frames {
                let keep = match decode_tablet_wal_body(f.payload) {
                    Ok(rec) => self
                        .checkpointed_watermarks
                        .get(&rec.tablet_id)
                        .is_none_or(|&(we, wl)| (rec.epoch, rec.lsn) > (we, wl)),
                    Err(_) => false,
                };
                if keep {
                    retained.push((
                        f.persistence_id.to_owned(),
                        f.seq_nr,
                        f.timestamp_ns,
                        f.payload.to_vec(),
                    ));
                }
            }
        }

        let tmp_path = self.dir.join("tablet.wal.tmp");
        let mut out_bytes = Vec::with_capacity(WAL_SEGMENT_HEADER_LEN + 256);
        out_bytes.extend_from_slice(&encode_segment_header());
        for (pid, seq, ts, body) in &retained {
            encode_event_frame(pid, *seq, *ts, body, DEFAULT_MAX_FRAME_BYTES, &mut out_bytes)
                .map_err(|e| io::Error::other(format!("tablet wal compact encode: {e}")))?;
        }
        let out_len = out_bytes.len() as u64;
        let tmp = BufferedFile::create(&tmp_path)
            .await
            .map_err(glommio_err_to_io)?;
        write_all_at(&tmp, out_bytes, 0).await?;
        tmp.fdatasync().await.map_err(glommio_err_to_io)?;
        tmp.close().await.map_err(glommio_err_to_io)?;

        rename(&tmp_path, &self.tablet_path)
            .await
            .map_err(glommio_err_to_io)?;
        sync_dir_uring(&self.dir).await;

        let next_file = OpenOptions::new()
            .read(true)
            .write(true)
            .buffered_open(&self.tablet_path)
            .await
            .map_err(glommio_err_to_io)?;
        let old = std::mem::replace(&mut self.tablet_file, next_file);
        let _ = old.close().await;
        self.tablet_offset = out_len;
        self.tablet_frames_since_compact = retained.len() as u64;
        self.tablet_bytes_since_compact = out_len;
        Ok(())
    }

    async fn compact_raft_wal(&mut self, now_ns: u64) -> io::Result<()> {
        let Some(ref latest) = self.latest_raft_payload else {
            return Ok(());
        };
        let tmp_path = self.dir.join("raft.wal.tmp");
        let mut out_bytes = Vec::with_capacity(WAL_SEGMENT_HEADER_LEN + latest.len() + 64);
        out_bytes.extend_from_slice(&encode_segment_header());
        encode_event_frame(
            "raft",
            self.raft_seq.max(1),
            now_ns,
            latest,
            DEFAULT_MAX_FRAME_BYTES,
            &mut out_bytes,
        )
        .map_err(|e| io::Error::other(format!("raft wal compact encode: {e}")))?;
        let out_len = out_bytes.len() as u64;
        let tmp = BufferedFile::create(&tmp_path)
            .await
            .map_err(glommio_err_to_io)?;
        write_all_at(&tmp, out_bytes, 0).await?;
        tmp.fdatasync().await.map_err(glommio_err_to_io)?;
        tmp.close().await.map_err(glommio_err_to_io)?;

        rename(&tmp_path, &self.raft_path)
            .await
            .map_err(glommio_err_to_io)?;
        sync_dir_uring(&self.dir).await;

        let next_file = OpenOptions::new()
            .read(true)
            .write(true)
            .buffered_open(&self.raft_path)
            .await
            .map_err(glommio_err_to_io)?;
        let old = std::mem::replace(&mut self.raft_file, next_file);
        let _ = old.close().await;
        self.raft_offset = out_len;
        self.raft_frames_since_compact = 1;
        self.raft_bytes_since_compact = out_len;
        Ok(())
    }

    fn record_sync(&self, bytes: u64, elapsed: Duration) {
        let us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        let mut m = self.metrics.get();
        m.wal_frames = m.wal_frames.saturating_add(1);
        m.wal_bytes = m.wal_bytes.saturating_add(bytes);
        m.last_fua_us = us;
        m.max_fua_us = m.max_fua_us.max(us);
        self.metrics.set(m);
    }
}

struct RecoveredUringWalFile {
    file: BufferedFile,
    offset: u64,
    max_seq: u64,
    payloads: Vec<Vec<u8>>,
    frames: u64,
}

async fn open_or_recover_uring_wal(path: &Path) -> io::Result<RecoveredUringWalFile> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .buffered_open(path)
        .await
        .map_err(glommio_err_to_io)?;
    let size = file.file_size().await.map_err(glommio_err_to_io)?;
    if size > 0 {
        if (size as usize) < WAL_SEGMENT_HEADER_LEN {
            let _ = file.close().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "corrupt truncated WAL header at {} ({size} bytes < {WAL_SEGMENT_HEADER_LEN}); refusing to wipe WAL state",
                    path.display()
                ),
            ));
        }
        let raw = read_entire_file(&file, size).await?;
        let scan = match scan_segment(&raw, DEFAULT_MAX_FRAME_BYTES, RecoveryMode::TruncateTail) {
            Ok(s) => s,
            Err(e) => {
                let _ = file.close().await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt WAL segment at {} ({e:?}); refusing to wipe WAL state",
                        path.display()
                    ),
                ));
            }
        };
        let frames = scan.frames.len() as u64;
        let valid_len = scan.valid_end_offset as u64;
        let mut max_seq = 0u64;
        let mut payloads = Vec::with_capacity(scan.frames.len());
        for f in &scan.frames {
            max_seq = max_seq.max(f.seq_nr);
            payloads.push(f.payload.to_vec());
        }
        if scan.truncated_tail_bytes > 0 {
            file.truncate(valid_len).await.map_err(glommio_err_to_io)?;
            file.fdatasync().await.map_err(glommio_err_to_io)?;
        }
        return Ok(RecoveredUringWalFile {
            file,
            offset: valid_len,
            max_seq,
            payloads,
            frames,
        });
    }

    let hdr = encode_segment_header();
    write_all_at(&file, hdr.to_vec(), 0).await?;
    file.fdatasync().await.map_err(glommio_err_to_io)?;
    Ok(RecoveredUringWalFile {
        file,
        offset: hdr.len() as u64,
        max_seq: 0,
        payloads: Vec::new(),
        frames: 0,
    })
}

async fn write_all_at(file: &BufferedFile, buf: Vec<u8>, pos: u64) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let len = buf.len();
    let written = file.write_at(buf, pos).await.map_err(glommio_err_to_io)?;
    if written == 0 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "io_uring BufferedFile::write_at returned 0",
        ));
    }
    if written >= len {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::WriteZero,
        format!("short io_uring write ({written} < {len})"),
    ))
}

async fn read_entire_file(file: &BufferedFile, size: u64) -> io::Result<Vec<u8>> {
    let total = usize::try_from(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WAL file exceeds addressable size"))?;
    let mut out = Vec::with_capacity(total);
    let mut pos = 0u64;
    while pos < size {
        let chunk = (size - pos).min(256 * 1024) as usize;
        let res = file.read_at(pos, chunk).await.map_err(glommio_err_to_io)?;
        if res.is_empty() {
            break;
        }
        out.extend_from_slice(&res);
        pos = pos.saturating_add(res.len() as u64);
    }
    Ok(out)
}

async fn sync_dir_uring(dir: &Path) {
    if let Ok(d) = Directory::open(dir).await {
        let _ = d.sync().await;
        let _ = d.close().await;
    }
}

fn glommio_err_to_io(err: glommio::GlommioError<()>) -> io::Error {
    match err {
        glommio::GlommioError::IoError(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

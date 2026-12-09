//! Bounded-RAM reversible block overlay with disk WAL spillover ([`ReversibleOverlay`])
//! for Savanna finality-stall resilience and fork rollback.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use antelope_primitives::Checksum256;
use sha2::{Digest, Sha256};

use crate::backend::StorageWriteOp;
use crate::store::{ReversibleLimits, StateError};
use crate::tables::StorageSlot;

const WAL_MAGIC: [u8; 4] = *b"AWAL";
const WAL_VERSION: u8 = 1;
const WAL_IO_BUF: usize = 256 * 1024;

/// Live entry stored in the in-memory reversible state overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayEntry {
    /// `Some(bytes)` for a live value, `None` for a tombstone shadowing finalized state.
    pub value: Option<Vec<u8>>,
    /// Block number of the reversible block that last wrote this entry, or `None` for
    /// uncommitted mutations inside the currently executing block.
    pub modified_at_block: Option<u32>,
}

impl OverlayEntry {
    /// Approximate heap footprint in bytes.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        24 + self.value.as_ref().map_or(0, Vec::len)
    }
}

/// Single reverse-undo entry capturing the exact `live_overlay` state prior to a reversible
/// block's mutation so [`crate::ChainState::pop_reversible_block`] restores byte-exact prior state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReverseOp {
    /// Target physical slot.
    pub slot: StorageSlot,
    /// Key mutated by the reversible block.
    pub key: Vec<u8>,
    /// Prior entry in `live_overlay` before this block mutated `key` (`None` = not in overlay).
    pub prev_entry: Option<OverlayEntry>,
}

impl BlockReverseOp {
    /// Approximate heap footprint in bytes.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        32 + self.key.len()
            + self
                .prev_entry
                .as_ref()
                .map_or(0, OverlayEntry::approx_bytes)
    }
}

/// One committed-but-not-yet-finalized block tracked by [`ReversibleOverlay`].
#[derive(Debug, Clone)]
pub struct ReversibleBlock {
    /// Block number.
    pub block_num: u32,
    /// Block ID.
    pub block_id: Checksum256,
    /// Coalesced net forward mutations to persist when `block_num <= LIB`.
    pub forward_ops: Vec<StorageWriteOp>,
    /// Reverse undo records to apply if this block is popped during a fork switch.
    pub reverse_ops: Vec<BlockReverseOp>,
    /// Estimated resident RAM bytes for this block record.
    pub approx_bytes: usize,
}

impl ReversibleBlock {
    /// Constructs a [`ReversibleBlock`] and computes its approximate memory footprint.
    #[must_use]
    pub fn new(
        block_num: u32,
        block_id: Checksum256,
        forward_ops: Vec<StorageWriteOp>,
        reverse_ops: Vec<BlockReverseOp>,
    ) -> Self {
        let fwd_bytes: usize = forward_ops.iter().map(StorageWriteOp::approx_bytes).sum();
        let rev_bytes: usize = reverse_ops.iter().map(BlockReverseOp::approx_bytes).sum();
        let approx_bytes = 96usize.saturating_add(fwd_bytes).saturating_add(rev_bytes);
        Self {
            block_num,
            block_id,
            forward_ops,
            reverse_ops,
            approx_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SpilledBlockMeta {
    block_num: u32,
    offset: u64,
    frame_len: u64,
}

/// Runtime memory and WAL spillover metrics for [`ReversibleOverlay`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpilloverStats {
    /// Number of unfinalized reversible blocks currently spilled to disk WAL.
    pub blocks_spilled_to_wal: usize,
    /// Number of unfinalized reversible blocks currently hot in RAM.
    pub blocks_kept_in_ram: usize,
    /// Current resident RAM bytes held by hot reversible block records.
    pub current_ram_bytes: usize,
    /// Peak resident RAM bytes observed across hot reversible block records.
    pub peak_ram_bytes: usize,
    /// Current resident RAM bytes held by unfinalized entries in `ChainState::live_overlay`.
    pub live_overlay_bytes: usize,
    /// Peak resident RAM bytes observed in `ChainState::live_overlay`.
    pub peak_live_overlay_bytes: usize,
    /// Current bytes written to the reversible WAL file on disk.
    pub wal_bytes_on_disk: u64,
}

/// Bounded-RAM ring of unfinalized reversible blocks with optional checksummed disk WAL
/// spillover for prolonged Savanna finality stalls.
pub struct ReversibleOverlay {
    limits: ReversibleLimits,
    hot_blocks: VecDeque<ReversibleBlock>,
    spilled_blocks: VecDeque<SpilledBlockMeta>,
    current_ram_bytes: usize,
    peak_ram_bytes: usize,
    wal_bytes_written: u64,
    wal_path: Option<PathBuf>,
    wal_writer: Option<BufWriter<File>>,
}

impl ReversibleOverlay {
    /// Creates a new [`ReversibleOverlay`] enforcing `limits`.
    #[must_use]
    pub fn new(limits: ReversibleLimits) -> Self {
        Self {
            limits,
            hot_blocks: VecDeque::new(),
            spilled_blocks: VecDeque::new(),
            current_ram_bytes: 0,
            peak_ram_bytes: 0,
            wal_bytes_written: 0,
            wal_path: None,
            wal_writer: None,
        }
    }

    /// Returns the configured [`ReversibleLimits`].
    #[must_use]
    pub const fn limits(&self) -> &ReversibleLimits {
        &self.limits
    }

    /// Total number of unfinalized reversible blocks (in RAM + spilled to WAL).
    #[must_use]
    pub fn total_blocks(&self) -> usize {
        self.spilled_blocks.len() + self.hot_blocks.len()
    }

    /// Returns the highest reversible block number currently tracked, if any.
    #[must_use]
    pub fn head_block_num(&self) -> Option<u32> {
        self.hot_blocks
            .back()
            .map(|b| b.block_num)
            .or_else(|| self.spilled_blocks.back().map(|m| m.block_num))
    }

    /// Returns the active WAL file path once WAL spillover has been opened, if any.
    #[must_use]
    pub fn wal_path(&self) -> Option<&Path> {
        self.wal_path.as_deref()
    }

    /// Returns current memory and WAL spillover metrics.
    #[must_use]
    pub fn stats(&self) -> SpilloverStats {
        SpilloverStats {
            blocks_spilled_to_wal: self.spilled_blocks.len(),
            blocks_kept_in_ram: self.hot_blocks.len(),
            current_ram_bytes: self.current_ram_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            live_overlay_bytes: 0,
            peak_live_overlay_bytes: 0,
            wal_bytes_on_disk: self.wal_bytes_written,
        }
    }

    /// Appends one committed reversible block, spilling older hot blocks to disk WAL
    /// when `limits.wal_spill_dir` is configured and RAM/block bounds are reached.
    pub fn push_block(&mut self, block: ReversibleBlock) -> Result<(), StateError> {
        self.push_block_with_overlay_bytes(block, 0)
    }

    /// Appends one committed reversible block while accounting for `live_overlay_bytes`
    /// in total unfinalized RAM enforcement:
    /// - When `max_in_memory_blocks == 0` (or `max_resident_bytes == 0`), that dimension is unlimited.
    /// - When `wal_spill_dir` is `None`, enforces configured caps unless `allow_over_cap` is set
    ///   (used when the incoming block carries a QC that immediately advances LIB and drains
    ///   stalled reversible blocks, PRR-052).
    /// - When `wal_spill_dir` is `Some`, spills older hot reversible blocks to WAL whenever RAM
    ///   or block count exceeds `limits`.
    pub fn push_block_with_overlay_bytes(
        &mut self,
        block: ReversibleBlock,
        live_overlay_bytes: usize,
    ) -> Result<(), StateError> {
        self.push_block_with_options(block, live_overlay_bytes, false)
    }

    /// Variant of [`Self::push_block_with_overlay_bytes`] allowing an incoming block that
    /// immediately advances LIB (`allow_over_cap = true`) to push even if the reversible buffer
    /// reached its cap during a finality stall (PRR-052).
    pub fn push_block_with_options(
        &mut self,
        block: ReversibleBlock,
        live_overlay_bytes: usize,
        allow_over_cap: bool,
    ) -> Result<(), StateError> {
        let max_blocks = if self.limits.max_in_memory_blocks == 0 {
            usize::MAX
        } else {
            self.limits.max_in_memory_blocks as usize
        };
        let max_bytes = if self.limits.max_resident_bytes == 0 {
            usize::MAX
        } else {
            usize::try_from(self.limits.max_resident_bytes).unwrap_or(usize::MAX)
        };

        let needs_spill = |hot_len: usize, cur_bytes: usize, incoming_bytes: usize| {
            hot_len >= max_blocks
                || cur_bytes
                    .saturating_add(incoming_bytes)
                    .saturating_add(live_overlay_bytes)
                    > max_bytes
        };

        if self.limits.wal_spill_dir.is_none() {
            if !allow_over_cap
                && needs_spill(
                    self.hot_blocks.len(),
                    self.current_ram_bytes,
                    block.approx_bytes,
                )
            {
                return Err(StateError::ReversibleLimitExceeded {
                    detail: format!(
                        "hot_blocks={} (max={}), ram_bytes={} + incoming={} + live_overlay_bytes={} (max={}) and wal_spill_dir is None",
                        self.hot_blocks.len(),
                        max_blocks,
                        self.current_ram_bytes,
                        block.approx_bytes,
                        live_overlay_bytes,
                        max_bytes
                    ),
                });
            }
        } else {
            // Hard ceiling on resident live_overlay growth when an explicit tight byte cap is
            // configured (skipped when `max_resident_bytes == 0` or `allow_over_cap == true`).
            let max_overlay_bytes = max_bytes.saturating_mul(4);
            if !allow_over_cap && live_overlay_bytes > max_overlay_bytes {
                return Err(StateError::ReversibleLimitExceeded {
                    detail: format!(
                        "live_overlay_bytes={} exceeds WAL-mode overlay ceiling {} (4x max_resident_bytes={})",
                        live_overlay_bytes, max_overlay_bytes, max_bytes
                    ),
                });
            }
            while !self.hot_blocks.is_empty()
                && needs_spill(
                    self.hot_blocks.len(),
                    self.current_ram_bytes,
                    block.approx_bytes,
                )
            {
                self.spill_oldest()?;
            }
        }

        self.current_ram_bytes = self.current_ram_bytes.saturating_add(block.approx_bytes);
        if self.current_ram_bytes > self.peak_ram_bytes {
            self.peak_ram_bytes = self.current_ram_bytes;
        }
        self.hot_blocks.push_back(block);
        Ok(())
    }

    /// Pops and returns the head (most recent) reversible block for fork rollback,
    /// reading back from disk WAL if all hot blocks have already been popped.
    ///
    /// Strictly atomic on WAL read AND WAL reset failure: spilled block metadata is
    /// removed only after both decoding and any required WAL truncation succeed.
    pub fn pop_head_block(&mut self) -> Result<Option<ReversibleBlock>, StateError> {
        if let Some(blk) = self.hot_blocks.pop_back() {
            self.current_ram_bytes = self.current_ram_bytes.saturating_sub(blk.approx_bytes);
            return Ok(Some(blk));
        }

        let Some(&meta) = self.spilled_blocks.back() else {
            return Ok(None);
        };
        self.flush_wal()?;
        let blk = self.read_spilled_frame(meta)?;
        // Truncate/reset WAL BEFORE dropping metadata so a permission/I/O error preserves
        // `meta` and leaves `pop_head_block` cleanly retryable with zero lost rollback records.
        let target_len = if self.spilled_blocks.len() == 1 {
            0
        } else {
            meta.offset
        };
        self.truncate_wal_to(target_len)?;
        let _ = self.spilled_blocks.pop_back();
        Ok(Some(blk))
    }

    /// Reads all reversible blocks with `block_num <= lib_block_num` in exact ascending
    /// block order (spilled WAL blocks first, then hot RAM blocks) **without** draining
    /// reversible records or truncating WAL metadata.
    ///
    /// Returns `(blocks, spilled_count, hot_count)` so callers can atomically persist durable
    /// state and run commitment hooks before committing the prune via
    /// [`Self::commit_finalized_counts`].
    pub fn peek_finalized_up_to(
        &mut self,
        lib_block_num: u32,
    ) -> Result<(Vec<ReversibleBlock>, usize, usize), StateError> {
        let mut finalized = Vec::new();
        let spilled_count = self
            .spilled_blocks
            .iter()
            .take_while(|m| m.block_num <= lib_block_num)
            .count();

        if spilled_count > 0 {
            self.flush_wal()?;
            for idx in 0..spilled_count {
                let meta = self.spilled_blocks[idx];
                finalized.push(self.read_spilled_frame(meta)?);
            }
        }

        let hot_count = self
            .hot_blocks
            .iter()
            .take_while(|b| b.block_num <= lib_block_num)
            .count();
        for blk in self.hot_blocks.iter().take(hot_count) {
            finalized.push(blk.clone());
        }

        Ok((finalized, spilled_count, hot_count))
    }

    /// Borrows all reversible blocks with `block_num <= lib_block_num` in exact ascending block
    /// order (spilled WAL blocks first, then hot RAM blocks) without cloning hot RAM blocks.
    ///
    /// Passes `(blocks, spilled_count)` to `f` and returns `(spilled_count, hot_count, output)` so
    /// callers can commit finalized state atomically before calling
    /// [`Self::commit_finalized_counts`] (or [`Self::pop_hot_finalized`] when `spilled_count == 0`).
    pub fn with_finalized_up_to<R>(
        &mut self,
        lib_block_num: u32,
        f: impl FnOnce(&[&ReversibleBlock], usize) -> Result<R, StateError>,
    ) -> Result<(usize, usize, R), StateError> {
        let spilled_count = self
            .spilled_blocks
            .iter()
            .take_while(|m| m.block_num <= lib_block_num)
            .count();

        let mut spilled_owned = Vec::with_capacity(spilled_count);
        if spilled_count > 0 {
            self.flush_wal()?;
            for idx in 0..spilled_count {
                let meta = self.spilled_blocks[idx];
                spilled_owned.push(self.read_spilled_frame(meta)?);
            }
        }

        let hot_count = self
            .hot_blocks
            .iter()
            .take_while(|b| b.block_num <= lib_block_num)
            .count();

        let mut refs: Vec<&ReversibleBlock> = Vec::with_capacity(spilled_count + hot_count);
        for blk in &spilled_owned {
            refs.push(blk);
        }
        for blk in self.hot_blocks.iter().take(hot_count) {
            refs.push(blk);
        }
        let out = f(&refs, spilled_count)?;
        Ok((spilled_count, hot_count, out))
    }

    /// Infallibly pops `hot_count` already-finalized blocks from `hot_blocks` when
    /// `spilled_count == 0`.
    pub fn pop_hot_finalized(&mut self, hot_count: usize) {
        for _ in 0..hot_count {
            if let Some(blk) = self.hot_blocks.pop_front() {
                self.current_ram_bytes = self.current_ram_bytes.saturating_sub(blk.approx_bytes);
            }
        }
    }

    /// Commits a previously peeked finalization prefix (`spilled_count` WAL blocks and
    /// `hot_count` RAM blocks), resetting the WAL **before** removing metadata when all
    /// spilled blocks are finalized so a WAL reset failure never loses recovery metadata.
    pub fn commit_finalized_counts(
        &mut self,
        spilled_count: usize,
        hot_count: usize,
    ) -> Result<(), StateError> {
        let drains_all_spilled = spilled_count > 0 && spilled_count >= self.spilled_blocks.len();
        if drains_all_spilled {
            self.reset_wal_file()?;
        }
        for _ in 0..spilled_count {
            let _ = self.spilled_blocks.pop_front();
        }
        for _ in 0..hot_count {
            if let Some(blk) = self.hot_blocks.pop_front() {
                self.current_ram_bytes = self.current_ram_bytes.saturating_sub(blk.approx_bytes);
            }
        }
        Ok(())
    }

    /// Drains all reversible blocks with `block_num <= lib_block_num` in exact ascending
    /// block order (spilled WAL blocks first, then hot RAM blocks).
    pub fn drain_finalized_up_to(
        &mut self,
        lib_block_num: u32,
    ) -> Result<Vec<ReversibleBlock>, StateError> {
        let (finalized, spilled_count, hot_count) = self.peek_finalized_up_to(lib_block_num)?;
        self.commit_finalized_counts(spilled_count, hot_count)?;
        Ok(finalized)
    }

    /// Clears all tracked reversible blocks and truncates any WAL file.
    pub fn clear(&mut self) -> Result<(), StateError> {
        self.reset_wal_file()?;
        self.hot_blocks.clear();
        self.spilled_blocks.clear();
        self.current_ram_bytes = 0;
        Ok(())
    }

    fn ensure_wal_open(&mut self) -> Result<(), StateError> {
        if self.wal_writer.is_some() {
            return Ok(());
        }
        let dir = self.limits.wal_spill_dir.as_ref().ok_or_else(|| {
            StateError::ReversibleLimitExceeded {
                detail: "WAL spillover requested without wal_spill_dir".to_owned(),
            }
        })?;
        fs::create_dir_all(dir).map_err(|e| {
            StateError::Backend(format!("create WAL spill dir '{}': {e}", dir.display()))
        })?;
        let path = dir.join("reversible.wal");
        let fresh = self.spilled_blocks.is_empty();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(fresh)
            .write(true)
            .read(true)
            .open(&path)
            .map_err(|e| StateError::Backend(format!("open WAL '{}': {e}", path.display())))?;
        if fresh {
            self.wal_bytes_written = 0;
        } else {
            // Preserve existing spilled WAL frames and position writer at exact tracked offset.
            file.set_len(self.wal_bytes_written)
                .and_then(|()| file.seek(SeekFrom::Start(self.wal_bytes_written)))
                .map_err(|e| {
                    StateError::Backend(format!("reposition WAL '{}': {e}", path.display()))
                })?;
        }
        self.wal_path = Some(path);
        self.wal_writer = Some(BufWriter::with_capacity(WAL_IO_BUF, file));
        Ok(())
    }

    fn flush_wal(&mut self) -> Result<(), StateError> {
        if let Some(writer) = self.wal_writer.as_mut() {
            writer
                .flush()
                .map_err(|e| StateError::Backend(format!("flush WAL: {e}")))?;
        }
        Ok(())
    }

    fn reset_wal_file(&mut self) -> Result<(), StateError> {
        self.truncate_wal_to(0)
    }

    fn truncate_wal_to(&mut self, target_len: u64) -> Result<(), StateError> {
        if let Some(path) = self.wal_path.as_ref() {
            if path.exists() {
                // Open with write access BEFORE dropping the prior handle so a permission
                // or I/O error leaves `wal_writer` and `wal_bytes_written` completely intact.
                let mut file = OpenOptions::new()
                    .write(true)
                    .read(true)
                    .open(path)
                    .map_err(|e| {
                        StateError::Backend(format!("reset WAL '{}': {e}", path.display()))
                    })?;
                // Drop any prior BufWriter BEFORE truncating so its Drop cannot flush stale bytes.
                drop(self.wal_writer.take());
                if let Err(e) = file
                    .set_len(target_len)
                    .and_then(|()| file.seek(SeekFrom::Start(target_len)))
                {
                    self.wal_writer = Some(BufWriter::with_capacity(WAL_IO_BUF, file));
                    return Err(StateError::Backend(format!(
                        "truncate WAL '{}': {e}",
                        path.display()
                    )));
                }
                self.wal_writer = Some(BufWriter::with_capacity(WAL_IO_BUF, file));
            } else {
                self.wal_writer = None;
            }
        } else {
            self.wal_writer = None;
        }
        self.wal_bytes_written = target_len;
        Ok(())
    }

    pub(crate) fn recover_wal_after_failed_write(&mut self, prior_len: u64) {
        // Drop the BufWriter first (even if its Drop flushes partial bytes), then truncate
        // the WAL file strictly back to `prior_len` and seek back to `prior_len` so no
        // untracked partial bytes remain at the reused WAL offset.
        drop(self.wal_writer.take());
        if let Some(path) = self.wal_path.as_ref()
            && let Ok(mut file) = OpenOptions::new().write(true).read(true).open(path)
            && file.set_len(prior_len).is_ok()
            && file.seek(SeekFrom::Start(prior_len)).is_ok()
        {
            self.wal_writer = Some(BufWriter::with_capacity(WAL_IO_BUF, file));
        }
        self.wal_bytes_written = prior_len;
    }

    fn spill_oldest(&mut self) -> Result<(), StateError> {
        let Some(oldest) = self.hot_blocks.front() else {
            return Ok(());
        };
        let oldest_block_num = oldest.block_num;
        let oldest_approx_bytes = oldest.approx_bytes;
        let frame = encode_wal_frame(oldest)?;
        self.ensure_wal_open()?;

        let prior_len = self.wal_bytes_written;
        let frame_len = frame.len() as u64;

        let write_res: Result<(), std::io::Error> = (|| {
            let writer = self.wal_writer.as_mut().expect("WAL opened above");
            writer.write_all(&frame)?;
            writer.flush()?;
            Ok(())
        })();

        if let Err(e) = write_res {
            self.recover_wal_after_failed_write(prior_len);
            return Err(StateError::Backend(format!("write WAL frame: {e}")));
        }

        // Mutate hot/spilled tracking only AFTER the WAL frame write & flush succeed.
        let _ = self.hot_blocks.pop_front();
        self.current_ram_bytes = self.current_ram_bytes.saturating_sub(oldest_approx_bytes);
        self.wal_bytes_written = prior_len + frame_len;

        self.spilled_blocks.push_back(SpilledBlockMeta {
            block_num: oldest_block_num,
            offset: prior_len,
            frame_len,
        });
        Ok(())
    }

    fn read_spilled_frame(&self, meta: SpilledBlockMeta) -> Result<ReversibleBlock, StateError> {
        let path = self
            .wal_path
            .as_ref()
            .ok_or_else(|| StateError::Backend("missing WAL path for spilled block".to_owned()))?;
        let file = File::open(path)
            .map_err(|e| StateError::Backend(format!("reopen WAL '{}': {e}", path.display())))?;
        let mut reader = BufReader::with_capacity(WAL_IO_BUF, file);
        reader
            .seek(SeekFrom::Start(meta.offset))
            .map_err(|e| StateError::Backend(format!("seek WAL: {e}")))?;
        let len = usize::try_from(meta.frame_len)
            .map_err(|_| StateError::Backend("WAL frame size overflow".to_owned()))?;
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| StateError::Backend(format!("read WAL frame: {e}")))?;
        let blk = decode_wal_frame(&buf)?;
        if blk.block_num != meta.block_num {
            return Err(StateError::Backend(format!(
                "WAL frame block_num mismatch: expected {}, got {}",
                meta.block_num, blk.block_num
            )));
        }
        Ok(blk)
    }
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), StateError> {
    let len = u32::try_from(b.len())
        .map_err(|_| StateError::Backend("WAL field exceeds u32 length".to_owned()))?;
    write_u32(out, len);
    out.extend_from_slice(b);
    Ok(())
}

fn encode_wal_frame(block: &ReversibleBlock) -> Result<Vec<u8>, StateError> {
    let mut payload = Vec::with_capacity(block.approx_bytes);
    write_u32(&mut payload, block.block_num);
    payload.extend_from_slice(block.block_id.as_bytes());

    let fwd_len = u32::try_from(block.forward_ops.len())
        .map_err(|_| StateError::Backend("WAL forward_ops exceeds u32".to_owned()))?;
    write_u32(&mut payload, fwd_len);
    for op in &block.forward_ops {
        match op {
            StorageWriteOp::Put { slot, key, value } => {
                payload.push(1);
                payload.push(*slot as u8);
                write_bytes(&mut payload, key)?;
                write_bytes(&mut payload, value)?;
            }
            StorageWriteOp::Delete { slot, key } => {
                payload.push(0);
                payload.push(*slot as u8);
                write_bytes(&mut payload, key)?;
            }
        }
    }

    let rev_len = u32::try_from(block.reverse_ops.len())
        .map_err(|_| StateError::Backend("WAL reverse_ops exceeds u32".to_owned()))?;
    write_u32(&mut payload, rev_len);
    for rec in &block.reverse_ops {
        payload.push(rec.slot as u8);
        write_bytes(&mut payload, &rec.key)?;
        match &rec.prev_entry {
            None => payload.push(0),
            Some(entry) => {
                match &entry.value {
                    None => payload.push(1),
                    Some(v) => {
                        payload.push(2);
                        write_bytes(&mut payload, v)?;
                    }
                }
                match entry.modified_at_block {
                    None => payload.push(0),
                    Some(bn) => {
                        payload.push(1);
                        write_u32(&mut payload, bn);
                    }
                }
            }
        }
    }

    let payload_len = u32::try_from(payload.len())
        .map_err(|_| StateError::Backend("WAL payload exceeds u32".to_owned()))?;
    let digest = Sha256::digest(&payload);

    let mut frame = Vec::with_capacity(4 + 1 + 4 + payload.len() + 8);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.push(WAL_VERSION);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&digest[..8]);
    Ok(frame)
}

fn read_exact_slice<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], StateError> {
    if buf.len().saturating_sub(*pos) < n {
        return Err(StateError::Backend("truncated WAL frame".to_owned()));
    }
    let slice = &buf[*pos..*pos + n];
    *pos += n;
    Ok(slice)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, StateError> {
    Ok(read_exact_slice(buf, pos, 1)?[0])
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, StateError> {
    let arr: [u8; 4] = read_exact_slice(buf, pos, 4)?.try_into().expect("4 bytes");
    Ok(u32::from_le_bytes(arr))
}

fn read_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, StateError> {
    let len = read_u32(buf, pos)? as usize;
    Ok(read_exact_slice(buf, pos, len)?.to_vec())
}

fn decode_wal_frame(frame: &[u8]) -> Result<ReversibleBlock, StateError> {
    if frame.len() < 4 + 1 + 4 + 8 {
        return Err(StateError::Backend("WAL frame too short".to_owned()));
    }
    if frame[0..4] != WAL_MAGIC {
        return Err(StateError::Backend("invalid WAL frame magic".to_owned()));
    }
    if frame[4] != WAL_VERSION {
        return Err(StateError::Backend(format!(
            "unsupported WAL frame version {}",
            frame[4]
        )));
    }
    let payload_len = u32::from_le_bytes(frame[5..9].try_into().expect("4 bytes")) as usize;
    if frame.len() != 9 + payload_len + 8 {
        return Err(StateError::Backend("WAL frame length mismatch".to_owned()));
    }
    let payload = &frame[9..9 + payload_len];
    let checksum = &frame[9 + payload_len..];
    let expected = Sha256::digest(payload);
    if checksum != &expected[..8] {
        return Err(StateError::Backend("corrupt WAL frame checksum".to_owned()));
    }

    let mut pos = 0usize;
    let block_num = read_u32(payload, &mut pos)?;
    let block_id_arr: [u8; 32] = read_exact_slice(payload, &mut pos, 32)?
        .try_into()
        .expect("32 bytes");
    let block_id = Checksum256::from_bytes(block_id_arr);

    let fwd_count = read_u32(payload, &mut pos)? as usize;
    let mut forward_ops = Vec::with_capacity(fwd_count);
    for _ in 0..fwd_count {
        let kind = read_u8(payload, &mut pos)?;
        let slot_raw = read_u8(payload, &mut pos)?;
        let slot = StorageSlot::from_u8(slot_raw)
            .ok_or_else(|| StateError::Backend(format!("invalid WAL slot {slot_raw}")))?;
        let key = read_bytes(payload, &mut pos)?;
        match kind {
            0 => forward_ops.push(StorageWriteOp::Delete { slot, key }),
            1 => {
                let value = read_bytes(payload, &mut pos)?;
                forward_ops.push(StorageWriteOp::Put { slot, key, value });
            }
            other => {
                return Err(StateError::Backend(format!(
                    "invalid WAL forward op kind {other}"
                )));
            }
        }
    }

    let rev_count = read_u32(payload, &mut pos)? as usize;
    let mut reverse_ops = Vec::with_capacity(rev_count);
    for _ in 0..rev_count {
        let slot_raw = read_u8(payload, &mut pos)?;
        let slot = StorageSlot::from_u8(slot_raw)
            .ok_or_else(|| StateError::Backend(format!("invalid WAL reverse slot {slot_raw}")))?;
        let key = read_bytes(payload, &mut pos)?;
        let prev_tag = read_u8(payload, &mut pos)?;
        let prev_entry = match prev_tag {
            0 => None,
            1 | 2 => {
                let value = if prev_tag == 2 {
                    Some(read_bytes(payload, &mut pos)?)
                } else {
                    None
                };
                let has_bn = read_u8(payload, &mut pos)?;
                let modified_at_block = match has_bn {
                    0 => None,
                    1 => Some(read_u32(payload, &mut pos)?),
                    other => {
                        return Err(StateError::Backend(format!(
                            "invalid WAL block tag {other}"
                        )));
                    }
                };
                Some(OverlayEntry {
                    value,
                    modified_at_block,
                })
            }
            other => {
                return Err(StateError::Backend(format!(
                    "invalid WAL reverse prev tag {other}"
                )));
            }
        };
        reverse_ops.push(BlockReverseOp {
            slot,
            key,
            prev_entry,
        });
    }

    if pos != payload.len() {
        return Err(StateError::Backend(
            "trailing unparsed bytes in WAL frame".to_owned(),
        ));
    }
    Ok(ReversibleBlock::new(
        block_num,
        block_id,
        forward_ops,
        reverse_ops,
    ))
}

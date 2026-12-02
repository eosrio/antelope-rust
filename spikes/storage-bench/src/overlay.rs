//! 3-level nested undo session ([`BlockSession`]) and bounded-RAM reversible overlay
//! with disk WAL spillover ([`ReversibleOverlay`]) for Savanna finality-stall resilience.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use antelope_state::UndoLevel;
use anyhow::{Context, Result, bail};

use crate::backend::{ReadView, StorageBackend, TableId, TempDbDir, WriteOp};
use crate::encoding::{
    ContractRow, encode_double_index_key, encode_i64_index_key, encode_key256_index_key,
    encode_primary_key,
};

/// Prior overlay entry state before a mutation inside an undo frame.
/// - `None`: key was not present in the block overlay before this mutation.
/// - `Some(None)`: key had a tombstone in the block overlay.
/// - `Some(Some(val))`: key had a live written value in the block overlay.
#[derive(Debug, Clone)]
struct UndoRecord {
    table: TableId,
    key: Vec<u8>,
    prev_overlay: Option<Option<Vec<u8>>>,
}

#[derive(Debug)]
struct UndoFrame {
    level: UndoLevel,
    records: Vec<UndoRecord>,
}

/// Active single-block execution session supporting 3-level nested undo
/// (`Block` -> `ScheduledTx` -> `Transaction`/Action) over any committed [`ReadView`].
pub struct BlockSession<'a> {
    base: Box<dyn ReadView + 'a>,
    overlay: [BTreeMap<Vec<u8>, Option<Vec<u8>>>; 4],
    undo_stack: Vec<UndoFrame>,
}

impl<'a> BlockSession<'a> {
    /// Starts a new block session backed by an MVCC snapshot of `backend`.
    pub fn open(backend: &'a dyn StorageBackend) -> Result<Self> {
        let base = backend.begin_reader()?;
        Ok(Self {
            base,
            overlay: std::array::from_fn(|_| BTreeMap::new()),
            undo_stack: Vec::with_capacity(4),
        })
    }

    /// Pushes a nested undo session at `level`.
    pub fn begin_session(&mut self, level: UndoLevel) {
        self.undo_stack.push(UndoFrame {
            level,
            records: Vec::new(),
        });
    }

    /// Squashes the top session into its parent session (or finalizes at depth 1).
    pub fn squash(&mut self) -> Result<()> {
        let Some(mut top) = self.undo_stack.pop() else {
            bail!("squash called with empty undo stack");
        };
        if let Some(parent) = self.undo_stack.last_mut() {
            parent.records.append(&mut top.records);
        }
        Ok(())
    }

    /// Rolls back all mutations recorded in the top session in reverse order.
    pub fn undo(&mut self) -> Result<()> {
        let Some(top) = self.undo_stack.pop() else {
            bail!("undo called with empty undo stack");
        };
        let _level = top.level;
        for rec in top.records.into_iter().rev() {
            let map = &mut self.overlay[rec.table as usize];
            match rec.prev_overlay {
                Some(prev) => {
                    map.insert(rec.key, prev);
                }
                None => {
                    map.remove(&rec.key);
                }
            }
        }
        Ok(())
    }

    /// Reads a key checking the live block overlay first, falling back to committed base state.
    pub fn get_raw(&self, table: TableId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(ov) = self.overlay[table as usize].get(key) {
            return Ok(ov.clone());
        }
        self.base.get(table, key)
    }

    fn put_raw(&mut self, table: TableId, key: Vec<u8>, value: Vec<u8>) {
        let prev = self.overlay[table as usize].insert(key.clone(), Some(value));
        if let Some(frame) = self.undo_stack.last_mut() {
            frame.records.push(UndoRecord {
                table,
                key,
                prev_overlay: prev,
            });
        }
    }

    fn del_raw(&mut self, table: TableId, key: Vec<u8>) {
        let prev = self.overlay[table as usize].insert(key.clone(), None);
        if let Some(frame) = self.undo_stack.last_mut() {
            frame.records.push(UndoRecord {
                table,
                key,
                prev_overlay: prev,
            });
        }
    }

    /// Inserts or updates a full [`ContractRow`], maintaining primary + `idx_i64` +
    /// `idx_double` (preserving exact IEEE-754 bits) + `idx_256` atomically.
    pub fn upsert_row(&mut self, row: &ContractRow) -> Result<()> {
        let pk_bytes = encode_primary_key(row.pk).to_vec();
        if let Some(old_bytes) = self.get_raw(TableId::Primary, &pk_bytes)? {
            let old = ContractRow::from_bytes(row.pk, &old_bytes)?;
            self.remove_secondary_keys(&old);
        }
        self.put_raw(TableId::Primary, pk_bytes, row.to_bytes());
        self.insert_secondary_keys(row);
        Ok(())
    }

    /// Deletes a row by primary key if present, cleaning up all 3 secondary indexes.
    pub fn delete_row(&mut self, pk: u64) -> Result<bool> {
        let pk_bytes = encode_primary_key(pk).to_vec();
        let Some(old_bytes) = self.get_raw(TableId::Primary, &pk_bytes)? else {
            return Ok(false);
        };
        let old = ContractRow::from_bytes(pk, &old_bytes)?;
        self.remove_secondary_keys(&old);
        self.del_raw(TableId::Primary, pk_bytes);
        Ok(true)
    }

    fn insert_secondary_keys(&mut self, row: &ContractRow) {
        self.put_raw(
            TableId::IdxI64,
            encode_i64_index_key(row.sec_i64, row.pk).to_vec(),
            Vec::new(),
        );
        self.put_raw(
            TableId::IdxDouble,
            encode_double_index_key(row.sec_double, row.pk).to_vec(),
            row.sec_double.to_bits().to_le_bytes().to_vec(),
        );
        self.put_raw(
            TableId::Idx256,
            encode_key256_index_key(row.sec_256, row.pk).to_vec(),
            Vec::new(),
        );
    }

    fn remove_secondary_keys(&mut self, row: &ContractRow) {
        self.del_raw(
            TableId::IdxI64,
            encode_i64_index_key(row.sec_i64, row.pk).to_vec(),
        );
        self.del_raw(
            TableId::IdxDouble,
            encode_double_index_key(row.sec_double, row.pk).to_vec(),
        );
        self.del_raw(
            TableId::Idx256,
            encode_key256_index_key(row.sec_256, row.pk).to_vec(),
        );
    }

    /// Consumes the completed block session (must be at depth 0) and emits the coalesced
    /// net [`WriteOp`] batch ready for atomic commit to a [`StorageBackend`].
    pub fn into_write_ops(self) -> Result<Vec<WriteOp>> {
        if !self.undo_stack.is_empty() {
            bail!(
                "cannot finalize BlockSession with {} open undo frame(s)",
                self.undo_stack.len()
            );
        }
        let total_hint: usize = self.overlay.iter().map(BTreeMap::len).sum();
        let mut ops = Vec::with_capacity(total_hint);
        for tid in TableId::ALL {
            for (key, val_opt) in &self.overlay[tid as usize] {
                match val_opt {
                    Some(value) => ops.push(WriteOp::Put {
                        table: tid,
                        key: key.clone(),
                        value: value.clone(),
                    }),
                    None => ops.push(WriteOp::Del {
                        table: tid,
                        key: key.clone(),
                    }),
                }
            }
        }
        Ok(ops)
    }
}

// ============================================================================
// Bounded-RAM Reversible Overlay with Disk WAL Spillover (Bench 5)
// ============================================================================

#[derive(Debug)]
struct BufferedBlock {
    block_num: u64,
    ops: Vec<WriteOp>,
    ram_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct SpilledBlockMeta {
    block_num: u64,
    offset: u64,
    byte_len: u64,
}

/// Statistics tracked during a Savanna stalled-finality simulation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SpilloverStats {
    pub blocks_spilled_to_wal: usize,
    pub blocks_kept_in_ram: usize,
    pub peak_ram_bytes: usize,
    pub wal_bytes_on_disk: u64,
}

/// Bounded-RAM reversible block ring that spills the oldest unfinalized blocks to an
/// append-only disk WAL whenever `max_ram_blocks` or `max_ram_bytes` is exceeded.
pub struct ReversibleOverlay {
    max_ram_blocks: usize,
    max_ram_bytes: usize,
    hot_blocks: VecDeque<BufferedBlock>,
    spilled_blocks: VecDeque<SpilledBlockMeta>,
    current_ram_bytes: usize,
    peak_ram_bytes: usize,
    wal_bytes_written: u64,
    wal_writer: BufWriter<File>,
    wal_dir: TempDbDir,
}

impl ReversibleOverlay {
    /// Opens a reversible overlay backed by an auto-cleaned temporary disk WAL.
    pub fn new(label: &str, max_ram_blocks: usize, max_ram_bytes: usize) -> Result<Self> {
        let wal_dir = TempDbDir::new(label)?;
        let wal_path = wal_dir.path().join("reversible.wal");
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(&wal_path)
            .with_context(|| format!("failed to open reversible WAL at {}", wal_path.display()))?;
        Ok(Self {
            max_ram_blocks: max_ram_blocks.max(1),
            max_ram_bytes: max_ram_bytes.max(64 * 1024),
            hot_blocks: VecDeque::with_capacity(max_ram_blocks + 1),
            spilled_blocks: VecDeque::new(),
            current_ram_bytes: 0,
            peak_ram_bytes: 0,
            wal_bytes_written: 0,
            wal_writer: BufWriter::with_capacity(256 * 1024, file),
            wal_dir,
        })
    }

    /// Appends one unfinalized block's write-set to the reversible overlay, spilling the
    /// oldest hot blocks to disk WAL if the configured RAM cap would be exceeded.
    pub fn push_block(&mut self, block_num: u64, ops: Vec<WriteOp>) -> Result<()> {
        let ram_bytes: usize = ops.iter().map(WriteOp::approx_bytes).sum::<usize>() + 64;

        while !self.hot_blocks.is_empty()
            && (self.hot_blocks.len() >= self.max_ram_blocks
                || self.current_ram_bytes.saturating_add(ram_bytes) > self.max_ram_bytes)
        {
            self.spill_oldest()?;
        }

        self.current_ram_bytes = self.current_ram_bytes.saturating_add(ram_bytes);
        if self.current_ram_bytes > self.peak_ram_bytes {
            self.peak_ram_bytes = self.current_ram_bytes;
        }
        self.hot_blocks.push_back(BufferedBlock {
            block_num,
            ops,
            ram_bytes,
        });
        Ok(())
    }

    fn spill_oldest(&mut self) -> Result<()> {
        let Some(oldest) = self.hot_blocks.pop_front() else {
            return Ok(());
        };
        self.current_ram_bytes = self.current_ram_bytes.saturating_sub(oldest.ram_bytes);

        let offset = self.wal_bytes_written;
        let encoded = encode_wal_frame(oldest.block_num, &oldest.ops)?;
        self.wal_writer
            .write_all(&encoded)
            .context("failed writing block frame to reversible WAL")?;
        let byte_len = encoded.len() as u64;
        self.wal_bytes_written += byte_len;

        self.spilled_blocks.push_back(SpilledBlockMeta {
            block_num: oldest.block_num,
            offset,
            byte_len,
        });
        Ok(())
    }

    /// Flushes WAL buffers and returns current RAM/disk spillover statistics.
    pub fn stats(&mut self) -> Result<SpilloverStats> {
        self.wal_writer.flush().context("failed flushing WAL")?;
        Ok(SpilloverStats {
            blocks_spilled_to_wal: self.spilled_blocks.len(),
            blocks_kept_in_ram: self.hot_blocks.len(),
            peak_ram_bytes: self.peak_ram_bytes,
            wal_bytes_on_disk: self.wal_bytes_written,
        })
    }

    /// Replays all spilled blocks from disk WAL followed by all hot RAM blocks in exact
    /// block order into `backend`, simulating Savanna finality recovery after a stall.
    pub fn finalize_all(&mut self, backend: &dyn StorageBackend) -> Result<usize> {
        self.wal_writer
            .flush()
            .context("failed flushing WAL before finalization replay")?;

        let mut replayed = 0usize;
        if !self.spilled_blocks.is_empty() {
            let wal_path = self.wal_dir.path().join("reversible.wal");
            let mut reader = BufReader::with_capacity(256 * 1024, File::open(&wal_path)?);
            while let Some(meta) = self.spilled_blocks.pop_front() {
                reader.seek(SeekFrom::Start(meta.offset))?;
                let mut frame = vec![0u8; meta.byte_len as usize];
                reader.read_exact(&mut frame)?;
                let (decoded_num, ops) = decode_wal_frame(&frame)?;
                if decoded_num != meta.block_num {
                    bail!(
                        "WAL corruption: expected block {}, decoded block {}",
                        meta.block_num,
                        decoded_num
                    );
                }
                backend.apply_batch(&ops)?;
                replayed += 1;
            }
        }

        while let Some(block) = self.hot_blocks.pop_front() {
            self.current_ram_bytes = self.current_ram_bytes.saturating_sub(block.ram_bytes);
            backend.apply_batch(&block.ops)?;
            replayed += 1;
        }
        backend.sync()?;
        Ok(replayed)
    }
}

fn encode_wal_frame(block_num: u64, ops: &[WriteOp]) -> Result<Vec<u8>> {
    let cap: usize = 12 + ops.iter().map(WriteOp::approx_bytes).sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&block_num.to_le_bytes());
    out.extend_from_slice(&u32::try_from(ops.len())?.to_le_bytes());
    for op in ops {
        match op {
            WriteOp::Put { table, key, value } => {
                out.push(0);
                out.push(*table as u8);
                out.extend_from_slice(&u32::try_from(key.len())?.to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&u32::try_from(value.len())?.to_le_bytes());
                out.extend_from_slice(value);
            }
            WriteOp::Del { table, key } => {
                out.push(1);
                out.push(*table as u8);
                out.extend_from_slice(&u32::try_from(key.len())?.to_le_bytes());
                out.extend_from_slice(key);
            }
        }
    }
    Ok(out)
}

fn decode_wal_frame(frame: &[u8]) -> Result<(u64, Vec<WriteOp>)> {
    if frame.len() < 12 {
        bail!("truncated WAL frame");
    }
    let block_num = u64::from_le_bytes(frame[0..8].try_into().expect("8 bytes"));
    let count = u32::from_le_bytes(frame[8..12].try_into().expect("4 bytes")) as usize;
    let mut pos = 12usize;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = *frame.get(pos).context("WAL frame EOF on tag")?;
        let tid_raw = *frame.get(pos + 1).context("WAL frame EOF on table")?;
        let table = TableId::from_u8(tid_raw).context("WAL invalid table id")?;
        pos += 2;

        let klen = u32::from_le_bytes(
            frame
                .get(pos..pos + 4)
                .context("WAL EOF on klen")?
                .try_into()
                .expect("4 bytes"),
        ) as usize;
        pos += 4;
        let key = frame
            .get(pos..pos + klen)
            .context("WAL EOF on key")?
            .to_vec();
        pos += klen;

        match tag {
            0 => {
                let vlen = u32::from_le_bytes(
                    frame
                        .get(pos..pos + 4)
                        .context("WAL EOF on vlen")?
                        .try_into()
                        .expect("4 bytes"),
                ) as usize;
                pos += 4;
                let value = frame
                    .get(pos..pos + vlen)
                    .context("WAL EOF on value")?
                    .to_vec();
                pos += vlen;
                ops.push(WriteOp::Put { table, key, value });
            }
            1 => {
                ops.push(WriteOp::Del { table, key });
            }
            _ => bail!("WAL invalid op tag {tag}"),
        }
    }
    if pos != frame.len() {
        bail!(
            "WAL trailing bytes: consumed {pos}, frame len {}",
            frame.len()
        );
    }
    Ok((block_num, ops))
}

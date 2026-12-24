//! Single-writer legacy DPoS fork choice. Only the selected path owns execution undo
//! sessions. Side branches retain signed blocks, never independent copies of the database.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use antelope_chain::{
    ChainError, CodeCacheBinding, ExecutionTier, PreRecoveredTx, SavannaChainController,
    ShipTableRegistry, SpeculativeTrxOptions, SpeculativeTrxPolicy, TransactionTrace,
    exec::{LegacyBlockExecutor, LegacyBlockTraces},
    legacy_dpos::{LegacyDposState, LegacyReplayState},
    ship::ShipBlockDeltas,
    state_wasm_config_to_frontend,
};
use antelope_primitives::{
    BlockHeader, ChainSpec, Checksum256, FcDecode, FcEncode, PackedTransaction,
    ProducerAuthoritySchedule, SignedBlock, Transaction, WirePublicKey,
};
use antelope_state::{
    ChainState, DEFAULT_MAX_REVERSIBLE_BLOCKS, DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES,
    FinalizedBackend, StateError, StateStore,
};
use anyhow::{Context, Result, ensure};

use super::{BlockGate, LocalApplyError, UnlinkableBlockError};
use crate::block_log::{BlockLog, ForkDbEntry, ForkDbStore};
use crate::ship_server::{BlockPosition, ShipArchive, ShipBlockRecord};
use crate::ship_store::ShipStorageFormat;
use crate::ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces};

#[derive(Clone, Copy, Debug)]
pub(super) struct LegacyShipConfig {
    pub emit_traces: bool,
    pub emit_deltas: bool,
    pub trace_debug_mode: bool,
    pub store_raw_block: bool,
    pub hybrid_cutoff: Option<u32>,
    pub allows_pruned_prefix: bool,
}

pub(super) struct LegacyShipRecorder {
    archive: ShipArchive,
    cfg: LegacyShipConfig,
    spec: ChainSpec,
    ship_table_registry: Arc<ShipTableRegistry>,
    // Records of the selected branch above LIB, oldest first.
    pending: VecDeque<ShipBlockRecord>,
    // Like Spring, the selected branch is written at the head, not at LIB. These are the
    // reversible records the archive holds from this run, oldest first. A fork rewrites
    // them from the fork point, which is always above LIB.
    published: VecDeque<BlockPosition>,
    // The archive's tip when this recorder took over. Records up to it are history the
    // archive already held: they are checked when final and never rewritten.
    held_tip: u32,
    // Spring-format logs don't persist LIB, so a restart could not tell this node's
    // reversible records from history it was given. They keep LIB-time writes.
    publishes_head: bool,
}

impl LegacyShipRecorder {
    pub(super) fn new(
        archive: ShipArchive,
        cfg: LegacyShipConfig,
        spec: ChainSpec,
        ship_table_registry: Arc<ShipTableRegistry>,
    ) -> Self {
        let held_tip = archive
            .disk_stats()
            .filter(|stats| stats.total_block_count > 0)
            .map_or(0, |stats| stats.last_block_num);
        let publishes_head = archive.disk_format() != Some(ShipStorageFormat::Spring);
        Self {
            archive,
            cfg,
            spec,
            ship_table_registry,
            pending: VecDeque::new(),
            published: VecDeque::new(),
            held_tip,
            publishes_head,
        }
    }

    /// Opens the recorder after a restart. Records above every final height were written at
    /// the head and may belong to a branch that the replay will not select. They are dropped
    /// before anything is served, and the replay writes the selected branch again.
    ///
    /// `committed` is the state checkpoint. The archive's own stored LIB also counts: a
    /// repack stores every record as final, so history the archive was given is never
    /// dropped here.
    pub(super) fn resume(
        archive: ShipArchive,
        cfg: LegacyShipConfig,
        spec: ChainSpec,
        ship_table_registry: Arc<ShipTableRegistry>,
        committed: u32,
        log: &BlockLog,
    ) -> Result<Self> {
        if archive.disk_format() != Some(ShipStorageFormat::Spring)
            && let Some(stats) = archive.disk_stats()
            && stats.total_block_count > 0
        {
            let stored_lib = archive.status_v1().base.last_irreversible.block_num;
            let mut floor = committed
                .max(stored_lib)
                .max(cfg.hybrid_cutoff.unwrap_or(0));
            let tip = stats.last_block_num.max(stats.max_catalog_last_block_num);
            // `finalize` appends newly final blocks to the block log before it rewrites them
            // in SHiP. A crash in between leaves a losing branch's record at a height the log
            // already holds as final, so past the checkpoint the archive is kept only where
            // it agrees with the log.
            let log_end = log.last_block_num().unwrap_or(0).min(tip);
            while floor < log_end {
                let next = floor + 1;
                let final_id = log.get_block_id_by_num(next)?;
                if final_id.is_none() || archive.get_block_id(next) != final_id {
                    break;
                }
                floor = next;
            }
            if tip > floor {
                let removed = archive.truncate_from(floor + 1).with_context(|| {
                    format!("trimming reversible legacy SHiP records above #{floor}")
                })?;
                tracing::info!(
                    floor,
                    tip,
                    removed,
                    "trimmed reversible legacy SHiP records left by the previous run"
                );
            }
        }
        Ok(Self::new(archive, cfg, spec, ship_table_registry))
    }

    pub(super) fn write_genesis<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        raw_genesis: &[u8],
        id: Checksum256,
    ) -> Result<()> {
        let deltas = self
            .cfg
            .emit_deltas
            .then(|| {
                let mut bytes = Vec::new();
                self.ship_table_registry
                    .write_genesis_deltas(state, &mut bytes)?;
                Ok::<_, anyhow::Error>(bytes)
            })
            .transpose()?;
        let record = ShipBlockRecord {
            block_num: 1,
            block_id: id,
            prev_block_id: Some(Checksum256::default()),
            raw_block: self.cfg.store_raw_block.then(|| raw_genesis.to_vec()),
            // Synthetic block #1 seeds the database and executes no transactions.
            traces: self.cfg.emit_traces.then(|| vec![0]),
            deltas,
            finality_data: None,
        };
        let pos = BlockPosition {
            block_num: 1,
            block_id: id,
        };
        self.record_block(record, pos)?;
        self.archive
            .flush_irreversible(1)
            .context("flushing legacy genesis SHiP record")?;
        self.archive
            .sync_disk()
            .context("syncing legacy genesis SHiP record")?;
        Ok(())
    }

    fn needs_execution_history(&self) -> bool {
        self.cfg.emit_traces || self.cfg.emit_deltas
    }

    fn build_record(
        &self,
        block: &SignedBlock,
        raw: &[u8],
        id: Checksum256,
        traces: Option<&LegacyBlockTraces>,
        deltas: Option<ShipBlockDeltas>,
    ) -> Result<ShipBlockRecord> {
        let header = &block.signed_header.header;
        let packed_traces = if self.cfg.emit_traces {
            let traces = traces.context("missing legacy execution traces for SHiP")?;
            Some(pack_block_ship_traces(
                &ShipBlockTraceInputs {
                    block,
                    block_time_us: self.spec.timing.slot_to_timestamp_us(header.timestamp)?,
                    prev_block_id: &header.previous,
                    no_dup_deferred_id_active: traces.no_dup_deferred_id_active,
                    onblock: traces.onblock_trace.as_ref(),
                    onblock_extras: traces.onblock_trace_extras.as_ref(),
                    traces: &traces.transaction_traces,
                    extras: Some(&traces.ship_trace_extras),
                    deltas: deltas.as_ref(),
                },
                self.cfg.trace_debug_mode,
            )?)
        } else {
            None
        };
        let packed_deltas = if self.cfg.emit_deltas {
            deltas.map(|d| d.to_ship_bytes()).transpose()?
        } else {
            None
        };
        Ok(ShipBlockRecord {
            block_num: block.block_num(),
            block_id: id,
            prev_block_id: Some(header.previous),
            raw_block: self.cfg.store_raw_block.then(|| raw.to_vec()),
            traces: packed_traces,
            deltas: packed_deltas,
            finality_data: None,
        })
    }

    fn record_block(&self, record: ShipBlockRecord, lib: BlockPosition) -> Result<()> {
        let head = BlockPosition {
            block_num: record.block_num,
            block_id: record.block_id,
        };
        let is_spring = self.archive.disk_format() == Some(ShipStorageFormat::Spring);
        // Spring has no raw-block catalog; finality-only legacy blocks carry no streams.
        if is_spring
            && record.raw_block.is_none()
            && record.traces.is_none()
            && record.deltas.is_none()
            && record.finality_data.is_none()
        {
            return Ok(());
        }
        if let Some(cutoff) = self.cfg.hybrid_cutoff
            && head.block_num <= cutoff
        {
            let stored = self.archive.get_block_id(head.block_num);
            ensure!(
                stored == Some(head.block_id),
                "Hybrid SHiP history at #{} disagrees with legacy replay (stored {:?}, expected {})",
                head.block_num,
                stored,
                head.block_id
            );
            self.archive.advance_validated_head(head, lib);
            return Ok(());
        }
        if let Some(stats) = self.archive.disk_stats()
            && stats.total_block_count > 0
            && head.block_num <= stats.last_block_num
            && head.block_num <= self.held_tip
        {
            if self.cfg.allows_pruned_prefix && head.block_num < stats.begin_block_num {
                self.archive.advance_validated_head(head, lib);
                return Ok(());
            }
            let stored = self.archive.get_block_id(head.block_num);
            if stored.is_none()
                && is_spring
                && !self.cfg.emit_traces
                && !self.cfg.emit_deltas
                && record.finality_data.is_none()
                && head.block_num < stats.begin_block_num
            {
                self.archive.advance_validated_head(head, lib);
                return Ok(());
            }
            ensure!(
                stored == Some(head.block_id),
                "existing SHiP history is missing block #{} or disagrees with legacy replay",
                head.block_num
            );
            let require_raw_block = self.cfg.store_raw_block
                && !self.archive.archive_omits_raw_block_at(head.block_num);
            let mut missing = Vec::new();
            match self.archive.get_block(head.block_num) {
                Some(existing) => {
                    if self.cfg.emit_traces && existing.traces.is_none() {
                        missing.push("traces");
                    }
                    if self.cfg.emit_deltas && existing.deltas.is_none() {
                        missing.push("deltas");
                    }
                    if require_raw_block && existing.raw_block.is_none() {
                        missing.push("raw_block");
                    }
                }
                None => {
                    missing.push("record");
                }
            }
            ensure!(
                missing.is_empty(),
                "existing SHiP history has missing streams [{}] at block #{}",
                missing.join(", "),
                head.block_num
            );
            self.archive.advance_validated_head(head, lib);
            return Ok(());
        }
        self.archive
            .try_record_block(record, head, lib)
            .with_context(|| format!("writing legacy SHiP block #{}", head.block_num))?;
        Ok(())
    }

    // Writes the oldest staged record unless the archive already holds it from the head.
    // Returns whether it was already held.
    fn write_front(&mut self, lib: BlockPosition) -> Result<bool> {
        let record = self
            .pending
            .pop_front()
            .context("missing staged legacy SHiP block at LIB advancement")?;
        let pos = BlockPosition {
            block_num: record.block_num,
            block_id: record.block_id,
        };
        if self.published.front() == Some(&pos) {
            self.published.pop_front();
            return Ok(true);
        }
        if self
            .published
            .front()
            .is_some_and(|front| front.block_num <= pos.block_num)
        {
            // The archive holds a losing branch from here on. Writing this record rewinds it.
            self.published.clear();
        }
        self.record_block(record, lib)?;
        Ok(false)
    }

    /// Writes the selected branch above LIB to the archive, rewriting a losing suffix
    /// from the fork point.
    fn publish_head(&mut self, lib: BlockPosition) -> Result<()> {
        if !self.publishes_head {
            return Ok(());
        }
        let base = lib.block_num + 1;
        if let Some(front) = self.pending.front() {
            ensure!(
                front.block_num == base,
                "staged legacy SHiP block #{} does not follow LIB #{}",
                front.block_num,
                lib.block_num
            );
        }
        let at = |height: u32| -> Option<&ShipBlockRecord> {
            self.pending.get(height.checked_sub(base)? as usize)
        };
        let kept = self
            .published
            .iter()
            .take_while(|p| at(p.block_num).is_some_and(|r| r.block_id == p.block_id))
            .count();
        if let Some(stale) = self.published.get(kept).map(|p| p.block_num) {
            ensure!(
                stale > lib.block_num,
                "legacy SHiP fork at #{stale} would rewrite final block (LIB #{})",
                lib.block_num
            );
            if at(stale).is_none() {
                // The selected head is below the losing suffix: nothing rewrites it.
                self.archive
                    .truncate_from(stale)
                    .with_context(|| format!("dropping losing legacy SHiP blocks from #{stale}"))?;
            }
            self.published.truncate(kept);
        }
        let next = self
            .published
            .back()
            .map_or(base.max(self.held_tip + 1), |p| p.block_num + 1);
        let Some(first) = next.checked_sub(base) else {
            return Ok(());
        };
        for index in first as usize..self.pending.len() {
            let record = self.pending[index].clone();
            let pos = BlockPosition {
                block_num: record.block_num,
                block_id: record.block_id,
            };
            self.record_block(record, lib)?;
            self.published.push_back(pos);
        }
        Ok(())
    }

    fn flush_prefix(&mut self, count: usize, lib: BlockPosition, sync: bool) -> Result<()> {
        let mut held = false;
        for _ in 0..count {
            held |= self.write_front(lib)?;
        }
        if held {
            // Records written at the head carry the LIB of their own time.
            self.archive.advance_validated_head(lib, lib);
        }
        self.archive
            .flush_irreversible(lib.block_num)
            .with_context(|| format!("flushing legacy SHiP through #{}", lib.block_num))?;
        if sync {
            self.archive
                .sync_disk()
                .with_context(|| format!("syncing legacy SHiP through #{}", lib.block_num))?;
        }
        Ok(())
    }

    fn flush_remaining_for_handoff(&mut self, lib: BlockPosition) -> Result<()> {
        let mut held = false;
        while !self.pending.is_empty() {
            held |= self.write_front(lib)?;
        }
        if held {
            self.archive.advance_validated_head(lib, lib);
        }
        self.archive
            .flush_irreversible(lib.block_num)
            .with_context(|| {
                format!(
                    "flushing legacy SHiP for Savanna handoff #{}",
                    lib.block_num
                )
            })?;
        self.archive
            .sync_disk()
            .context("syncing legacy SHiP for Savanna handoff")?;
        Ok(())
    }

    fn flush_and_sync(&self, lib: u32) -> Result<()> {
        self.archive
            .flush_irreversible(lib)
            .with_context(|| format!("flushing legacy SHiP at #{lib}"))?;
        self.archive
            .sync_disk()
            .context("syncing legacy SHiP store")?;
        Ok(())
    }
}

/// A block that joined the selected branch in the last successful push, with the transaction
/// IDs it carries in receipt order, taken from its execution traces.
pub(super) struct JoinedBlock {
    pub(super) block_num: u32,
    pub(super) slot: antelope_primitives::BlockSlot,
    pub(super) included_trx_ids: Vec<Checksum256>,
    pub(super) transaction_traces: Vec<TransactionTrace>,
}

/// The transaction IDs a block carries, in receipt order, from its execution traces: a packed
/// transaction's ID is its trace's ID, and a transaction the block names by ID keeps that ID.
/// Every transaction of the block must have its trace at the same position; a count mismatch
/// is refused rather than truncated by `zip`.
pub(super) fn included_trx_ids(
    block: &SignedBlock,
    traces: &LegacyBlockTraces,
) -> Result<Vec<Checksum256>, ChainError> {
    if traces.transaction_traces.len() != block.transactions.len() {
        return Err(ChainError::ValidationFailed {
            block_num: block.block_num(),
            reason: format!(
                "legacy block carries {} transaction traces for {} receipts",
                traces.transaction_traces.len(),
                block.transactions.len()
            ),
        });
    }
    Ok(block
        .transactions
        .iter()
        .zip(&traces.transaction_traces)
        .map(|(receipt, trace)| match &receipt.trx {
            antelope_primitives::TransactionReceiptTrx::Id(id) => *id,
            antelope_primitives::TransactionReceiptTrx::Packed(_) => trace.id,
        })
        .collect())
}

pub(super) struct LegacyFollower<B: FinalizedBackend> {
    state: ChainState<B>,
    executor: LegacyBlockExecutor,
    code_binding: CodeCacheBinding,
    cache_dir: Option<PathBuf>,
    // Front is the durable anchor, not necessarily the DPoS LIB implied by its own votes.
    path: VecDeque<LegacyReplayState>,
    // A crash can leave part of the signed transition in the immutable log. It fences
    // fork choice even though its undo sessions must survive until a proper checkpoint.
    logged_transition: u32,
    // Selected parents already have this context in `path`. Keep only popped parents
    // here, bounded by the same admission and pruning rules as their signed bytes.
    side_parents: HashMap<Checksum256, Arc<LegacyDposState>>,
    fork_db: ForkDbStore,
    // Bounds losing branches only. The selected branch is never capped: a DPoS LIB
    // stall must not stop validation (undo state spills to the reversible WAL).
    side_budget: SideBudget,
    // Losing blocks refused for capacity. Refusal happens only after the candidate was
    // executed, and it is not held against the sender, so a resend must not pay that
    // cost again. Cleared whenever the selected branch changes.
    refused: RefusedIds,
    ship: Option<LegacyShipRecorder>,
    ship_table_registry: Arc<ShipTableRegistry>,
    native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
    action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
    gate: Option<Arc<BlockGate>>,
    failed: bool,
    /// Blocks that joined the selected branch in the last successful `push`, oldest first.
    /// The writer settles the transaction pool from these without unpacking block
    /// transactions again.
    joined: Vec<JoinedBlock>,
    /// Opt-in `[http] read_mode = "speculative"`: keep accepted signed non-dry-run speculative
    /// transaction writes squashed into one pending speculative block (`undo_depth == 1`) until
    /// [`Self::abort_pending_speculative_block`] runs. Defaults to `false` (`head` mode).
    keep_speculative_writes: bool,
    /// Pending-block tracking metadata for the currently open speculative pending block session.
    speculative_pending: antelope_chain::SpeculativePendingBlockState,
}

#[derive(Clone, Copy, Debug)]
struct SideBudget {
    blocks: usize,
    bytes: u64,
}

impl Default for SideBudget {
    fn default() -> Self {
        Self {
            blocks: DEFAULT_MAX_REVERSIBLE_BLOCKS as usize,
            bytes: DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES,
        }
    }
}

impl SideBudget {
    fn exceeded(self, blocks: usize, bytes: u64) -> bool {
        blocks > self.blocks || bytes > self.bytes
    }
}

const MAX_REFUSED_IDS: usize = 1024;
/// Maximum finalized legacy blocks buffered between durable sync boundaries during offline
/// archive / block-log replay (strictly BlockLog + SHiP durable before MDBX commit).
pub(super) const ARCHIVE_REPLAY_SYNC_INTERVAL: u32 = 256;

#[derive(Default)]
struct RefusedIds {
    order: VecDeque<Checksum256>,
    ids: HashSet<Checksum256>,
}

impl RefusedIds {
    fn contains(&self, id: &Checksum256) -> bool {
        self.ids.contains(id)
    }

    fn insert(&mut self, id: Checksum256) {
        if self.ids.insert(id) {
            self.order.push_back(id);
            if self.order.len() > MAX_REFUSED_IDS
                && let Some(old) = self.order.pop_front()
            {
                self.ids.remove(&old);
            }
        }
    }

    fn clear(&mut self) {
        self.order.clear();
        self.ids.clear();
    }
}

fn rank(head: &LegacyReplayState) -> (u32, u32, Checksum256) {
    (
        head.last_irreversible_block_num(),
        head.header().block_num(),
        head.block_id(),
    )
}

impl<B: FinalizedBackend> LegacyFollower<B> {
    #[cfg(test)]
    pub(super) fn open(
        state: ChainState<B>,
        spec: ChainSpec,
        tier: ExecutionTier,
        cache_dir: Option<PathBuf>,
        fork_db: ForkDbStore,
        log: &mut BlockLog,
        before_commit: &mut impl FnMut(&mut BlockLog, &ForkDbEntry, bool) -> Result<()>,
    ) -> Result<Self> {
        Self::open_with_ship(
            state,
            spec,
            tier,
            cache_dir,
            fork_db,
            None,
            Some(log),
            &mut |log, entry, sync| {
                if let Some(log) = log {
                    before_commit(log, entry, sync)?;
                }
                Ok(())
            },
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_with_ship(
        state: ChainState<B>,
        spec: ChainSpec,
        tier: ExecutionTier,
        cache_dir: Option<PathBuf>,
        fork_db: ForkDbStore,
        ship: Option<LegacyShipRecorder>,
        log: Option<&mut BlockLog>,
        before_commit: &mut impl FnMut(Option<&mut BlockLog>, &ForkDbEntry, bool) -> Result<()>,
    ) -> Result<Self> {
        let feature_registry = antelope_chain::ProtocolFeatureRegistry::for_spec(&spec)?;
        Self::open_with_ship_and_features(
            state,
            spec,
            feature_registry,
            ShipTableRegistry::spring_shared(),
            antelope_chain::NativeActionRegistry::spring_shared(),
            antelope_chain::ActionAdmissionRegistry::spring_shared(),
            CodeCacheBinding::spring_builtin(),
            tier,
            cache_dir,
            fork_db,
            ship,
            log,
            before_commit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_with_ship_and_features(
        mut state: ChainState<B>,
        spec: ChainSpec,
        feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
        ship_table_registry: Arc<ShipTableRegistry>,
        native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
        action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
        code_binding: CodeCacheBinding,
        tier: ExecutionTier,
        cache_dir: Option<PathBuf>,
        fork_db: ForkDbStore,
        ship: Option<LegacyShipRecorder>,
        mut log: Option<&mut BlockLog>,
        before_commit: &mut impl FnMut(Option<&mut BlockLog>, &ForkDbEntry, bool) -> Result<()>,
    ) -> Result<Self> {
        let anchor = LegacyReplayState::from_chain_state_with_feature_registry(
            spec,
            &mut state,
            feature_registry,
        )?;
        let gp = state
            .get_global_property()?
            .context("missing global properties")?;
        let wasm_config = state_wasm_config_to_frontend(&gp.wasm_configuration);
        let mut executor = LegacyBlockExecutor::new(tier, &wasm_config, cache_dir.clone())?;
        executor.set_code_cache_binding(code_binding.clone())?;
        executor.set_native_action_registry(Arc::clone(&native_action_registry));
        executor.set_action_admission_registry(Arc::clone(&action_admission_registry));

        let mut follower = Self {
            state,
            executor,
            code_binding,
            cache_dir,
            path: VecDeque::from([anchor]),
            logged_transition: 0,
            side_parents: HashMap::new(),
            fork_db,
            side_budget: SideBudget::default(),
            refused: RefusedIds::default(),
            ship,
            ship_table_registry,
            native_action_registry,
            action_admission_registry,
            gate: None,
            failed: false,
            joined: Vec::new(),
            keep_speculative_writes: false,
            speculative_pending: antelope_chain::SpeculativePendingBlockState::default(),
        };
        let inserted = match log.as_deref() {
            Some(block_log) => follower.replay_log(block_log)?,
            None => false,
        };
        let count = follower.fork_db.len();
        follower.replay_forks(log.as_deref())?;
        follower.finalize(&mut |entry, last| before_commit(log.as_deref_mut(), entry, last))?;
        follower.trim_side_branches(None);
        if inserted || follower.fork_db.len() != count {
            follower.fork_db.persist()?;
        }
        follower.publish_ship_head()?;
        // Startup replay has no writer to settle: do not hold trace ids of the last block.
        follower.joined.clear();
        Ok(follower)
    }

    // A log sync can outlive a state commit. Replay this fixed prefix even if its own
    // DPoS votes lag it. The proper writer takes over the log just after the critical block.
    fn replay_log(&mut self, log: &BlockLog) -> Result<bool> {
        let count = self.fork_db.len();
        let mut height = self.head().block_num();
        let last = log.last_block_num().unwrap_or(0);
        let batch_cap = self
            .state
            .reversible_limits()
            .max_in_memory_blocks
            .clamp(1, ARCHIVE_REPLAY_SYNC_INTERVAL);
        let mut uncommitted_legacy: u32 = 0;
        let flush_uncommitted =
            |follower: &mut Self, count: &mut u32, commit_height: u32| -> Result<()> {
                if *count == 0 {
                    return Ok(());
                }
                if follower.ship.is_some() {
                    let lib_id = follower
                        .at(commit_height)
                        .context("missing replayed legacy LIB state")?
                        .block_id();
                    if let Some(ship) = &mut follower.ship {
                        ship.flush_prefix(
                            *count as usize,
                            BlockPosition {
                                block_num: commit_height,
                                block_id: lib_id,
                            },
                            true,
                        )?;
                    }
                }
                follower
                    .state
                    .commit_irreversible_with_sync(commit_height, true)?;
                follower.path.drain(..(*count as usize));
                *count = 0;
                Ok(())
            };
        while height < last && !self.ready() {
            height += 1;
            let raw = log
                .get_raw_block_by_num(height)?
                .with_context(|| format!("missing finalized block #{height}"))?;
            let block = SignedBlock::from_fc_bytes_exact(&raw, "finalized signed block")?;
            let id = block.block_id()?;
            ensure!(
                block.block_num() == height && log.get_block_id_by_num(height)? == Some(id),
                "finalized block #{height} disagrees with block log index"
            );
            if !block.signed_header.header.is_legacy_block() {
                // Flush all preceding legacy blocks before entering the signed transition.
                flush_uncommitted(self, &mut uncommitted_legacy, height - 1)?;
            }
            self.extend(&block, &raw)
                .with_context(|| format!("replaying finalized DPoS block #{height}"))?;
            if self.head().is_legacy_block() {
                uncommitted_legacy += 1;
                if uncommitted_legacy >= batch_cap {
                    flush_uncommitted(self, &mut uncommitted_legacy, height)?;
                }
                continue;
            }

            // IF genesis invalidates the legacy block_state image. Keep all transition
            // bytes pinned, including records missing from a lagging fork_db.
            self.logged_transition = height;
            let previous_id = block.signed_header.header.previous;
            if let Some(entry) = self.fork_db.get_by_id(&id) {
                ensure!(
                    entry.block_num == height
                        && entry.previous_id == previous_id
                        && entry.raw_signed_block == raw,
                    "fork_db disagrees with logged transition block #{height}"
                );
            } else {
                self.fork_db.insert(ForkDbEntry {
                    block_num: height,
                    block_id: id,
                    previous_id,
                    raw_signed_block: raw,
                })?;
            }
        }
        if uncommitted_legacy > 0 {
            let tip_height = self.head().block_num();
            flush_uncommitted(self, &mut uncommitted_legacy, tip_height)?;
        }
        Ok(self.fork_db.len() != count)
    }

    fn replay_forks(&mut self, log: Option<&BlockLog>) -> Result<()> {
        let fixed = (self.head().block_num(), self.id());
        let mut stale = HashSet::new();
        let mut proper = Vec::new();
        // ForkDbStore is keyed by ID. Validate the big-endian height prefix before
        // relying on this parent-first order; only executed parents can be selected.
        let ids: Vec<_> = self.fork_db.entries().map(|e| e.block_id).collect();
        for id in ids {
            let entry = self.fork_db.get_by_id(&id).expect("retained during replay");
            let height = entry.block_num;
            ensure!(
                BlockHeader::num_from_id(&id) == height,
                "invalid fork_db height for {id}"
            );
            if height <= fixed.0 {
                // The logged transition entries were matched byte-for-byte above.
                if height <= self.lib().0 || !self.known(&id) {
                    stale.insert(id);
                }
                continue;
            }
            let raw = entry.raw_signed_block.clone();
            let block = SignedBlock::from_fc_bytes_exact(&raw, "fork_db block")?;
            ensure!(
                block.block_id()? == id && block.signed_header.header.previous == entry.previous_id,
                "fork_db metadata mismatch for {id}"
            );
            if block.is_proper_svnn_block() {
                proper.push(id);
                continue;
            }
            if entry.previous_id != fixed.1
                && (height - 1 == fixed.0 || stale.contains(&entry.previous_id))
            {
                stale.insert(id);
                continue;
            }
            self.consider(&block, &raw, id)
                .with_context(|| format!("replaying DPoS fork_db block {id}"))?;
        }

        // These bytes belong to a previous Savanna writer. Require a chain to the
        // selected critical head (possibly via the log), but never gate, execute or
        // trim them as legacy blocks. Their signatures and QCs still need verification.
        for id in &proper {
            let entry = self.fork_db.get_by_id(id).expect("retained during replay");
            let parent = entry.previous_id;
            let critical = self.head().block_num();
            let in_log = match log {
                Some(block_log) if entry.block_num - 1 > critical => {
                    block_log.get_block_id_by_num(entry.block_num - 1)? == Some(parent)
                }
                _ => false,
            };
            ensure!(
                self.ready()
                    && entry.block_num > critical
                    && (parent == self.id() || proper.binary_search(&parent).is_ok() || in_log),
                "proper Savanna fork_db block {id} does not descend from the critical block"
            );
        }
        for id in stale {
            self.fork_db.remove(&id);
        }
        Ok(())
    }

    pub(super) fn ready(&self) -> bool {
        self.tip().is_ready_for_savanna()
    }

    pub(super) fn into_savanna(
        mut self,
        tier: ExecutionTier,
    ) -> Result<(SavannaChainController<B>, ForkDbStore)> {
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        self.abort_pending_speculative_block()?;
        if self.ship.is_some() {
            let tip_lib_num = self.tip().last_irreversible_block_num();
            let tip_lib_id = self
                .at(tip_lib_num)
                .context("missing legacy handoff LIB state")?
                .block_id();
            if let Some(ship) = &mut self.ship {
                ship.flush_remaining_for_handoff(BlockPosition {
                    block_num: tip_lib_num,
                    block_id: tip_lib_id,
                })?;
            }
        }
        let handoff = self
            .path
            .pop_back()
            .expect("durable anchor")
            .into_savanna()?;
        drop(self.path);
        drop(self.executor);
        let mut controller =
            SavannaChainController::from_legacy_transition(self.state, handoff, tier)?;
        controller
            .set_ship_table_registry(Arc::clone(&self.ship_table_registry))
            .context("failed configuring SHiP table registry after legacy handoff")?;
        controller
            .set_native_action_registry(Arc::clone(&self.native_action_registry))
            .context("failed configuring native action registry after legacy handoff")?;
        controller
            .set_action_admission_registry(Arc::clone(&self.action_admission_registry))
            .context("failed configuring action admission registry after legacy handoff")?;
        if let Some(dir) = self.cache_dir {
            controller.set_cranelift_cache_dir(dir)?;
        }
        controller.set_code_cache_binding(self.code_binding)?;
        // Transfer the original Arc owners to preserve published weak references.
        // Only popped DPoS heads are losing forks; proper descendants await replay.
        if !self.side_parents.is_empty() {
            for id in self.side_parents.into_keys() {
                self.fork_db.remove(&id);
                if let Some(gate) = &self.gate {
                    gate.forget(&id);
                }
            }
            self.fork_db.persist()?;
        }
        Ok((controller, self.fork_db))
    }

    pub(super) fn set_gate(&mut self, gate: Arc<BlockGate>) {
        for id in self.ids() {
            gate.record_accepted(id);
        }
        self.gate = Some(gate);
    }

    pub(super) fn push(
        &mut self,
        block: &SignedBlock,
        raw: &[u8],
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<bool> {
        self.joined.clear();
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        ensure!(!self.ready(), "critical block requires Savanna handoff");
        ensure!(
            !block.is_proper_svnn_block(),
            "proper Savanna block before critical block"
        );
        let id = block.block_id()?;
        if self.known(&id) {
            return Ok(false);
        }
        let height = block.block_num();
        if self.refused.contains(&id) {
            return Err(Self::over_budget(height));
        }
        ensure!(
            height > self.logged_transition,
            "fork conflicts with logged transition"
        );
        // Keep exactly the bytes authenticated by apply_block. A mismatch must never
        // become the input to a later switch, startup replay, or irreversible log append.
        let packed = block.to_fc_bytes()?;
        ensure!(
            packed == raw,
            "legacy block #{height} does not match wire bytes"
        );
        self.fork_db.insert(ForkDbEntry {
            block_num: height,
            block_id: id,
            previous_id: block.signed_header.header.previous,
            raw_signed_block: packed,
        })?;
        let changed = match self.consider(block, raw, id) {
            Ok(changed) => changed,
            Err(err) => {
                self.fork_db.remove(&id);
                return Err(err);
            }
        };
        // After selecting a valid block, failure of any durability step requires a
        // restart. In particular, never keep accepting blocks after a partial log append.
        self.failed = true;
        if changed {
            self.refused.clear();
            self.finalize(before_commit)?;
        }
        if !self.trim_side_branches(Some(id)) {
            // Only a losing block is ever refused here, and only for local capacity:
            // it is valid, so the peer that relayed it is not at fault.
            self.failed = false;
            self.refused.insert(id);
            return Err(Self::over_budget(height));
        }
        // No admission may be published until *both* the selected and losing
        // branches can be reconstructed after an abrupt restart.
        self.fork_db.persist()?;
        if changed {
            self.publish_ship_head()?;
        }
        self.failed = false;
        Ok(changed)
    }

    /// Push one block from an offline Spring archive during genesis bootstrap, batching durable
    /// `BlockLog` + `SHiP` + MDBX + `fork_db` syncs every `ARCHIVE_REPLAY_SYNC_INTERVAL` finalized
    /// blocks while strictly preserving BlockLog/SHiP-before-MDBX crash ordering.
    ///
    /// Callers MUST invoke [`Self::flush_archive_batch`] after the archive loop finishes (or
    /// reaches [`Self::ready`]) to durably commit the final partial batch.
    pub(super) fn push_archive_block(
        &mut self,
        block: &SignedBlock,
        raw: &[u8],
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<bool> {
        self.joined.clear();
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        ensure!(!self.ready(), "critical block requires Savanna handoff");
        ensure!(
            !block.is_proper_svnn_block(),
            "proper Savanna block before critical block"
        );
        let id = block.block_id()?;
        if self.known(&id) {
            return Ok(false);
        }
        let height = block.block_num();
        ensure!(
            height > self.logged_transition,
            "fork conflicts with logged transition"
        );
        let packed = block.to_fc_bytes()?;
        ensure!(
            packed == raw,
            "legacy block #{height} does not match wire bytes"
        );
        self.fork_db.insert(ForkDbEntry {
            block_num: height,
            block_id: id,
            previous_id: block.signed_header.header.previous,
            raw_signed_block: packed,
        })?;
        let changed = match self.consider(block, raw, id) {
            Ok(changed) => changed,
            Err(err) => {
                self.fork_db.remove(&id);
                return Err(err);
            }
        };
        self.failed = true;
        if changed {
            self.refused.clear();
            let batch_cap = self
                .state
                .reversible_limits()
                .max_in_memory_blocks
                .clamp(1, ARCHIVE_REPLAY_SYNC_INTERVAL);
            let finalizable = self.tip().last_irreversible_block_num() - u32::from(self.ready());
            if finalizable.saturating_sub(self.lib().0) >= batch_cap {
                self.finalize(before_commit)?;
                self.fork_db.persist()?;
            }
        }
        self.failed = false;
        Ok(changed)
    }

    /// Durably flushes any remaining finalized blocks and reversible `fork_db` entries after an
    /// offline archive replay loop completes or reaches Savanna handoff.
    pub(super) fn flush_archive_batch(
        &mut self,
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        self.abort_pending_speculative_block()?;
        self.failed = true;
        self.finalize(before_commit)?;
        self.trim_side_branches(None);
        self.fork_db.persist()?;
        self.publish_ship_head()?;
        self.failed = false;
        Ok(())
    }

    // SHiP serves the selected head, as Spring does, once the branch survives a restart.
    fn publish_ship_head(&mut self) -> Result<()> {
        if self.ship.is_none() {
            return Ok(());
        }
        let (block_num, block_id) = self.lib();
        if let Some(ship) = &mut self.ship {
            ship.publish_head(BlockPosition {
                block_num,
                block_id,
            })?;
        }
        Ok(())
    }

    fn over_budget(height: u32) -> anyhow::Error {
        LocalApplyError(format!(
            "legacy side block #{height} does not fit the side-branch budget"
        ))
        .into()
    }

    fn consider(&mut self, block: &SignedBlock, raw: &[u8], id: Checksum256) -> Result<bool> {
        let parent = block.signed_header.header.previous;
        if parent != self.id() {
            // The fork store also contains not-yet-verified entries during startup.
            // Only parents that already passed execution are eligible. A forged child
            // must not force undo or re-execution of either branch. Linear extensions
            // authenticate just once, in apply_block below.
            let context = self
                .at(BlockHeader::num_from_id(&parent))
                .filter(|head| head.block_id() == parent)
                .map(LegacyReplayState::signing_context)
                .or_else(|| self.side_parents.get(&parent).cloned())
                .ok_or_else(|| UnlinkableBlockError {
                    block_num: block.block_num(),
                    block_id: id,
                    prev_id: parent,
                    head_block_num: self.head().block_num(),
                })?;
            context.precheck_block(block)?;
        } else if self.has_speculative_block() {
            // When an opt-in speculative pending block is open, verify the linear child's header
            // and producer signature before aborting pending writes so a forged block extending
            // head cannot wipe the pending block.
            self.tip().signing_context().precheck_block(block)?;
        }
        // Abort any open speculative pending block only after stateless wire/budget/header
        // checks succeed, immediately before mutating or switching `self.state`.
        self.abort_pending_speculative_block()?;
        let old = rank(self.tip());
        self.failed = true;
        let mut joined = self.switch_to(parent)?;
        let result = self.extend_state(block);
        let packed = match result {
            Ok((child, traces, deltas)) => {
                let included_trx_ids = match included_trx_ids(block, &traces) {
                    Ok(ids) => ids,
                    Err(err) => {
                        let _ = self.state.pop_reversible_block();
                        self.switch_to(old.2)?;
                        self.failed = false;
                        return Err(LocalApplyError(err.to_string()).into());
                    }
                };
                let record = if let Some(ship) = &self.ship {
                    match ship.build_record(block, raw, child.block_id(), Some(&traces), deltas) {
                        Ok(record) => Some(record),
                        Err(err) => {
                            let _ = self.state.pop_reversible_block();
                            self.switch_to(old.2)?;
                            self.failed = false;
                            return Err(LocalApplyError(format!(
                                "failed building legacy SHiP record at #{}: {err:#}",
                                block.block_num()
                            ))
                            .into());
                        }
                    }
                } else {
                    None
                };
                self.path.push_back(child);
                if let (Some(ship), Some(record)) = (&mut self.ship, record) {
                    ship.pending.push_back(record);
                }
                joined.push(JoinedBlock {
                    block_num: block.block_num(),
                    slot: block.signed_header.header.timestamp,
                    included_trx_ids,
                    transaction_traces: traces.transaction_traces,
                });
                Ok(())
            }
            Err(err) => Err(err),
        };
        if packed.is_ok() && rank(self.tip()) > old {
            self.failed = false;
            self.joined = joined;
            return Ok(true);
        }
        // Failed execution leaves us at the candidate's parent. A valid losing child
        // must also be popped. Both cases restore the old branch from verified bytes.
        // Keep the follower permanently stopped on storage backend failures and node-local
        // faults (e.g. a panicking profile native override or mismatched profile registry).
        self.switch_to(old.2)?;
        self.failed = matches!(
            packed,
            Err(
                ChainError::State(StateError::Backend(_) | StateError::NoActiveUndoSession)
                    | ChainError::LocalFault { .. }
            )
        );
        packed?;
        Ok(false)
    }

    fn extend_state(
        &mut self,
        block: &SignedBlock,
    ) -> std::result::Result<
        (
            LegacyReplayState,
            LegacyBlockTraces,
            Option<ShipBlockDeltas>,
        ),
        ChainError,
    > {
        let tip = self.path.back().expect("durable anchor");
        let emit_deltas = self
            .ship
            .as_ref()
            .is_some_and(|ship| ship.needs_execution_history() && ship.cfg.emit_deltas);
        tip.apply_block_with_history(&mut self.state, &mut self.executor, block, emit_deltas)
    }

    fn extend(&mut self, block: &SignedBlock, raw: &[u8]) -> Result<JoinedBlock> {
        let (child, traces, deltas) = self.extend_state(block)?;
        let included_trx_ids = match included_trx_ids(block, &traces) {
            Ok(ids) => ids,
            Err(err) => {
                let _ = self.state.pop_reversible_block();
                return Err(err.into());
            }
        };
        if let Some(ship) = &mut self.ship {
            let record =
                match ship.build_record(block, raw, child.block_id(), Some(&traces), deltas) {
                    Ok(record) => record,
                    Err(err) => {
                        let _ = self.state.pop_reversible_block();
                        return Err(err);
                    }
                };
            ship.pending.push_back(record);
        }
        self.path.push_back(child);
        Ok(JoinedBlock {
            block_num: block.block_num(),
            slot: block.signed_header.header.timestamp,
            included_trx_ids,
            transaction_traces: traces.transaction_traces,
        })
    }

    // Move execution and the header/feature/vote history together. Only previously
    // authenticated blocks can be on this path; an inability to restore one is fatal.
    // Returns the blocks replayed onto the selected branch, oldest first.
    fn switch_to(&mut self, mut id: Checksum256) -> Result<Vec<JoinedBlock>> {
        let mut joined = Vec::new();
        if id == self.id() {
            return Ok(joined);
        }
        let mut suffix = Vec::new();
        while self
            .at(BlockHeader::num_from_id(&id))
            .is_none_or(|h| h.block_id() != id)
        {
            let entry = self
                .fork_db
                .get_by_id(&id)
                .context("disconnected legacy branch")?;
            suffix.push(id);
            id = entry.previous_id;
        }
        while self.id() != id {
            let expected = (self.head().block_num(), self.id());
            ensure!(
                self.state.pop_reversible_block()? == Some(expected),
                "legacy undo history disagrees with selected fork"
            );
            let popped = self.path.pop_back().expect("reversible head");
            if let Some(ship) = &mut self.ship {
                let _ = ship.pending.pop_back();
            }
            self.side_parents
                .insert(expected.1, popped.signing_context());
        }
        for child in suffix.into_iter().rev() {
            let raw = self
                .fork_db
                .get_by_id(&child)
                .expect("connected branch")
                .raw_signed_block
                .clone();
            let block = SignedBlock::from_fc_bytes_exact(&raw, "legacy fork")?;
            joined.push(self.extend(&block, &raw)?);
            self.side_parents.remove(&child);
        }
        Ok(joined)
    }

    fn finalize(
        &mut self,
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<()> {
        let old = self.lib().0;
        // The replay LIB is capped at IF genesis, reached exactly at handoff.
        // Neither log nor backend may cross the last restartable legacy checkpoint.
        let lib = self.tip().last_irreversible_block_num() - u32::from(self.ready());
        if lib <= old {
            return Ok(());
        }
        for height in old + 1..=lib {
            let entry = self
                .canonical(height)
                .context("missing legacy block at LIB advancement")?;
            before_commit(entry, height == lib)?;
        }
        if self.ship.is_some() {
            let lib_id = self.at(lib).context("missing legacy LIB state")?.block_id();
            if let Some(ship) = &mut self.ship {
                ship.flush_prefix(
                    (lib - old) as usize,
                    BlockPosition {
                        block_num: lib,
                        block_id: lib_id,
                    },
                    true,
                )?;
            }
        }
        self.state.commit_irreversible_with_sync(lib, true)?;
        self.path.drain(..(lib - old) as usize);
        self.prune();
        Ok(())
    }

    fn prune(&mut self) {
        let (height, anchor) = self.lib();
        // A lagging disk image need not contain the losing parent at LIB. Remove
        // detached children at LIB+1 and propagate that decision in height order.
        let mut stale = HashSet::new();
        for entry in self.fork_db.entries() {
            if entry.block_num <= height
                || (entry.previous_id != anchor
                    && (entry.block_num - 1 == height || stale.contains(&entry.previous_id)))
            {
                stale.insert(entry.block_id);
            }
        }
        for id in stale {
            self.remove(&id);
        }
    }

    fn remove(&mut self, id: &Checksum256) {
        self.fork_db.remove(id);
        self.side_parents.remove(id);
        if let Some(gate) = &self.gate {
            gate.forget(id);
        }
    }

    // Returns false only when `incoming` itself is evicted; that admission is refused and
    // every previously retained branch stays intact.
    fn trim_side_branches(&mut self, incoming: Option<Checksum256>) -> bool {
        let mut side: Vec<_> = self
            .side_parents
            .keys()
            .filter_map(|id| Some((*id, self.fork_db.get_by_id(id)?.raw_signed_block.len())))
            .collect();
        let mut count = side.len();
        let mut bytes: u64 = side.iter().map(|&(_, len)| len as u64).sum();
        if !self.side_budget.exceeded(count, bytes) {
            return true;
        }
        // IDs start with the big-endian height. Evicting the highest first never leaves a
        // retained block without its parent, so every retained branch can be replayed.
        side.sort_unstable_by_key(|&(id, _)| id);
        let mut evict = Vec::new();
        for &(id, len) in side.iter().rev() {
            if !self.side_budget.exceeded(count, bytes) {
                break;
            }
            if Some(id) == incoming {
                self.remove(&id);
                return false;
            }
            evict.push(id);
            count -= 1;
            bytes -= len as u64;
        }
        for id in evict {
            self.remove(&id);
        }
        true
    }

    fn tip(&self) -> &LegacyReplayState {
        self.path.back().expect("durable anchor")
    }

    fn at(&self, height: u32) -> Option<&LegacyReplayState> {
        self.path.get(height.checked_sub(self.lib().0)? as usize)
    }

    pub(super) fn head(&self) -> &BlockHeader {
        self.tip().header()
    }

    pub(super) fn id(&self) -> Checksum256 {
        self.tip().block_id()
    }

    pub(super) fn actions_executed(&self) -> u32 {
        self.tip().actions_executed()
    }

    pub(super) fn lib(&self) -> (u32, Checksum256) {
        let root = &self.path[0];
        (root.header().block_num(), root.block_id())
    }

    pub(super) fn lib_slot(&self) -> antelope_primitives::BlockSlot {
        self.path[0].header().timestamp
    }

    pub(super) fn state(&self) -> &ChainState<B> {
        &self.state
    }

    pub(super) fn producer_schedules(
        &self,
    ) -> (ProducerAuthoritySchedule, ProducerAuthoritySchedule) {
        self.tip().producer_schedules()
    }

    pub(super) fn check_oop_compiler(&self) -> Result<(), String> {
        self.executor.check_oop_compiler()
    }

    pub(super) fn wasm_cache_stats(&self) -> antelope_chain::WasmCacheStats {
        self.executor.wasm_cache_stats()
    }

    pub(super) fn known(&self, id: &Checksum256) -> bool {
        self.at(BlockHeader::num_from_id(id))
            .is_some_and(|head| head.block_id() == *id)
            || self.side_parents.contains_key(id)
    }

    pub(super) fn len(&self) -> usize {
        self.path.len() - 1 + self.side_parents.len()
    }

    /// Takes the blocks that joined the selected branch in the last successful `push`,
    /// oldest first, with the transaction IDs their traces carry.
    pub(super) fn take_joined_blocks(&mut self) -> Vec<JoinedBlock> {
        std::mem::take(&mut self.joined)
    }

    /// Drops the joined-block ids retained by an offline replay that has no writer to
    /// settle them (startup log replay, archive replay).
    pub(super) fn clear_joined_blocks(&mut self) {
        self.joined.clear();
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = Checksum256> + '_ {
        self.fork_db
            .entries()
            .map(|e| e.block_id)
            .filter(|id| self.known(id))
    }

    pub(super) fn canonical(&self, height: u32) -> Option<&Arc<ForkDbEntry>> {
        self.fork_db.shared_entry(&self.at(height)?.block_id())
    }

    pub(super) fn flush(&mut self) -> Result<()> {
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        self.abort_pending_speculative_block()?;
        self.failed = true;
        if let Some(ship) = &self.ship {
            ship.flush_and_sync(self.lib().0)?;
        }
        self.state.sync_backend()?;
        self.failed = false;
        Ok(())
    }

    pub(super) const fn keeps_speculative_writes(&self) -> bool {
        self.keep_speculative_writes
    }

    pub(super) fn set_keep_speculative_writes(&mut self, enabled: bool) -> Result<()> {
        self.keep_speculative_writes = enabled;
        if !enabled && self.state.has_speculative_block() {
            self.abort_pending_speculative_block()?;
        }
        Ok(())
    }

    pub(super) const fn has_speculative_block(&self) -> bool {
        self.state.has_speculative_block()
    }

    pub(super) const fn speculative_block_generation(&self) -> u64 {
        self.state.speculative_block_generation()
    }

    /// Single canonical abort entry point for any open speculative pending block session on
    /// this legacy follower.
    ///
    /// Clears pending-block tracking metadata, rolls back the pending [`UndoLevel::Block`] undo
    /// session on `self.state`, and enforces exact post-abort `undo_depth == 0` (marking
    /// `self.failed = true` and fail-stopping on any violation).
    ///
    /// MUST be called before every block apply, fork switch, LIB commit, snapshot export,
    /// Savanna switch handoff, or shutdown flush.
    pub(super) fn abort_pending_speculative_block(&mut self) -> Result<()> {
        self.speculative_pending.clear();
        if let Err(err) = self.state.abort_speculative_block() {
            self.failed = true;
            anyhow::bail!("legacy follower failed aborting pending speculative block: {err}");
        }
        if self.state.has_speculative_block() || self.state.undo_depth() != 0 {
            self.failed = true;
            anyhow::bail!(
                "legacy follower post-abort undo-depth invariant violated: expected 0, found {} (has_speculative_block={})",
                self.state.undo_depth(),
                self.state.has_speculative_block()
            );
        }
        Ok(())
    }

    fn verify_undo_depth_invariant(&mut self) -> std::result::Result<(), ChainError> {
        let has_spec = self.state.has_speculative_block();
        let expected = usize::from(has_spec);
        let actual = self.state.undo_depth();
        if actual != expected {
            self.failed = true;
            return Err(ChainError::LocalFault {
                block_num: self.head().block_num(),
                component: "legacy_speculative_pending_block".to_owned(),
                reason: format!(
                    "legacy follower undo-depth invariant violated: expected {expected} (has_speculative_block={has_spec}), found {actual}"
                ),
            });
        }
        Ok(())
    }

    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    /// Stops the follower for good after a node-local fault outside block application.
    pub(super) fn mark_failed(&mut self) {
        self.failed = true;
    }

    /// Executes a transaction speculatively on top of the selected head (or open speculative
    /// pending block when `keep_speculative_writes` is enabled in `[http] read_mode =
    /// "speculative"`).
    ///
    /// Enforces the exact undo-depth invariant after every run: `undo_depth == 1` iff a
    /// speculative pending block session is open, `0` otherwise; any other depth marks the
    /// follower failed and returns a fail-stop [`ChainError::LocalFault`].
    #[cfg(test)]
    pub(super) fn push_transaction_speculative(
        &mut self,
        policy: &mut SpeculativeTrxPolicy,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> std::result::Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_classified(policy, packed_trx, pre_recovered, opts)
            .map_err(antelope_chain::SpeculativeExecError::into_chain_error)
    }

    /// Classified variant of [`Self::push_transaction_speculative`] that distinguishes permanent
    /// rejection from transient capacity/deadline deferral and node-local faults.
    pub(super) fn push_transaction_speculative_classified(
        &mut self,
        policy: &mut SpeculativeTrxPolicy,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> std::result::Result<TransactionTrace, antelope_chain::SpeculativeExecError> {
        if self.failed {
            return Err(antelope_chain::SpeculativeExecError::LocalFault(
                ChainError::LocalFault {
                    block_num: self.head().block_num(),
                    component: "legacy_speculative_pending_block".to_owned(),
                    reason: "legacy follower requires restart after storage failure".into(),
                },
            ));
        }
        let tip = self.path.back().expect("durable anchor");
        let result = tip.push_transaction_speculative_classified(
            &mut self.state,
            &mut self.executor,
            policy,
            packed_trx,
            pre_recovered,
            opts,
            self.keep_speculative_writes,
            Some(&mut self.speculative_pending),
        );
        if let Err(err) = self.verify_undo_depth_invariant() {
            return Err(antelope_chain::SpeculativeExecError::LocalFault(err));
        }
        result
    }

    /// The subset of `available_keys` that authorizes `trx` at the selected head.
    pub(super) fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> std::result::Result<Vec<WirePublicKey>, ChainError> {
        self.tip()
            .get_required_keys(&self.state, trx, available_keys)
    }

    /// What selecting a block whose parent is `parent` would change on the selected branch:
    /// the blocks it would drop, oldest first. Taken before the push, which may prune them.
    pub(super) fn branch_switch(&self, parent: Checksum256) -> BranchSwitch {
        let mut switch = BranchSwitch::default();
        let mut id = parent;
        let fork_point = loop {
            if let Some(at) = self.path.iter().position(|state| state.block_id() == id) {
                break at;
            }
            let Some(entry) = self.fork_db.shared_entry(&id) else {
                // Not linked to the selected branch: nothing of it can be told apart.
                return BranchSwitch::default();
            };
            id = entry.previous_id;
        };
        switch.dropped = self
            .path
            .iter()
            .skip(fork_point + 1)
            .filter_map(|state| self.fork_db.shared_entry(&state.block_id()).cloned())
            .collect();
        switch
    }
}

/// The retained blocks a branch switch drops from the selected branch.
#[derive(Default)]
pub(super) struct BranchSwitch {
    pub(super) dropped: Vec<Arc<ForkDbEntry>>,
}

#[cfg(test)]
mod tests {
    use antelope_chain::{EOSIO_ACCOUNT, build_onblock_transaction, wire_pubkey_to_state};
    use antelope_crypto::{
        LegacyMerkle, MerkleTree, PrivateKey, format_ecdsa_public_key, sha256, sha256_pair,
    };
    use antelope_primitives::{
        Action, ActionReceipt, BlockSlot, Extension, FinalityExtension, LegacyProducerKey,
        LegacyProducerSchedule, Name, PermissionLevel, SignedBlockHeader, TransactionReceipt,
        TransactionReceiptHeader, TransactionReceiptTrx, VarUint32,
    };
    use antelope_state::{MemBackend, ReversibleLimits, types as storage};
    use antelope_wasm_frontend::WasmConfig;

    use super::*;
    use crate::block_log_spring::SpringGenesisState;
    use crate::genesis::{resolve_legacy_spring_genesis, seed_legacy_genesis_chain_state};
    use crate::node_runtime::legacy_tests::{newaccount_actions, signed_trx};

    type Follower = LegacyFollower<Arc<MemBackend>>;

    // Empty, signed blocks still execute eosio::onblock. Build its exact receipt and the
    // full legacy Merkle tree independently of the follower's incremental checkpoint.
    #[derive(Clone)]
    struct Branch {
        key: Arc<PrivateKey>,
        schedule: LegacyProducerSchedule,
        pending: Checksum256,
        history: Vec<Checksum256>,
        parent: BlockHeader,
        round: u32,
        /// Actions executed so far besides one `onblock` per block.
        user_actions: u64,
    }

    impl Branch {
        fn sign(&self, header: BlockHeader) -> Result<SignedBlock> {
            let root = LegacyMerkle.root(&self.history);
            let digest = sha256_pair(&sha256_pair(&header.digest()?, &root), &self.pending);
            Ok(SignedBlock {
                signed_header: SignedBlockHeader {
                    producer_signature: self.key.sign_digest(&digest)?,
                    header,
                },
                transactions: vec![],
                block_extensions: vec![],
            })
        }

        fn next(&mut self, slot: u32, confirmed: u16) -> Result<SignedBlock> {
            self.next_with(slot, confirmed, &[], &[])
        }

        /// The global sequence of the first action after `onblock` in the next block.
        fn next_user_sequence(&self) -> u64 {
            self.history.len() as u64 + self.user_actions + 1
        }

        /// As [`Self::next`], carrying `trxs` with the receipt headers their speculative
        /// traces reported. `receipts` are those of their actions, in execution order.
        fn next_with(
            &mut self,
            slot: u32,
            confirmed: u16,
            trxs: &[(&PackedTransaction, TransactionReceiptHeader)],
            receipts: &[ActionReceipt],
        ) -> Result<SignedBlock> {
            let previous = self.parent.block_id()?;
            let trx = build_onblock_transaction(&self.parent, false, 0, &previous)?;
            let sequence = self.history.len() as u64 + self.user_actions;
            let receipt = ActionReceipt {
                receiver: EOSIO_ACCOUNT,
                act_digest: trx.actions[0].digest_legacy()?,
                global_sequence: sequence,
                recv_sequence: sequence,
                auth_sequence: [(EOSIO_ACCOUNT, sequence)].into(),
                code_sequence: VarUint32(0),
                abi_sequence: VarUint32(0),
            };
            let mut action_digests = vec![receipt.digest_legacy()?];
            for receipt in receipts {
                action_digests.push(receipt.digest_legacy()?);
            }
            let mut header = BlockHeader {
                timestamp: BlockSlot(slot),
                producer: EOSIO_ACCOUNT,
                previous,
                confirmed,
                action_mroot: LegacyMerkle.root(&action_digests),
                ..Default::default()
            };
            if header.block_num() == 3 {
                header.new_producers = Some(self.schedule.clone());
                self.pending = sha256(&self.schedule.to_fc_bytes()?);
            } else if header.block_num() > 4 {
                header.schedule_version = 1;
                header.producer =
                    self.schedule.producers[(slot / self.round % 3) as usize].producer_name;
            }
            let mut block = self.sign(header.clone())?;
            if !trxs.is_empty() {
                block.transactions = trxs
                    .iter()
                    .map(|(packed, header)| TransactionReceipt {
                        header: *header,
                        trx: TransactionReceiptTrx::Packed(Box::new((*packed).clone())),
                    })
                    .collect();
                header.transaction_mroot = block.compute_transaction_mroot()?;
                let transactions = std::mem::take(&mut block.transactions);
                block = self.sign(header.clone())?;
                block.transactions = transactions;
            }
            self.user_actions += receipts.len() as u64;
            self.history.push(header.block_id()?);
            self.parent = header;
            Ok(block)
        }
    }

    struct Fixture {
        spec: ChainSpec,
        backend: Arc<MemBackend>,
        dir: tempfile::TempDir,
        log: BlockLog,
        base: Branch,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let key = Arc::new(PrivateKey::from_k1_bytes([7; 32])?);
            let mut spec =
                ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
            let spring = SpringGenesisState {
                initial_timestamp_us: 1_735_689_600_000_000,
                initial_key: key.public_key(),
                initial_configuration: Default::default(),
            };
            spec.network.chain_id = spring.compute_chain_id()?;
            let json = serde_json::json!({
                "initial_timestamp": "2025-01-01T00:00:00.000",
                "initial_key": format_ecdsa_public_key(&spring.initial_key)?,
                "initial_configuration": {}
            });
            let genesis = resolve_legacy_spring_genesis(&json.to_string(), &spec, None)?;
            let backend = Arc::new(MemBackend::new());
            let mut state =
                ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
            seed_legacy_genesis_chain_state(&mut state, &spec, &genesis)?;

            // Seed a proposal, then let the normal replay path announce it in #3 and
            // promote it in #4. The trusted anchor (#4) is ahead of its own DPoS LIB (#3).
            let schedule = LegacyProducerSchedule {
                version: 1,
                producers: ["alice", "bob", "carol"]
                    .map(|name| LegacyProducerKey {
                        producer_name: name.parse().unwrap(),
                        block_signing_key: key.public_key(),
                    })
                    .into(),
            };
            let mut gp = state.get_global_property()?.unwrap();
            gp.proposed_schedule_block_num = Some(2);
            gp.proposed_schedule = storage::ProducerAuthoritySchedule {
                version: 1,
                producers: schedule
                    .producers
                    .iter()
                    .map(|p| storage::ProducerAuthority {
                        producer_name: p.producer_name.as_u64(),
                        authority: storage::BlockSigningAuthority::V0 {
                            threshold: 1,
                            keys: vec![storage::KeyWeight {
                                key: wire_pubkey_to_state(&p.block_signing_key),
                                weight: 1,
                            }],
                        },
                    })
                    .collect(),
            };
            state.put_global_property(&gp)?;
            let mut replay = LegacyReplayState::from_genesis(
                spec.clone(),
                genesis.header.timestamp,
                key.public_key(),
            )?;
            let mut base = Branch {
                key,
                schedule,
                pending: genesis.pending_schedule_hash,
                history: vec![genesis.genesis_block_id],
                parent: genesis.header,
                round: spec.timing.blocks_per_round,
                user_actions: 0,
            };
            let mut executor =
                LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)?;
            for slot in 1..=3 {
                replay = replay.apply_block(&mut state, &mut executor, &base.next(slot, 0)?)?;
            }
            state.commit_irreversible_with_sync(4, true)?;
            let dir = tempfile::tempdir()?;
            let log = BlockLog::open(dir.path().join("blocks"))?;
            Ok(Self {
                spec,
                backend,
                dir,
                log,
                base,
            })
        }

        fn open(&mut self) -> Result<Follower> {
            Follower::open(
                ChainState::with_backend(Arc::clone(&self.backend), ReversibleLimits::default()),
                self.spec.clone(),
                ExecutionTier::Wasmi,
                None,
                ForkDbStore::open(self.dir.path().join("fork_db.dat"))?,
                &mut self.log,
                &mut |log, entry, last| {
                    log.append_raw_with_sync(
                        entry.block_num,
                        entry.block_id,
                        &entry.raw_signed_block,
                        last,
                    )?;
                    Ok(())
                },
            )
        }
    }

    impl Fixture {
        fn open_with_ship(&mut self, ship: LegacyShipRecorder) -> Result<Follower> {
            Follower::open_with_ship(
                ChainState::with_backend(Arc::clone(&self.backend), ReversibleLimits::default()),
                self.spec.clone(),
                ExecutionTier::Wasmi,
                None,
                ForkDbStore::open(self.dir.path().join("fork_db.dat"))?,
                Some(ship),
                Some(&mut self.log),
                &mut |log, entry, last| {
                    if let Some(log) = log {
                        log.append_raw_with_sync(
                            entry.block_num,
                            entry.block_id,
                            &entry.raw_signed_block,
                            last,
                        )?;
                    }
                    Ok(())
                },
            )
        }

        fn ship_archive(&self, format: ShipStorageFormat) -> Result<ShipArchive> {
            test_ship_archive(
                &self.dir.path().join("ship"),
                self.spec.network.chain_id,
                format,
            )
        }

        fn ship_recorder(&self, archive: &ShipArchive) -> LegacyShipRecorder {
            LegacyShipRecorder::new(
                archive.clone(),
                test_ship_cfg(),
                self.spec.clone(),
                ShipTableRegistry::spring_shared(),
            )
        }

        fn resume_ship_recorder(&self, archive: &ShipArchive) -> Result<LegacyShipRecorder> {
            LegacyShipRecorder::resume(
                archive.clone(),
                test_ship_cfg(),
                self.spec.clone(),
                ShipTableRegistry::spring_shared(),
                self.backend_checkpoint(),
                &self.log,
            )
        }

        fn backend_checkpoint(&self) -> u32 {
            ChainState::with_backend(Arc::clone(&self.backend), ReversibleLimits::default())
                .get_finalized_checkpoint()
                .ok()
                .flatten()
                .map_or(0, |checkpoint| checkpoint.block_num)
        }

        // Pushes a block that is expected to move LIB, appending the final blocks to the log.
        fn push_final(&mut self, follower: &mut Follower, block: &SignedBlock) -> Result<bool> {
            let log = &mut self.log;
            follower.push(block, &block.to_fc_bytes()?, &mut |entry, last| {
                log.append_raw_with_sync(
                    entry.block_num,
                    entry.block_id,
                    &entry.raw_signed_block,
                    last,
                )?;
                Ok(())
            })
        }
    }

    fn test_ship_cfg() -> LegacyShipConfig {
        LegacyShipConfig {
            emit_traces: true,
            emit_deltas: true,
            trace_debug_mode: false,
            store_raw_block: true,
            hybrid_cutoff: None,
            allows_pruned_prefix: false,
        }
    }

    fn test_ship_archive(
        dir: &std::path::Path,
        chain_id: Checksum256,
        format: ShipStorageFormat,
    ) -> Result<ShipArchive> {
        use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStreamMask};
        let disk = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format,
                stride: 8,
                frame_blocks: 4,
                sync_on_append: false,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            },
        )?;
        Ok(ShipArchive::with_disk_store(
            chain_id, 0, true, true, false, disk,
        ))
    }

    fn reversible(follower: &mut Follower, block: &SignedBlock) -> Result<bool> {
        follower.push(block, &block.to_fc_bytes()?, &mut |_, _| {
            panic!("unexpected LIB")
        })
    }

    /// SHA-256 of a v8 snapshot of the follower's head state: every row of it.
    fn state_digest(follower: &Follower, dir: &std::path::Path) -> Result<Checksum256> {
        let (sha256, _) = crate::shadow::export_staged_snapshot_v8_atomic(
            follower.state(),
            &dir.join("state.bin"),
        )?;
        Ok(sha256)
    }

    /// Runs `packed` on the follower's head with the default local policy.
    fn speculate(
        follower: &mut Follower,
        policy: &mut SpeculativeTrxPolicy,
        packed: &PackedTransaction,
    ) -> std::result::Result<TransactionTrace, ChainError> {
        follower.push_transaction_speculative(
            policy,
            packed,
            None,
            &SpeculativeTrxOptions::default(),
        )
    }

    /// Transactions run on the selected head and are rolled back. Two followers apply the
    /// same blocks; one of them also runs transactions between the blocks, one that
    /// succeeds and one that fails. Their head states are the same after every block, row
    /// for row, and the account the successful transaction created exists in neither.
    #[test]
    fn speculative_transactions_never_reach_block_application() -> Result<()> {
        use crate::node_runtime::legacy_tests::newaccount_trx;
        let mut busy_fixture = Fixture::new()?;
        let mut quiet_fixture = Fixture::new()?;
        let mut busy = busy_fixture.open()?;
        let mut quiet = quiet_fixture.open()?;
        let mut branch = busy_fixture.base.clone();
        let round = branch.round;
        let key = Arc::clone(&branch.key);
        let chain_id = busy_fixture.spec.network.chain_id;
        let timing = busy_fixture.spec.timing;
        let dave = "dave".parse::<antelope_primitives::Name>()?.as_u64();
        let mut policy = SpeculativeTrxPolicy::default();
        let scratch = tempfile::tempdir()?;

        for slot in round..round + 3 {
            let block = branch.next(slot, 0)?;
            assert!(reversible(&mut busy, &block)?);
            assert!(reversible(&mut quiet, &block)?);
            assert_eq!(busy.id(), quiet.id());

            let before = state_digest(&busy, scratch.path())?;
            let head = busy.head().clone();
            let good = newaccount_trx(chain_id, &timing, &head, &key, &key, &["dave"], 30)?;
            let trace = speculate(&mut busy, &mut policy, &good).expect("valid transaction");
            assert_eq!(
                trace.block_num,
                head.block_num() + 1,
                "runs in the pending block"
            );
            assert_eq!(
                trace.receipt.map(|r| r.status),
                Some(antelope_primitives::TransactionStatus::Executed)
            );
            assert_eq!(trace.action_traces.len(), 1);
            // The same transaction again: nothing of the first run is left to collide with.
            speculate(&mut busy, &mut policy, &good).expect("first run was rolled back");

            let stranger = PrivateKey::from_k1_bytes([9; 32])?;
            let bad = newaccount_trx(chain_id, &timing, &head, &key, &stranger, &["erin"], 30)?;
            speculate(&mut busy, &mut policy, &bad).expect_err("signed by the wrong key");
            let expired = newaccount_trx(chain_id, &timing, &head, &key, &key, &["frank"], -1)?;
            speculate(&mut busy, &mut policy, &expired).expect_err("already expired");

            assert!(!busy.failed());
            assert!(busy.state().get_account(dave)?.is_none());
            assert_eq!(
                state_digest(&busy, scratch.path())?,
                before,
                "transactions changed the head state at #{}",
                head.block_num()
            );
            assert_eq!(
                before,
                state_digest(&quiet, scratch.path())?,
                "block #{} applied differently after speculative transactions",
                head.block_num()
            );
        }
        // The restart replay of the same blocks agrees as well.
        let (head, digest) = (busy.id(), state_digest(&busy, scratch.path())?);
        drop(busy);
        let busy = busy_fixture.open()?;
        assert_eq!(busy.id(), head);
        assert_eq!(state_digest(&busy, scratch.path())?, digest);
        Ok(())
    }

    fn name(s: &str) -> Name {
        s.parse().expect("valid name")
    }

    /// An action of `account` authorized by the `active` permission of each of `actors`.
    fn action(account: &str, action: &str, actors: &[&str], data: Vec<u8>) -> Action {
        Action {
            account: name(account),
            name: name(action),
            authorization: actors
                .iter()
                .map(|actor| PermissionLevel {
                    actor: name(actor),
                    permission: name("active"),
                })
                .collect(),
            data,
        }
    }

    /// The receipt of `action` run by `receiver`, which has had its code set `code_sequence`
    /// times.
    fn receipt(
        action: &Action,
        receiver: Name,
        global_sequence: u64,
        recv_sequence: u64,
        auth_sequence: &[(Name, u64)],
        code_sequence: u32,
    ) -> Result<ActionReceipt> {
        Ok(ActionReceipt {
            receiver,
            act_digest: action.digest_legacy()?,
            global_sequence,
            recv_sequence,
            auth_sequence: auth_sequence.iter().copied().collect(),
            code_sequence: VarUint32(code_sequence),
            abi_sequence: VarUint32(0),
        })
    }

    /// A contract assembled by hand, as this crate has no WAT parser. `apply` stores one
    /// 8-byte row under primary key 1, with the receiver as scope, table and payer, and then
    /// loops forever when the action is `spin`:
    ///
    /// ```wat
    /// (module
    ///   (import "env" "db_store_i64" (func (param i64 i64 i64 i64 i32 i32) (result i32)))
    ///   (memory (export "memory") 1)
    ///   (func (export "apply") (param i64 i64 i64)
    ///     (drop (call 0 (local.get 0) (local.get 0) (local.get 0)
    ///                   (i64.const 1) (i32.const 0) (i32.const 8)))
    ///     (if (i64.eq (local.get 2) (i64.const <spin>))
    ///       (then (loop (br 0))))))
    /// ```
    fn store_then_spin_wasm() -> Vec<u8> {
        fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
            assert!(body.len() < 0x80, "one-byte LEB128 length");
            out.push(id);
            out.push(body.len() as u8);
            out.extend_from_slice(body);
        }
        const I32: u8 = 0x7f;
        const I64: u8 = 0x7e;

        let mut module = b"\0asm\x01\0\0\0".to_vec();
        // Types: 0 = apply, 1 = db_store_i64.
        section(
            1,
            &[
                2, 0x60, 3, I64, I64, I64, 0, 0x60, 6, I64, I64, I64, I64, I32, I32, 1, I32,
            ],
            &mut module,
        );
        let mut imports = vec![1, 3];
        imports.extend_from_slice(b"env");
        imports.push(12);
        imports.extend_from_slice(b"db_store_i64");
        imports.extend_from_slice(&[0, 1]); // a function of type 1
        section(2, &imports, &mut module);
        section(3, &[1, 0], &mut module); // function 1 = apply, of type 0
        section(5, &[1, 0, 1], &mut module); // one page of memory
        let mut exports = vec![2, 6];
        exports.extend_from_slice(b"memory");
        exports.extend_from_slice(&[2, 0, 5]);
        exports.extend_from_slice(b"apply");
        exports.extend_from_slice(&[0, 1]);
        section(7, &exports, &mut module);

        let mut body = vec![
            0, // no locals
            0x20, 0, 0x20, 0, 0x20, 0, // scope, table, payer: the receiver
            0x42, 1, // i64.const 1, the primary key
            0x41, 0, 0x41, 8, // the first 8 bytes of memory
            0x10, 0,    // call db_store_i64
            0x1a, // drop
            0x20, 2,    // the action name
            0x42, // i64.const `spin`, as signed LEB128
        ];
        let mut spin = name("spin").as_u64() as i64;
        loop {
            let byte = (spin & 0x7f) as u8;
            spin >>= 7;
            let done = (spin == 0 && byte & 0x40 == 0) || (spin == -1 && byte & 0x40 != 0);
            body.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
        body.extend_from_slice(&[
            0x51, // i64.eq
            0x04, 0x40, // if
            0x03, 0x40, // loop
            0x0c, 0, // br 0
            0x0b, 0x0b, 0x0b, // end loop, if, function
        ]);
        let mut code = vec![1, body.len() as u8];
        code.extend_from_slice(&body);
        section(10, &code, &mut module);
        module
    }

    /// Two followers that apply the same blocks. Only `busy` runs transactions between them,
    /// so `quiet` shows how each block applies to a state no transaction ever touched.
    struct Pair {
        busy_fixture: Fixture,
        // Owns the directory the quiet follower writes to.
        _quiet_fixture: Fixture,
        busy: Follower,
        quiet: Follower,
        branch: Branch,
        slot: u32,
        scratch: tempfile::TempDir,
    }

    impl Pair {
        fn new() -> Result<Self> {
            let mut busy_fixture = Fixture::new()?;
            let mut quiet_fixture = Fixture::new()?;
            let busy = busy_fixture.open()?;
            let quiet = quiet_fixture.open()?;
            let branch = busy_fixture.base.clone();
            let slot = branch.round;
            Ok(Self {
                busy_fixture,
                _quiet_fixture: quiet_fixture,
                busy,
                quiet,
                branch,
                slot,
                scratch: tempfile::tempdir()?,
            })
        }

        /// A transaction of `actions` valid at the head, signed by the one key that every
        /// account of this chain has.
        fn trx(&self, actions: Vec<Action>) -> Result<PackedTransaction> {
            let spec = &self.busy_fixture.spec;
            signed_trx(
                spec.network.chain_id,
                &spec.timing,
                self.busy.head(),
                &self.branch.key,
                actions,
                30,
            )
        }

        /// The digest of every row of the busy follower's head state.
        fn digest(&self) -> Result<Checksum256> {
            state_digest(&self.busy, self.scratch.path())
        }

        /// Applies the next block to both followers, carrying `trxs` whose actions have
        /// `receipts`, and returns the digest of the head state they then share.
        fn apply(
            &mut self,
            trxs: &[(&PackedTransaction, TransactionReceiptHeader)],
            receipts: &[ActionReceipt],
        ) -> Result<Checksum256> {
            let block = self.branch.next_with(self.slot, 0, trxs, receipts)?;
            self.slot += 1;
            assert!(reversible(&mut self.busy, &block)?);
            assert!(reversible(&mut self.quiet, &block)?);
            assert_eq!(self.busy.id(), self.quiet.id());
            let digest = self.digest()?;
            assert_eq!(
                digest,
                state_digest(&self.quiet, self.scratch.path())?,
                "block #{} applied differently after speculative transactions",
                block.block_num()
            );
            Ok(digest)
        }

        /// A block that creates `dave` and a block that sets its code to
        /// [`store_then_spin_wasm`].
        fn deploy(&mut self, policy: &mut SpeculativeTrxPolicy) -> Result<()> {
            let (eosio, dave) = (EOSIO_ACCOUNT, name("dave"));
            let wasm = store_then_spin_wasm();
            let mut data = dave.to_fc_bytes()?;
            data.extend([0, 0]); // vmtype, vmversion
            data.extend(VarUint32(wasm.len() as u32).to_fc_bytes()?);
            data.extend(wasm);
            let create = newaccount_actions(&self.branch.key, &["dave"])?.remove(0);
            // `eosio` authorizes this one too: `Branch` counts on its authorization sequence
            // keeping pace with the global one.
            let setcode = action("eosio", "setcode", &["dave", "eosio"], data);
            for (deployed, dave_sequence) in [(create, None), (setcode, Some((dave, 1)))] {
                let trx = self.trx(vec![deployed.clone()])?;
                let trace = speculate(&mut self.busy, policy, &trx).expect("valid deployment");
                let sequence = self.branch.next_user_sequence();
                let auth_sequence: Vec<_> = dave_sequence
                    .into_iter()
                    .chain([(eosio, sequence)])
                    .collect();
                let receipts = [receipt(
                    &deployed,
                    eosio,
                    sequence,
                    sequence,
                    &auth_sequence,
                    0,
                )?];
                self.apply(&[(&trx, trace.receipt.context("receipt")?)], &receipts)?;
            }
            Ok(())
        }

        /// Runs `dave::store` on the busy follower's head, where it must find no row of an
        /// earlier run, then applies a block carrying that same transaction to both
        /// followers. `dave` receives no other action in a block, and no block may follow:
        /// `Branch` counts on `eosio` receiving every action.
        fn store_in_block(&mut self, policy: &mut SpeculativeTrxPolicy) -> Result<()> {
            let (eosio, dave) = (EOSIO_ACCOUNT, name("dave"));
            let store = action("dave", "store", &["eosio"], Vec::new());
            let before = self.digest()?;
            let trx = self.trx(vec![store.clone()])?;
            let trace = speculate(&mut self.busy, policy, &trx).expect("no row to collide with");
            assert_eq!(self.digest()?, before);
            let first = self.branch.next_user_sequence();
            let receipts = [receipt(&store, dave, first, 1, &[(eosio, first)], 1)?];
            let stored = self.apply(&[(&trx, trace.receipt.context("receipt")?)], &receipts)?;
            assert_ne!(stored, before);
            // In a block the row stays: the same action now collides with it.
            let again = self.trx(vec![action("dave", "store", &["eosio"], vec![1])])?;
            speculate(&mut self.busy, policy, &again).expect_err("the block stored the row");
            assert_eq!(self.digest()?, stored);
            Ok(())
        }

        /// The restart replay of the same blocks ends on the same head state.
        fn restart_agrees(mut self) -> Result<()> {
            let (head, digest) = (self.busy.id(), self.digest()?);
            drop(self.busy);
            let busy = self.busy_fixture.open()?;
            assert_eq!(busy.id(), head);
            assert_eq!(state_digest(&busy, self.scratch.path())?, digest);
            assert!(!self.quiet.failed());
            Ok(())
        }
    }

    /// A transaction whose first action writes and whose second action fails leaves nothing
    /// behind: not the account the first action created, and not the record of the
    /// transaction itself, so the block that later carries a transaction creating that
    /// account applies as on a follower that never ran any.
    #[test]
    fn speculative_transaction_that_writes_and_then_fails_is_rolled_back() -> Result<()> {
        let mut pair = Pair::new()?;
        let mut policy = SpeculativeTrxPolicy::default();
        let dave = name("dave").as_u64();
        let create = newaccount_actions(&pair.branch.key, &["dave"])?;
        let twice = [create.clone(), create.clone()].concat();
        let mut included = None;

        for _ in 0..2 {
            pair.apply(&[], &[])?;
            let before = pair.digest()?;
            let failing = pair.trx(twice.clone())?;
            for _ in 0..2 {
                let error = speculate(&mut pair.busy, &mut policy, &failing)
                    .expect_err("the second action creates the same account again");
                assert!(
                    error.to_string().contains("account dave already exists"),
                    "{error}"
                );
                assert!(!pair.busy.failed());
                assert!(pair.busy.state().get_account(dave)?.is_none());
                assert_eq!(
                    pair.digest()?,
                    before,
                    "a failed transaction changed the head state"
                );
            }
            // The first action alone succeeds: the failed runs left no account behind.
            let valid = pair.trx(create.clone())?;
            let trace = speculate(&mut pair.busy, &mut policy, &valid).expect("no account yet");
            assert_eq!(pair.digest()?, before);
            included = Some((valid, trace.receipt.context("receipt")?));
        }

        let (valid, header) = included.context("ran")?;
        let first = pair.branch.next_user_sequence();
        let eosio = EOSIO_ACCOUNT;
        let receipts = [receipt(
            &create[0],
            eosio,
            first,
            first,
            &[(eosio, first)],
            0,
        )?];
        pair.apply(&[(&valid, header)], &receipts)?;
        assert!(pair.busy.state().get_account(dave)?.is_some());
        assert!(pair.quiet.state().get_account(dave)?.is_some());
        pair.restart_agrees()
    }

    /// A transaction that runs a WASM contract which stores a row is rolled back like a
    /// native one. The row's primary key is fixed, so a second run, and then the block that
    /// carries the transaction, would collide with a row the first run left behind.
    #[test]
    fn speculative_wasm_transaction_that_writes_is_rolled_back() -> Result<()> {
        let mut pair = Pair::new()?;
        let mut policy = SpeculativeTrxPolicy::default();
        pair.deploy(&mut policy)?;
        let dave = name("dave");
        let store = action("dave", "store", &["eosio"], Vec::new());

        for _ in 0..2 {
            let before = pair.digest()?;
            let trx = pair.trx(vec![store.clone()])?;
            for _ in 0..2 {
                let trace = speculate(&mut pair.busy, &mut policy, &trx).expect("contract runs");
                assert_eq!(
                    trace.receipt.map(|r| r.status),
                    Some(antelope_primitives::TransactionStatus::Executed)
                );
                assert_eq!(trace.action_traces.len(), 1);
                assert_eq!(trace.action_traces[0].receiver, dave);
                assert!(
                    trace.action_traces[0].account_ram_deltas[&dave] > 0,
                    "the contract stored a row"
                );
                assert!(!pair.busy.failed());
                assert_eq!(
                    pair.digest()?,
                    before,
                    "a WASM transaction changed the head state"
                );
            }
            pair.apply(&[], &[])?;
        }
        pair.store_in_block(&mut policy)?;
        pair.restart_agrees()
    }

    /// A WASM transaction that stores a row and then runs into its deadline is rolled back:
    /// the head state is unchanged, `dave` keeps the RAM usage it had before the run, later
    /// blocks apply as on a follower that never ran it, and the row it stored is not there
    /// for the next transaction to collide with.
    #[test]
    fn speculative_wasm_transaction_past_its_deadline_is_rolled_back() -> Result<()> {
        let mut pair = Pair::new()?;
        let mut policy = SpeculativeTrxPolicy::default();
        pair.deploy(&mut policy)?;
        let dave = name("dave");
        let spin = action("dave", "spin", &["eosio"], Vec::new());

        for _ in 0..2 {
            let before = pair.digest()?;
            let ram_before = pair
                .busy
                .state()
                .get_resource_usage(dave.as_u64())?
                .context("dave resource usage")?
                .ram_usage;
            let trx = pair.trx(vec![spin.clone()])?;
            // A policy of its own each time: the failure is charged to `eosio` in it.
            let mut hurried = SpeculativeTrxPolicy::default();
            hurried.set_max_transaction_time_us(20_000);
            let error = speculate(&mut pair.busy, &mut hurried, &trx)
                .expect_err("the contract never returns");
            assert!(
                matches!(error, ChainError::TxCpuUsageExceeded { .. })
                    && error
                        .to_string()
                        .contains("reached node configured max-transaction-time 20000us"),
                "{error}"
            );
            assert!(!pair.busy.failed());
            assert_eq!(
                pair.busy
                    .state()
                    .get_resource_usage(dave.as_u64())?
                    .context("dave resource usage")?
                    .ram_usage,
                ram_before,
                "a transaction stopped at its deadline left a RAM charge"
            );
            assert_eq!(
                pair.digest()?,
                before,
                "a transaction stopped at its deadline changed the head state"
            );
            pair.apply(&[], &[])?;
        }
        pair.store_in_block(&mut policy)?;
        // Prove `dave::spin` executes `db_store_i64` before entering its spin loop: now that
        // the block above stored primary key 1, `dave::spin` must collide with that row instead
        // of spinning to its deadline.
        let stored = pair.digest()?;
        let mut hurried = SpeculativeTrxPolicy::default();
        hurried.set_max_transaction_time_us(20_000);
        let trx = pair.trx(vec![spin])?;
        let error = speculate(&mut pair.busy, &mut hurried, &trx)
            .expect_err("`dave::spin` must collide with the stored row before spinning");
        assert!(
            error
                .to_string()
                .contains("duplicate key in table KeyValue"),
            "{error}"
        );
        assert!(
            !matches!(error, ChainError::TxCpuUsageExceeded { .. })
                && !error.to_string().contains("tx_cpu_usage_exceeded"),
            "{error}"
        );
        assert!(!pair.busy.failed());
        assert_eq!(pair.digest()?, stored);
        pair.restart_agrees()
    }

    #[test]
    fn failed_fork_db_persist_prevents_admission_and_stops_writer() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        // A directory at the destination makes atomic replacement fail, even when
        // the test runs as a privileged user.
        std::fs::create_dir(follower.fork_db.path())?;
        let mut branch = fixture.base.clone();
        let block = branch.next(branch.round, 1)?;
        assert!(reversible(&mut follower, &block).is_err());
        assert!(follower.failed());
        assert!(reversible(&mut follower, &block).is_err());
        Ok(())
    }

    #[test]
    fn forged_side_child_cannot_force_a_pop_or_replay_after_abrupt_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut main = fixture.base.clone();
        let mut side = fixture.base.clone();
        let round = main.round;
        for slot in round..round + 3 {
            assert!(reversible(&mut follower, &main.next(slot, 0)?)?);
        }
        let head = follower.id();
        let parent = side.next(round + 4, 1)?;
        assert!(!reversible(&mut follower, &parent)?);
        // No flush or orderly writer shutdown: both the head and the last losing
        // candidate, including its signing context, must survive.
        drop(follower);
        let mut follower = fixture.open()?;
        assert_eq!(follower.id(), head);
        assert!(follower.known(&parent.block_id()?));
        follower.state.set_capture_last_write_set(true);
        let child = side.next(2 * round, 2)?;
        let mut forged = child.clone();
        forged.signed_header.producer_signature = parent.signed_header.producer_signature;
        let mut tampered = child.clone();
        tampered.transactions.push(TransactionReceipt {
            header: Default::default(),
            trx: TransactionReceiptTrx::Id(Checksum256([17; 32])),
        });
        for invalid in [forged, tampered] {
            assert!(reversible(&mut follower, &invalid).is_err());
            assert!(!follower.failed());
            assert_eq!(follower.id(), head);
            assert_eq!(follower.state().get_checkpoint()?.unwrap().block_id, head.0);
            // A pop followed by restoration would have committed a new write set.
            assert!(follower.state.take_last_write_set().is_none());
        }
        assert!(!reversible(&mut follower, &child)?);
        assert_eq!(follower.state.take_last_write_set().unwrap().block_id, head);
        Ok(())
    }

    #[test]
    fn unknown_and_evicted_parents_are_unlinkable_and_not_gated_as_known() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut main = fixture.base.clone();
        let mut side = fixture.base.clone();
        let round = main.round;
        for slot in round..round + 3 {
            assert!(reversible(&mut follower, &main.next(slot, 0)?)?);
        }
        let parent = side.next(round + 4, 1)?;
        let child = side.next(2 * round, 2)?;
        let assert_unlinkable = |follower: &mut Follower| -> Result<()> {
            let err = reversible(follower, &child).unwrap_err();
            let unlinkable = err.downcast_ref::<UnlinkableBlockError>().unwrap();
            assert_eq!(unlinkable.block_num, child.block_num());
            assert_eq!(unlinkable.block_id, child.block_id()?);
            assert_eq!(unlinkable.prev_id, parent.block_id()?);
            assert_eq!(unlinkable.head_block_num, follower.head().block_num());
            assert!(!follower.failed());
            Ok(())
        };
        assert_unlinkable(&mut follower)?;
        assert!(!reversible(&mut follower, &parent)?);
        let gate = Arc::new(BlockGate::default());
        follower.set_gate(Arc::clone(&gate));
        assert!(gate.is_known(&parent.block_id()?));

        // Exhaust the side-branch budget without allocating a multi-gigabyte fixture.
        follower.side_budget = SideBudget {
            blocks: 0,
            bytes: u64::MAX,
        };
        let err = reversible(&mut follower, &child).unwrap_err();
        // A valid block refused for local capacity must not be held against its sender.
        assert!(err.downcast_ref::<LocalApplyError>().is_some());
        assert!(!follower.failed());
        assert!(follower.known(&parent.block_id()?));
        assert!(!follower.known(&child.block_id()?));
        assert!(!follower.side_parents.contains_key(&child.block_id()?));
        assert!(reversible(&mut follower, &main.next(round + 3, 0)?)?);
        assert!(!gate.is_known(&parent.block_id()?));
        assert!(!follower.known(&parent.block_id()?));
        assert_unlinkable(&mut follower)?;
        Ok(())
    }

    // A DPoS LIB stall longer than the reversible limits used to stop the writer for good,
    // and the restart replay refused the same fork store. The selected branch is unbounded;
    // only losing branches are trimmed.
    #[test]
    fn selected_branch_grows_past_the_side_budget_while_lib_stalls() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let tight = SideBudget {
            blocks: 2,
            bytes: 1,
        };
        follower.side_budget = tight;
        let mut main = fixture.base.clone();
        let mut side = fixture.base.clone();
        let round = main.round;
        assert!(round >= 6, "one producer must sign every block below");
        let lib = follower.lib();
        for slot in round..round + 5 {
            assert!(reversible(&mut follower, &main.next(slot, 0)?)?);
        }
        assert_eq!(follower.lib(), lib, "LIB must stall for this test");
        assert!(follower.len() > tight.blocks);
        assert!(!follower.failed());

        // Losing blocks are still bounded, and refusing one does not stop the writer.
        let loser = side.next(round + 5, 1)?;
        let err = reversible(&mut follower, &loser).unwrap_err();
        assert!(err.downcast_ref::<LocalApplyError>().is_some());
        assert!(!follower.failed());
        assert!(!follower.known(&loser.block_id()?));
        // A resend is refused before the candidate is executed again.
        follower.state.set_capture_last_write_set(true);
        let err = reversible(&mut follower, &loser).unwrap_err();
        assert!(err.downcast_ref::<LocalApplyError>().is_some());
        assert!(follower.state.take_last_write_set().is_none());
        assert!(follower.refused.contains(&loser.block_id()?));
        let head = follower.id();
        assert!(reversible(&mut follower, &main.next(round + 5, 0)?)?);
        assert_ne!(follower.id(), head);
        // A new selected head may change what fits, so earlier refusals are forgotten.
        assert!(!follower.refused.contains(&loser.block_id()?));

        // The restart replay accepts the same selected branch.
        let head = follower.id();
        drop(follower);
        let follower = fixture.open()?;
        assert_eq!(follower.id(), head);
        assert_eq!(follower.lib(), lib);
        assert!(!follower.failed());
        Ok(())
    }

    #[test]
    fn shorter_fork_wins_by_votes_after_invalid_switch_and_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut stalled = fixture.base.clone();
        let mut voting = fixture.base.clone();
        let round = voting.round;
        // Bob alone can extend his branch but cannot advance either confirmation stage.
        for slot in round..round + 7 {
            assert!(reversible(&mut follower, &stalled.next(slot, 0)?)?);
        }
        let old = follower.id();
        let image = follower.state().get_block_state_raw()?;
        let first = voting.next(round + 8, 1)?;
        let second = voting.next(2 * round, 2)?;
        assert!(!reversible(&mut follower, &first)?);
        assert!(!reversible(&mut follower, &second)?);
        assert_eq!(follower.id(), old);
        assert_eq!(follower.state().get_checkpoint()?.unwrap().block_id, old.0);

        // Valid signature and vote, wrong executed action root. Validation must reach
        // execution on the side fork, then undo it and replay the old seven-block path.
        let third = voting.clone().next(3 * round, 3)?;
        let mut bad_header = third.signed_header.header.clone();
        bad_header.action_mroot = Checksum256::ZERO;
        let invalid = voting.sign(bad_header)?;
        let err = reversible(&mut follower, &invalid).unwrap_err();
        assert!(err.to_string().contains("legacy action root"), "{err:#}");
        assert!(!follower.failed());
        assert!(!follower.known(&invalid.block_id()?));
        assert_eq!(follower.state().get_block_state_raw()?, image);
        assert_eq!(follower.id(), old);
        follower.flush()?;
        drop(follower);

        let mut follower = fixture.open()?;
        assert_eq!(follower.id(), old);
        assert!(follower.known(&second.block_id()?));
        let gate = Arc::new(BlockGate::default());
        follower.set_gate(Arc::clone(&gate));
        assert!(gate.is_known(&old));
        use crate::node_runtime::{BlockProvider, ChainHeadInfo, RuntimeBlockProvider};
        let provider = RuntimeBlockProvider::new_with_light_cache_capacity(
            Checksum256::ZERO,
            BlockLog::open(fixture.dir.path().join("read-log"))?,
            ChainHeadInfo::default(),
            None,
            1,
        );
        let publish = |branch: &Follower| {
            let (lib_block_num, lib_block_id) = branch.lib();
            let head = ChainHeadInfo {
                head_block_num: branch.head().block_num(),
                head_block_id: branch.id(),
                lib_block_num,
                lib_block_id,
            };
            provider.replace_reversible_branch(head, |height, _| branch.canonical(height))
        };
        publish(&follower);
        let pins = provider.pin_reversible_branch();
        let previous_raw = follower.canonical(11).unwrap().raw_signed_block.clone();
        assert_eq!(provider.block_id_for_num(11), Some(old));
        // Height 7 with DPoS LIB 4 beats height 11 with DPoS LIB 3, even though
        // *both* are at or below the trusted database floor.
        assert!(reversible(&mut follower, &voting.next(3 * round, 3)?)?);
        assert_eq!(follower.id(), third.block_id()?);
        assert_eq!(follower.canonical(5).unwrap().block_id, first.block_id()?);
        // The losing head can still be requested until the new view is
        // published. Its fork_db owner and the live switch pin both exist.
        assert_eq!(
            Arc::strong_count(follower.fork_db.shared_entry(&old).unwrap()),
            2
        );
        assert_eq!(provider.get_raw_block_by_num(11), Some(previous_raw));
        publish(&follower);
        assert_eq!(provider.get_raw_block_by_num(5), Some(first.to_fc_bytes()?));
        assert_eq!(
            provider.get_raw_block_by_id(&third.block_id()?),
            Some(third.to_fc_bytes()?)
        );
        assert!(provider.get_raw_block_by_num(11).is_none());
        assert!(provider.get_raw_block_by_id(&old).is_none());
        drop(pins);
        assert_eq!(follower.actions_executed(), 1);
        assert!(reversible(&mut follower, &voting.next(4 * round, 2)?)?);
        assert!(reversible(&mut follower, &voting.next(5 * round, 2)?)?);
        let tenth = voting.next(6 * round, 2)?;
        let raw = tenth.to_fc_bytes()?;
        assert!(follower.push(&tenth, &raw, &mut |entry, last| {
            assert!(last);
            assert_eq!(entry.block_id, first.block_id()?);
            fixture
                .log
                .append_raw(entry.block_num, entry.block_id, &entry.raw_signed_block)?;
            Ok(())
        })?);
        assert_eq!(follower.lib(), (5, first.block_id()?));
        assert!(!follower.known(&old));
        assert!(!gate.is_known(&old));
        assert!(!gate.is_known(&first.block_id()?));
        assert!(gate.is_known(&second.block_id()?));
        assert!(follower.side_parents.is_empty());
        assert_eq!(
            follower
                .state()
                .get_finalized_checkpoint()?
                .unwrap()
                .block_id,
            first.block_id()?.0
        );
        follower.flush()?;
        drop(follower);
        let recovered = fixture.open()?;
        assert_eq!(recovered.id(), tenth.block_id()?);
        assert_eq!(recovered.lib(), (5, first.block_id()?));
        Ok(())
    }

    #[test]
    fn failed_log_barrier_stops_writer_and_durable_log_wins_on_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut branch = fixture.base.clone();
        let round = branch.round;
        let first = branch.next(round, 1)?;
        reversible(&mut follower, &first)?;
        for (producer_round, confirmed) in [(2, 2), (3, 3), (4, 2), (5, 2)] {
            reversible(
                &mut follower,
                &branch.next(producer_round * round, confirmed)?,
            )?;
        }
        follower.flush()?;
        let old = follower.id();
        let tenth = branch.next(6 * round, 2)?;
        let err = follower
            .push(&tenth, &tenth.to_fc_bytes()?, &mut |entry, _| {
                fixture
                    .log
                    .append_raw(entry.block_num, entry.block_id, &entry.raw_signed_block)?;
                anyhow::bail!("failure after log append")
            })
            .unwrap_err();
        assert!(err.to_string().contains("failure after log append"));
        assert!(follower.failed());
        assert!(reversible(&mut follower, &tenth).is_err());
        assert_eq!(
            follower
                .state()
                .get_finalized_checkpoint()?
                .unwrap()
                .block_num,
            4
        );
        drop(follower);
        // The persisted tree contains an abandoned #6 but not its losing #5 parent.
        // The log's #5 now fixes the branch independently of the replayed DPoS votes.
        let mut stale = fixture.base.clone();
        stale.next(round + 1, 1)?;
        let detached = stale.next(2 * round, 2)?;
        let mut store = ForkDbStore::open(fixture.dir.path().join("fork_db.dat"))?;
        store.insert(ForkDbEntry {
            block_num: 6,
            block_id: detached.block_id()?,
            previous_id: detached.signed_header.header.previous,
            raw_signed_block: detached.to_fc_bytes()?,
        })?;
        store.persist()?;
        let mut recovered = fixture.open()?;
        assert_eq!(recovered.lib(), (5, first.block_id()?));
        assert_eq!(recovered.id(), old);
        assert!(!recovered.known(&detached.block_id()?));
        assert!(reversible(&mut recovered, &tenth)?);
        Ok(())
    }

    #[test]
    fn logged_transition_prefix_joins_fork_suffix_without_committing_if_genesis() -> Result<()> {
        use crate::genesis::ALCOR_TESTNET_LEGACY_GENESIS_JSON;
        use crate::genesis_replay::archive::{GenesisReplayArchive, write_alcor_fixture_archive};

        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("source");
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        write_alcor_fixture_archive(&source, &genesis, 86)?;
        let archive = GenesisReplayArchive::open(&source, None, &genesis)?;
        let block = |height| -> Result<SignedBlock> {
            Ok(SignedBlock::from_fc_bytes_exact(
                &archive.read_raw(height)?,
                "Alcor block",
            )?)
        };
        let backend = Arc::new(MemBackend::new());
        let db = || ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
        let tier = ExecutionTier::Wasmi;
        {
            let mut state = db();
            seed_legacy_genesis_chain_state(&mut state, &spec, &genesis)?;
            let mut replay = LegacyReplayState::from_genesis(
                spec.clone(),
                genesis.header.timestamp,
                genesis.spring_genesis.initial_key,
            )?;
            let mut executor = LegacyBlockExecutor::new(tier, &WasmConfig::SPRING_DEFAULT, None)?;
            for height in 2..=82 {
                replay = replay.apply_block(&mut state, &mut executor, &block(height)?)?;
            }
            state.commit_irreversible_with_sync(82, true)?;
        }
        let anchor = block(82)?.block_id()?;
        let first = block(83)?.block_id()?;
        let critical = block(84)?.block_id()?;
        let proper = block(86)?.block_id()?;
        let open = |log: &mut BlockLog, forks| {
            Follower::open(
                db(),
                spec.clone(),
                tier,
                None,
                forks,
                log,
                &mut |_, _, _| {
                    panic!("no transition checkpoint may be appended by the legacy writer")
                },
            )
        };
        // The log can stop inside the signed prefix or already contain the first
        // proper block. Do not assume fork_db has a second copy of any logged block.
        for last in [83, 85] {
            let mut log = BlockLog::open(tmp.path().join(format!("blocks-{last}")))?;
            for height in 83..=last {
                log.append_signed_block(&archive.read_raw(height)?)?;
            }
            let path = tmp.path().join(format!("fork-{last}.dat"));
            let mut forks = ForkDbStore::open(&path)?;
            for height in last + 1..=86 {
                let child = block(height)?;
                forks.insert(ForkDbEntry {
                    block_num: height,
                    block_id: child.block_id()?,
                    previous_id: child.signed_header.header.previous,
                    raw_signed_block: archive.read_raw(height)?,
                })?;
            }
            forks.persist()?;
            // Even a deferred proper block must have authentic parent metadata.
            let mut bad = forks.get_by_id(&proper).unwrap().clone();
            bad.previous_id.0[31] ^= 1;
            forks.insert(bad)?;
            let err = open(&mut log, forks)
                .err()
                .context("accepted false parent")?;
            assert!(err.to_string().contains("metadata mismatch"), "{err:#}");
            let mut follower = open(&mut log, ForkDbStore::open(&path)?)?;
            assert!(follower.ready());
            assert_eq!(follower.id(), critical);
            assert_eq!(follower.lib(), (82, anchor));
            assert_eq!(log.last_block_num(), Some(last));
            let gate = Arc::new(BlockGate::default());
            follower.set_gate(Arc::clone(&gate));
            assert!(gate.is_known(&first) && gate.is_known(&critical));
            assert!(!gate.is_known(&proper));
            let pin = Arc::downgrade(follower.canonical(83).unwrap());
            let (controller, forks) = follower.into_savanna(tier)?;
            assert_eq!(controller.header_state().block_id(), critical);
            assert_eq!(controller.header_state().last_final_block_num(), 83);
            assert_eq!(controller.committed_lib_block_num(), 82);
            assert_eq!(db().get_finalized_checkpoint()?.unwrap().block_id, anchor.0);
            assert!(Arc::ptr_eq(
                &pin.upgrade().unwrap(),
                forks.shared_entry(&first).unwrap()
            ));
            assert_eq!(
                forks.get_by_id(&proper).unwrap().raw_signed_block,
                archive.read_raw(86)?
            );
        }
        Ok(())
    }

    #[test]
    fn proper_block_cannot_bypass_handoff_on_admission_or_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let anchor = follower.id();
        let mut early = fixture.base.next(fixture.base.round, 1)?;
        early.signed_header.header.schedule_version = BlockHeader::PROPER_SVNN_SCHEDULE_VERSION;
        let id = early.block_id()?;
        assert!(reversible(&mut follower, &early).is_err());
        assert!(!follower.known(&id));
        assert!(!follower.failed());
        assert_eq!(follower.id(), anchor);
        follower.fork_db.insert(ForkDbEntry {
            block_num: early.block_num(),
            block_id: id,
            previous_id: anchor,
            raw_signed_block: early.to_fc_bytes()?,
        })?;
        follower.fork_db.persist()?;
        drop(follower);
        let err = fixture
            .open()
            .err()
            .context("accepted early proper block")?;
        assert!(err.to_string().contains("critical block"), "{err:#}");
        Ok(())
    }

    #[test]
    fn tied_votes_and_height_use_id_and_replay_rejects_corrupt_loser() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let round = fixture.base.round;
        let a = fixture.base.clone().next(round, 1)?;
        let b = fixture.base.clone().next(round + 1, 1)?;
        let (low, high) = if a.block_id()? < b.block_id()? {
            (a, b)
        } else {
            (b, a)
        };
        assert!(reversible(&mut follower, &low)?);
        assert!(reversible(&mut follower, &high)?);
        assert_eq!(follower.id(), high.block_id()?);
        assert!(follower.known(&low.block_id()?));
        // A transition on the losing fork still needs a DPoS signature before
        // undo. A valid signature alone cannot bypass IF genesis execution rules.
        let mut header = fixture
            .base
            .clone()
            .next(round + 2, 1)?
            .signed_header
            .header;
        header.header_extensions.push(Extension {
            kind: FinalityExtension::EXTENSION_ID,
            data: FinalityExtension::default().to_fc_bytes()?,
        });
        let transition = fixture.base.sign(header)?;
        let mut forged = transition.clone();
        forged.signed_header.producer_signature = high.signed_header.producer_signature.clone();
        follower.state.set_capture_last_write_set(true);
        assert!(reversible(&mut follower, &forged).is_err());
        assert!(follower.state.take_last_write_set().is_none());
        let err = reversible(&mut follower, &transition).unwrap_err();
        assert!(
            err.to_string()
                .contains("IF genesis before SAVANNA activation"),
            "{err:#}"
        );
        assert_eq!(
            follower.state.take_last_write_set().unwrap().block_id,
            high.block_id()?
        );
        assert_eq!(follower.id(), high.block_id()?);
        follower.flush()?;
        drop(follower);

        // Recompute a valid fork_db CRC with a forged signature, keeping the block ID
        // and parent metadata intact. A valid winning sibling must not mask this error.
        let mut store = ForkDbStore::open(fixture.dir.path().join("fork_db.dat"))?;
        let mut forged = low;
        forged.signed_header.producer_signature = high.signed_header.producer_signature;
        store.insert(ForkDbEntry {
            block_num: forged.block_num(),
            block_id: forged.block_id()?,
            previous_id: forged.signed_header.header.previous,
            raw_signed_block: forged.to_fc_bytes()?,
        })?;
        store.persist()?;
        assert!(fixture.open().is_err());
        Ok(())
    }

    #[test]
    fn step3_pr4_legacy_follower_test_v0_writes_bound_aclr_and_refuses_unbound_executor()
    -> Result<()> {
        use antelope_chain::EOSIO_ACCOUNT;
        use antelope_state::types::{AccountMetadataRow, CodeRow};
        use antelope_wasm_wasmtime::oop_protocol::parse_compile_response;
        use sha2::{Digest, Sha256};

        const MINIMAL_APPLY_WASM: &[u8] = &[
            0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, // magic + version
            0x01, 0x07, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type 0: (i64,i64,i64)->()
            0x03, 0x02, 0x01, 0x00, // func 0: type 0
            0x05, 0x03, 0x01, 0x00, 0x01, // memory 0: min 1 page
            0x07, 0x12, 0x02, // 2 exports
            0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" -> mem 0
            0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00, // "apply" -> func 0
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty apply
        ];

        let mut fixture = Fixture::new()?;
        fixture.spec.extensions.profile = "test_v0".parse().expect("valid profile id");

        // Deploy minimal WASM contract on `eosio` so implicit `eosio::onblock` runs WASM on
        // block #5 and exercises OOP Cranelift `.aclr` persistence.
        let code_hash: [u8; 32] = Sha256::digest(MINIMAL_APPLY_WASM).into();
        {
            let mut state =
                ChainState::with_backend(Arc::clone(&fixture.backend), ReversibleLimits::default());
            let mut meta = state
                .get_account_metadata(EOSIO_ACCOUNT.as_u64())?
                .unwrap_or(AccountMetadataRow {
                    name: EOSIO_ACCOUNT.as_u64(),
                    recv_sequence: 0,
                    auth_sequence: 0,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: antelope_chain::ACCOUNT_FLAG_PRIVILEGED,
                    vm_type: 0,
                    vm_version: 0,
                });
            meta.code_hash = code_hash;
            meta.code_sequence = 0;
            meta.vm_type = 0;
            meta.vm_version = 0;
            state.put_code(&CodeRow {
                code_hash,
                vm_type: 0,
                vm_version: 0,
                code: MINIMAL_APPLY_WASM.to_vec(),
                code_ref_count: 1,
                first_block_used: 4,
            })?;
            state.put_account_metadata(&meta)?;
            state.flush_uncommitted_to_finalized()?;
        }

        let block5 = fixture.base.clone().next(4, 1)?;
        struct TestV0Module;
        impl crate::profile_registry::ProfileModule for TestV0Module {
            fn descriptor(&self) -> crate::profile_registry::ProfileModuleDescriptor {
                crate::profile_registry::ProfileModuleDescriptor {
                    profile_id: "test_v0",
                    module_name: "antelope-profile-test-v0",
                    module_version: "0.1.0",
                    interface_version: antelope_primitives::PROFILE_INTERFACE_VERSION,
                    storage_schema_version: 1,
                }
            }
            fn storage_schema(&self) -> antelope_state::ProfileStorageSchema {
                antelope_state::ProfileStorageSchema::SPRING
            }
            fn snapshot_schema(&self) -> antelope_state::ProfileSnapshotSchema {
                antelope_state::ProfileSnapshotSchema::SPRING
            }
            fn validate_spec(
                &self,
                spec: &ChainSpec,
            ) -> std::result::Result<(), crate::profile_registry::ProfileValidationError>
            {
                crate::profile_registry::reject_unclaimed_extension_keys("test_v0", spec, &[])
            }
            fn register_protocol_features(
                &self,
                _registry: &mut antelope_chain::ProtocolFeatureRegistryBuilder,
            ) -> std::result::Result<(), antelope_chain::FeatureRegistryError> {
                Ok(())
            }
            fn custom_feature_policy(&self) -> antelope_chain::CustomFeaturePolicy {
                antelope_chain::CustomFeaturePolicy::InheritDeclared
            }
            fn ship_tables(&self) -> antelope_chain::ProfileShipTables {
                antelope_chain::ProfileShipTables::NONE
            }
            fn native_action_overrides(&self) -> antelope_chain::ProfileNativeActionOverrides {
                antelope_chain::ProfileNativeActionOverrides::NONE
            }
            fn action_hooks(&self) -> antelope_chain::ProfileActionHooks {
                antelope_chain::ProfileActionHooks::NONE
            }
        }
        let profile_registry = crate::profile_registry::ProfileRegistry::new(&[&TestV0Module])?;
        let resolved_profile = profile_registry.resolve_spec(&fixture.spec)?;
        let feature_registry =
            profile_registry.build_feature_registry(resolved_profile, &fixture.spec)?;
        let tv0_binding = resolved_profile.default_code_cache_binding()?;

        // 1. An unbound LegacyFollower (carrying default `spring_builtin()`) MUST refuse to
        //    execute under a `test_v0` spec and MUST write ZERO `.aclr` files.
        let unbound_cache_dir = tempfile::tempdir()?;
        let mut unbound_follower = LegacyFollower::open_with_ship_and_features(
            ChainState::with_backend(Arc::clone(&fixture.backend), ReversibleLimits::default()),
            fixture.spec.clone(),
            Arc::clone(&feature_registry),
            ShipTableRegistry::spring_shared(),
            resolved_profile.native_action_registry(),
            resolved_profile.action_admission_registry(),
            CodeCacheBinding::spring_builtin(),
            ExecutionTier::Cranelift,
            Some(unbound_cache_dir.path().to_path_buf()),
            ForkDbStore::open(fixture.dir.path().join("fork_db_unbound.dat"))?,
            None,
            None,
            &mut |_, _, _| Ok(()),
        )?;
        let err = reversible(&mut unbound_follower, &block5)
            .expect_err("unbound legacy follower must refuse non-Spring spec");
        assert!(
            err.to_string().contains("spring") && err.to_string().contains("test_v0"),
            "unexpected error: {err:#}"
        );
        let unbound_aclr_count = std::fs::read_dir(unbound_cache_dir.path())?
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("aclr"))
            .count();
        assert_eq!(
            unbound_aclr_count, 0,
            "unbound non-Spring legacy follower must write zero .aclr files"
        );
        drop(unbound_follower);

        // 2. A properly bound `test_v0` LegacyFollower executes block #5 and writes an `.aclr`
        //    artifact bound to `test_v0`.
        let bound_cache_dir = tempfile::tempdir()?;
        let mut bound_follower = LegacyFollower::open_with_ship_and_features(
            ChainState::with_backend(Arc::clone(&fixture.backend), ReversibleLimits::default()),
            fixture.spec.clone(),
            feature_registry,
            ShipTableRegistry::spring_shared(),
            resolved_profile.native_action_registry(),
            resolved_profile.action_admission_registry(),
            tv0_binding.clone(),
            ExecutionTier::Cranelift,
            Some(bound_cache_dir.path().to_path_buf()),
            ForkDbStore::open(fixture.dir.path().join("fork_db_bound.dat"))?,
            None,
            None,
            &mut |_, _, _| Ok(()),
        )?;
        reversible(&mut bound_follower, &block5)?;

        let aclr_files: Vec<PathBuf> = std::fs::read_dir(bound_cache_dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("aclr"))
            .collect();
        assert_eq!(
            aclr_files.len(),
            1,
            "bound test_v0 legacy follower must persist exactly one .aclr artifact, found {aclr_files:?}"
        );
        let env = parse_compile_response(&std::fs::read(&aclr_files[0])?)
            .map_err(|e| anyhow::anyhow!("failed parsing .aclr envelope: {e}"))?;
        assert_eq!(env.binding, tv0_binding);
        Ok(())
    }

    #[test]
    fn local_fault_keeps_legacy_follower_permanently_stopped() -> Result<()> {
        let mut fixture = Fixture::new()?;
        fixture.spec.extensions.profile = "test_v0".parse().expect("valid profile id");
        let block5 = fixture.base.clone().next(4, 1)?;

        struct TestV0Module;
        impl crate::profile_registry::ProfileModule for TestV0Module {
            fn descriptor(&self) -> crate::profile_registry::ProfileModuleDescriptor {
                crate::profile_registry::ProfileModuleDescriptor {
                    profile_id: "test_v0",
                    module_name: "antelope-profile-test-v0",
                    module_version: "0.1.0",
                    interface_version: antelope_primitives::PROFILE_INTERFACE_VERSION,
                    storage_schema_version: 1,
                }
            }
            fn storage_schema(&self) -> antelope_state::ProfileStorageSchema {
                antelope_state::ProfileStorageSchema::SPRING
            }
            fn snapshot_schema(&self) -> antelope_state::ProfileSnapshotSchema {
                antelope_state::ProfileSnapshotSchema::SPRING
            }
            fn validate_spec(
                &self,
                spec: &ChainSpec,
            ) -> std::result::Result<(), crate::profile_registry::ProfileValidationError>
            {
                crate::profile_registry::reject_unclaimed_extension_keys("test_v0", spec, &[])
            }
            fn register_protocol_features(
                &self,
                _registry: &mut antelope_chain::ProtocolFeatureRegistryBuilder,
            ) -> std::result::Result<(), antelope_chain::FeatureRegistryError> {
                Ok(())
            }
            fn custom_feature_policy(&self) -> antelope_chain::CustomFeaturePolicy {
                antelope_chain::CustomFeaturePolicy::InheritDeclared
            }
            fn ship_tables(&self) -> antelope_chain::ProfileShipTables {
                antelope_chain::ProfileShipTables::NONE
            }
            fn native_action_overrides(&self) -> antelope_chain::ProfileNativeActionOverrides {
                antelope_chain::ProfileNativeActionOverrides::NONE
            }
            fn action_hooks(&self) -> antelope_chain::ProfileActionHooks {
                antelope_chain::ProfileActionHooks::NONE
            }
        }
        let profile_registry = crate::profile_registry::ProfileRegistry::new(&[&TestV0Module])?;
        let resolved_profile = profile_registry.resolve_spec(&fixture.spec)?;
        let feature_registry =
            profile_registry.build_feature_registry(resolved_profile, &fixture.spec)?;
        let tv0_binding = resolved_profile.default_code_cache_binding()?;

        // Wire a mismatched Spring native-action registry onto a `test_v0` legacy follower so
        // applying block #5 fails with `ChainError::LocalFault`.
        let mut follower = LegacyFollower::open_with_ship_and_features(
            ChainState::with_backend(Arc::clone(&fixture.backend), ReversibleLimits::default()),
            fixture.spec.clone(),
            feature_registry,
            ShipTableRegistry::spring_shared(),
            antelope_chain::NativeActionRegistry::spring_shared(),
            resolved_profile.action_admission_registry(),
            tv0_binding,
            ExecutionTier::Wasmi,
            None,
            ForkDbStore::open(fixture.dir.path().join("fork_db_local_fault.dat"))?,
            None,
            None,
            &mut |_, _, _| Ok(()),
        )?;
        assert!(!follower.failed());

        let err = reversible(&mut follower, &block5)
            .expect_err("mismatched native action registry must surface LocalFault");
        assert!(
            err.downcast_ref::<ChainError>()
                .is_some_and(ChainError::is_local_fault),
            "expected ChainError::LocalFault, got: {err:#}"
        );
        assert!(
            follower.failed(),
            "legacy follower must stay permanently stopped after ChainError::LocalFault"
        );

        // Subsequent block application and flush MUST be refused immediately without retrying.
        let retry_err = reversible(&mut follower, &block5)
            .expect_err("stopped legacy follower must refuse subsequent blocks");
        assert!(
            retry_err.to_string().contains("requires restart"),
            "unexpected retry error: {retry_err:#}"
        );
        let flush_err = follower
            .flush()
            .expect_err("stopped legacy follower must refuse flush");
        assert!(
            flush_err.to_string().contains("requires restart"),
            "unexpected flush error: {flush_err:#}"
        );
        assert!(follower.failed());
        Ok(())
    }

    fn dir_sizes_and_sha256(
        dir: &std::path::Path,
    ) -> std::collections::BTreeMap<PathBuf, (u64, [u8; 32])> {
        use sha2::{Digest, Sha256};

        fn walk(
            root: &std::path::Path,
            cur: &std::path::Path,
            out: &mut std::collections::BTreeMap<PathBuf, (u64, [u8; 32])>,
        ) {
            let Ok(entries) = std::fs::read_dir(cur) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else if p.is_file() {
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                    if rel.to_string_lossy().contains(".lock") {
                        continue;
                    }
                    let bytes = std::fs::read(&p).expect("read archive file");
                    let digest: [u8; 32] = Sha256::digest(&bytes).into();
                    out.insert(rel, (bytes.len() as u64, digest));
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    fn issue199_signed_chain(
        count: u32,
        salt: u8,
    ) -> Vec<(u32, Checksum256, Option<Checksum256>, Vec<u8>)> {
        use antelope_primitives::{BlockSlot, Name, SignedBlockHeader, WireSignature};

        let mut out = Vec::with_capacity(count as usize);
        let mut prev = Checksum256::ZERO;
        for bn in 1..=count {
            let header = BlockHeader {
                timestamp: BlockSlot(1_000 + bn),
                producer: Name::from_raw(1),
                confirmed: 0,
                previous: prev,
                transaction_mroot: Checksum256::from_bytes([salt; 32]),
                action_mroot: Checksum256::from_bytes([salt.wrapping_add(1); 32]),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            };
            let block = SignedBlock {
                signed_header: SignedBlockHeader {
                    header,
                    producer_signature: WireSignature::K1([salt; 65]),
                },
                transactions: Vec::new(),
                block_extensions: Vec::new(),
            };
            let id = block.block_id().expect("block_id");
            let raw = block.to_fc_bytes().expect("encode block");
            out.push((bn, id, (bn > 1).then_some(prev), raw));
            prev = id;
        }
        out
    }

    fn issue199_ship_record(
        bn: u32,
        id: Checksum256,
        prev: Option<Checksum256>,
        raw: Option<Vec<u8>>,
        with_traces: bool,
        with_deltas: bool,
    ) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num: bn,
            block_id: id,
            prev_block_id: prev,
            raw_block: raw,
            traces: with_traces.then(|| vec![0xAA; 64]),
            deltas: with_deltas.then(|| vec![0xBB; 128]),
            finality_data: None,
        }
    }

    /// Issue #199 (Legacy DPoS):
    /// 1. Snapshot replay over a Spring-repacked `NativeV2` archive (no `raw_block`) skips the
    ///    existing suffix cleanly without modifying any file sizes or SHA-256 hashes, then
    ///    appends new live blocks past the tip and continues skipping across the boundary.
    /// 2. A `NativeV2` archive that kept `raw_block` and lost one (middle OR tip) fails closed
    ///    without rewinding or modifying any files.
    /// 3. A Spring-repacked `NativeV2` archive missing `deltas` still fails closed without
    ///    rewinding or modifying any files.
    #[test]
    fn issue199_legacy_snapshot_replay_spring_repacked_native_v2_and_missing_stream_guards()
    -> Result<()> {
        use crate::repack::{RepackFormat, RepackShipOptions, RepackVerifyMode, repack_ship};
        use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStreamMask};

        let tmp = tempfile::tempdir()?;
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
        let chain_id = spec.network.chain_id;
        let chain = issue199_signed_chain(12, 0x33);

        // 1. Seed a real Spring `state-history/` for blocks 1..=10 (no raw_block) and repack to NativeV2.
        let spring_dir = tmp.path().join("ship-spring");
        {
            let mut spring = ShipDiskStore::open_with_options(
                &spring_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    stride: 8,
                    zlib_level: 1,
                    sync_on_append: false,
                    streams: ShipStreamMask {
                        raw_block: false,
                        traces: true,
                        deltas: true,
                        finality_data: false,
                    },
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            for &(bn, id, prev, _) in &chain[..10] {
                let rec = issue199_ship_record(bn, id, prev, None, true, true);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: id,
                };
                spring.append_with_sync(&rec, lib, false)?;
            }
            spring.sync_all()?;
        }

        let v2_dir = tmp.path().join("ship-repacked-v2");
        repack_ship(&RepackShipOptions {
            src_dir: spring_dir.clone(),
            dst_dir: v2_dir.clone(),
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 8,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: true,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: crate::disk_guard::DiskGuardConfig::disabled(),
        })?;
        let before_v2 = dir_sizes_and_sha256(&v2_dir);
        assert!(!before_v2.is_empty());

        // Replay overlapping suffix #6..=#10 in Legacy mode with `store_raw_block = true`.
        {
            let disk = ShipDiskStore::open_with_options(
                &v2_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            assert!(disk.archive_omits_raw_block_at(6));
            assert!(disk.archive_omits_raw_block_at(10));
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            // Non-resumed snapshot boot sets advertised head/LIB to snapshot #5 while keeping #6..=#10 on disk.
            let snap5 = BlockPosition {
                block_num: chain[4].0,
                block_id: chain[4].1,
            };
            archive.set_initial_head(snap5, snap5);
            let st_before = archive.status_v1().base;
            assert_eq!(st_before.head.block_num, 5);
            assert_eq!(st_before.last_irreversible.block_num, 5);
            assert_eq!(st_before.trace_end_block, 6);
            assert_eq!(st_before.chain_state_end_block, 6);

            let recorder = LegacyShipRecorder::new(
                archive.clone(),
                LegacyShipConfig {
                    emit_traces: true,
                    emit_deltas: true,
                    trace_debug_mode: false,
                    store_raw_block: true,
                    hybrid_cutoff: None,
                    allows_pruned_prefix: false,
                },
                spec.clone(),
                ShipTableRegistry::spring_shared(),
            );
            for &(bn, id, prev, ref raw) in &chain[5..10] {
                let rec = issue199_ship_record(bn, id, prev, Some(raw.clone()), true, true);
                let lib = BlockPosition {
                    block_num: bn,
                    block_id: id,
                };
                recorder.record_block(rec, lib)?;
                let st_step = archive.status_v1().base;
                assert_eq!(st_step.head.block_num, bn);
                assert_eq!(st_step.last_irreversible.block_num, bn);
                assert_eq!(st_step.trace_end_block, bn + 1);
            }
            archive.sync_disk()?;
        }
        assert_eq!(
            dir_sizes_and_sha256(&v2_dir),
            before_v2,
            "overlapping legacy replay over Spring-repacked NativeV2 must not rewrite any files"
        );

        // Append live block #11 WITH raw_block, then replay across the boundary (#9..=#11).
        {
            let disk = ShipDiskStore::open_with_options(
                &v2_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            let recorder = LegacyShipRecorder::new(
                archive.clone(),
                LegacyShipConfig {
                    emit_traces: true,
                    emit_deltas: true,
                    trace_debug_mode: false,
                    store_raw_block: true,
                    hybrid_cutoff: None,
                    allows_pruned_prefix: false,
                },
                spec.clone(),
                ShipTableRegistry::spring_shared(),
            );
            let (bn11, id11, prev11, ref raw11) = chain[10];
            recorder.record_block(
                issue199_ship_record(bn11, id11, prev11, Some(raw11.clone()), true, true),
                BlockPosition {
                    block_num: bn11,
                    block_id: id11,
                },
            )?;
            archive.sync_disk()?;
        }
        let after_live11 = dir_sizes_and_sha256(&v2_dir);
        {
            let disk = ShipDiskStore::open_with_options(
                &v2_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            assert!(disk.archive_omits_raw_block_at(10));
            assert!(!disk.archive_omits_raw_block_at(11));
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            let recorder = LegacyShipRecorder::new(
                archive.clone(),
                LegacyShipConfig {
                    emit_traces: true,
                    emit_deltas: true,
                    trace_debug_mode: false,
                    store_raw_block: true,
                    hybrid_cutoff: None,
                    allows_pruned_prefix: false,
                },
                spec.clone(),
                ShipTableRegistry::spring_shared(),
            );
            for &(bn, id, prev, ref raw) in &chain[8..11] {
                recorder.record_block(
                    issue199_ship_record(bn, id, prev, Some(raw.clone()), true, true),
                    BlockPosition {
                        block_num: bn,
                        block_id: id,
                    },
                )?;
            }
            archive.sync_disk()?;
        }
        assert_eq!(
            dir_sizes_and_sha256(&v2_dir),
            after_live11,
            "replaying across the Spring-repacked -> live raw_block boundary must not rewrite files"
        );

        // 2. NativeV2 archive that KEPT raw_block and lost it on block #8 (middle) and #10 (tip)
        //    must fail closed on BOTH and leave every file unchanged (never rewind!).
        let native_gap_dir = tmp.path().join("ship-native-raw-gap");
        {
            let mut store = ShipDiskStore::open_with_options(
                &native_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::NativeV2,
                    stride: 8,
                    frame_blocks: 4,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            for &(bn, id, prev, ref raw) in &chain[..10] {
                let keep_raw = bn != 8 && bn != 10;
                let rec =
                    issue199_ship_record(bn, id, prev, keep_raw.then(|| raw.clone()), true, true);
                store.append_with_sync(
                    &rec,
                    BlockPosition {
                        block_num: bn,
                        block_id: id,
                    },
                    false,
                )?;
            }
            store.sync_all()?;
        }
        let before_gap = dir_sizes_and_sha256(&native_gap_dir);
        {
            let disk = ShipDiskStore::open_with_options(
                &native_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            assert!(!disk.archive_omits_raw_block_at(8));
            assert!(!disk.archive_omits_raw_block_at(10));
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            let recorder = LegacyShipRecorder::new(
                archive.clone(),
                LegacyShipConfig {
                    emit_traces: true,
                    emit_deltas: true,
                    trace_debug_mode: false,
                    store_raw_block: true,
                    hybrid_cutoff: None,
                    allows_pruned_prefix: false,
                },
                spec.clone(),
                ShipTableRegistry::spring_shared(),
            );
            for missing_idx in [7usize, 9usize] {
                let (bn, id, prev, ref raw) = chain[missing_idx];
                let err = recorder
                    .record_block(
                        issue199_ship_record(bn, id, prev, Some(raw.clone()), true, true),
                        BlockPosition {
                            block_num: bn,
                            block_id: id,
                        },
                    )
                    .expect_err("missing raw_block in native archive must fail closed");
                assert!(
                    err.to_string().contains("raw_block"),
                    "error must name missing stream raw_block: {err:#}"
                );
            }
            archive.sync_disk()?;
        }
        assert_eq!(
            dir_sizes_and_sha256(&native_gap_dir),
            before_gap,
            "refused missing raw_block must not modify or rewind archive files"
        );

        // 3. Spring-repacked NativeV2 archive missing `deltas` at #7 must still fail closed.
        let delta_gap_dir = tmp.path().join("ship-delta-gap");
        {
            let mut store = ShipDiskStore::open_with_options(
                &delta_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::NativeV2,
                    stride: 8,
                    frame_blocks: 4,
                    sync_on_append: false,
                    streams: ShipStreamMask::SHIP_DEFAULT,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            for &(bn, id, prev, _) in &chain[..10] {
                let rec = issue199_ship_record(bn, id, prev, None, true, bn != 7);
                store.append_with_sync(
                    &rec,
                    BlockPosition {
                        block_num: bn,
                        block_id: id,
                    },
                    false,
                )?;
            }
            store.sync_all()?;
        }
        let before_delta_gap = dir_sizes_and_sha256(&delta_gap_dir);
        {
            let disk = ShipDiskStore::open_with_options(
                &delta_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            assert!(disk.archive_omits_raw_block_at(7));
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            let recorder = LegacyShipRecorder::new(
                archive.clone(),
                LegacyShipConfig {
                    emit_traces: true,
                    emit_deltas: true,
                    trace_debug_mode: false,
                    store_raw_block: true,
                    hybrid_cutoff: None,
                    allows_pruned_prefix: false,
                },
                spec,
                ShipTableRegistry::spring_shared(),
            );
            let (bn, id, prev, ref raw) = chain[6];
            let err = recorder
                .record_block(
                    issue199_ship_record(bn, id, prev, Some(raw.clone()), true, true),
                    BlockPosition {
                        block_num: bn,
                        block_id: id,
                    },
                )
                .expect_err("missing deltas in Spring-repacked archive must fail closed");
            assert!(
                err.to_string().contains("deltas"),
                "error must name missing stream deltas: {err:#}"
            );
            archive.sync_disk()?;
        }
        assert_eq!(
            dir_sizes_and_sha256(&delta_gap_dir),
            before_delta_gap,
            "refused missing deltas must not modify or rewind archive files"
        );
        Ok(())
    }

    // Spring writes each accepted block to its state history at once. A legacy node used
    // to write at LIB, which left SHiP consumers a whole DPoS confirmation window behind.
    #[test]
    fn legacy_ship_serves_the_head_and_rewrites_a_losing_branch() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let archive = fixture.ship_archive(ShipStorageFormat::NativeV2)?;
        let mut follower = fixture.open_with_ship(fixture.ship_recorder(&archive))?;
        let mut stalled = fixture.base.clone();
        let mut voting = fixture.base.clone();
        let round = voting.round;
        for slot in round..round + 7 {
            assert!(reversible(&mut follower, &stalled.next(slot, 0)?)?);
            let status = archive.status_v1().base;
            assert_eq!(status.head.block_num, follower.head().block_num());
            assert_eq!(status.head.block_id, follower.id());
            assert_eq!(status.last_irreversible.block_num, 4);
        }
        let old = follower.id();
        assert_eq!(archive.get_block_id(11), Some(old));

        // Losing candidates leave the archive alone.
        let first = voting.next(round + 8, 1)?;
        let second = voting.next(2 * round, 2)?;
        assert!(!reversible(&mut follower, &first)?);
        assert!(!reversible(&mut follower, &second)?);
        assert_eq!(archive.status_v1().base.head.block_id, old);

        // A shorter branch with more votes wins. The archive is rewritten from the fork
        // point, and waiting sessions are woken there first.
        let mut wakeups = archive.subscribe();
        let third = voting.next(3 * round, 3)?;
        assert!(reversible(&mut follower, &third)?);
        assert_eq!(wakeups.try_recv()?, 5);
        let status = archive.status_v1().base;
        assert_eq!(
            (status.head.block_num, status.head.block_id),
            (7, third.block_id()?)
        );
        for block in [&first, &second, &third] {
            let record = archive
                .get_block(block.block_num())
                .context("missing selected block")?;
            assert_eq!(record.block_id, block.block_id()?);
            assert_eq!(
                record.prev_block_id,
                Some(block.signed_header.header.previous)
            );
        }
        for height in 8..=11 {
            assert!(
                archive.get_block_id(height).is_none(),
                "losing block #{height} is still served"
            );
        }

        // LIB passes the fork point. The records already written at the head stay as they are.
        assert!(reversible(&mut follower, &voting.next(4 * round, 2)?)?);
        assert!(reversible(&mut follower, &voting.next(5 * round, 2)?)?);
        let tenth = voting.next(6 * round, 2)?;
        assert!(fixture.push_final(&mut follower, &tenth)?);
        assert_eq!(follower.lib(), (5, first.block_id()?));
        let status = archive.status_v1().base;
        assert_eq!(
            (status.head.block_num, status.last_irreversible.block_num),
            (10, 5)
        );
        assert_eq!(archive.get_block_id(5), Some(first.block_id()?));
        assert_eq!(archive.get_block_id(10), Some(tenth.block_id()?));
        Ok(())
    }

    // `finalize` appends newly final blocks to the block log before it rewrites them in SHiP.
    // When one push both switches branches and moves LIB, a crash in between leaves the
    // losing branch's records at heights the block log already holds as final.
    #[test]
    fn restart_replaces_losing_ship_records_the_block_log_already_finalized() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let archive = fixture.ship_archive(ShipStorageFormat::NativeV2)?;
        let mut follower = fixture.open_with_ship(fixture.ship_recorder(&archive))?;
        let mut stalled = fixture.base.clone();
        let mut voting = fixture.base.clone();
        let round = voting.round;
        // Every producer takes part but nobody confirms, so this branch's DPoS LIB stays put.
        for k in 1..=7 {
            assert!(reversible(&mut follower, &stalled.next(k * round, 0)?)?);
        }
        let losing = archive.get_block_id(5).context("missing head record")?;
        // The voting branch is shorter with the same DPoS LIB, so it loses until it moves LIB.
        let mut winners = Vec::new();
        for (k, confirmed) in [(1, 0), (2, 1), (3, 2), (4, 0), (5, 0)] {
            let block = voting.next(k * round + 1, confirmed)?;
            assert!(!reversible(&mut follower, &block)?);
            winners.push(block);
        }
        // One push switches branches and moves LIB to #5. The process dies right after
        // finalize appended #5 to the block log, before SHiP was rewritten.
        let tenth = voting.next(6 * round + 1, 0)?;
        let log = &mut fixture.log;
        let crashed = follower.push(&tenth, &tenth.to_fc_bytes()?, &mut |entry, last| {
            log.append_raw_with_sync(
                entry.block_num,
                entry.block_id,
                &entry.raw_signed_block,
                last,
            )?;
            anyhow::ensure!(!last, "simulated crash after the block log append");
            Ok(())
        });
        assert!(crashed.is_err());
        assert_eq!(archive.get_block_id(5), Some(losing));
        archive.sync_disk()?;
        drop(follower);
        drop(archive);
        // Reopen the block log from disk, as a restarted process would: the synced append
        // must have reached it.
        let blocks = fixture.dir.path().join("blocks");
        fixture.log = BlockLog::open(fixture.dir.path().join("released-log"))?;
        fixture.log = BlockLog::open(&blocks)?;
        let first = winners[0].block_id()?;
        assert_eq!(fixture.log.get_block_id_by_num(5)?, Some(first));

        let archive = fixture.ship_archive(ShipStorageFormat::Auto)?;
        let recorder = fixture.resume_ship_recorder(&archive)?;
        assert!(
            archive.get_block_id(5).is_none(),
            "a record the block log contradicts must be dropped before serving"
        );
        let mut follower = fixture.open_with_ship(recorder)?;
        assert_eq!(follower.lib(), (5, first));
        for block in &winners {
            assert_eq!(
                archive.get_block_id(block.block_num()),
                Some(block.block_id()?)
            );
        }
        assert!(archive.get_block_id(10).is_none());
        assert!(archive.get_block_id(11).is_none());

        // The block that was lost in the crash arrives again and is served at the head.
        assert!(fixture.push_final(&mut follower, &tenth).is_ok());
        assert_eq!(archive.get_block_id(10), Some(tenth.block_id()?));
        assert_eq!(archive.status_v1().base.head.block_id, tenth.block_id()?);
        Ok(())
    }

    // A crash leaves the records written at the head on disk. After the restart, a fork the
    // old process never saw must still be able to replace them before they become final.
    #[test]
    fn restart_drops_the_reversible_ship_tail_so_a_later_fork_can_replace_it() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let archive = fixture.ship_archive(ShipStorageFormat::NativeV2)?;
        let mut follower = fixture.open_with_ship(fixture.ship_recorder(&archive))?;
        let mut stalled = fixture.base.clone();
        let mut voting = fixture.base.clone();
        let round = voting.round;
        for slot in round..round + 7 {
            assert!(reversible(&mut follower, &stalled.next(slot, 0)?)?);
        }
        let first = voting.next(round + 8, 1)?;
        let second = voting.next(2 * round, 2)?;
        assert!(!reversible(&mut follower, &first)?);
        assert!(!reversible(&mut follower, &second)?);
        let old = follower.id();
        // Worst case for the restart: the reversible records even reached the disk.
        archive.sync_disk()?;
        drop(follower);
        drop(archive);

        let archive = fixture.ship_archive(ShipStorageFormat::Auto)?;
        assert_eq!(archive.get_block_id(11), Some(old));
        let recorder = fixture.resume_ship_recorder(&archive)?;
        assert!(
            archive.get_block_id(5).is_none(),
            "records above the last final block must be dropped before serving"
        );
        let mut follower = fixture.open_with_ship(recorder)?;
        // The replay selects the same branch and writes it again.
        assert_eq!(follower.id(), old);
        assert_eq!(archive.status_v1().base.head.block_id, old);

        // The other branch wins after the restart and becomes final.
        assert!(reversible(&mut follower, &voting.next(3 * round, 3)?)?);
        assert!(reversible(&mut follower, &voting.next(4 * round, 2)?)?);
        assert!(reversible(&mut follower, &voting.next(5 * round, 2)?)?);
        let tenth = voting.next(6 * round, 2)?;
        assert!(fixture.push_final(&mut follower, &tenth)?);
        assert_eq!(follower.lib(), (5, first.block_id()?));
        assert_eq!(archive.get_block_id(5), Some(first.block_id()?));
        assert_eq!(archive.get_block_id(6), Some(second.block_id()?));
        assert_eq!(archive.get_block_id(10), Some(tenth.block_id()?));
        assert!(archive.get_block_id(11).is_none());

        // A clean restart keeps every final record and serves the same head again.
        follower.flush()?;
        drop(follower);
        drop(archive);
        let archive = fixture.ship_archive(ShipStorageFormat::Auto)?;
        let recorder = fixture.resume_ship_recorder(&archive)?;
        assert_eq!(archive.get_block_id(5), Some(first.block_id()?));
        let follower = fixture.open_with_ship(recorder)?;
        assert_eq!(follower.id(), tenth.block_id()?);
        let status = archive.status_v1().base;
        assert_eq!(
            (status.head.block_num, status.head.block_id),
            (10, tenth.block_id()?)
        );
        Ok(())
    }

    // The restart trim must tell this node's own reversible records from history the archive
    // was given. A repack stores every record as final, so its LIB covers the whole archive.
    #[test]
    fn resume_drops_only_records_written_above_their_lib() -> Result<()> {
        use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStreamMask};

        let tmp = tempfile::tempdir()?;
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
        let chain_id = spec.network.chain_id;
        let chain = issue199_signed_chain(10, 0x44);
        let streams = |format: ShipStorageFormat| ShipStreamMask {
            raw_block: format != ShipStorageFormat::Spring,
            traces: true,
            deltas: true,
            finality_data: false,
        };
        let write = |dir: &std::path::Path,
                     format: ShipStorageFormat,
                     lib_of: fn(u32) -> u32|
         -> Result<()> {
            let spring = format == ShipStorageFormat::Spring;
            let mut store = ShipDiskStore::open_with_options(
                dir,
                ShipDiskStoreOptions {
                    format,
                    stride: 8,
                    frame_blocks: 4,
                    sync_on_append: false,
                    streams: streams(format),
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            for &(bn, id, prev, ref raw) in &chain {
                let lib = lib_of(bn);
                let record =
                    issue199_ship_record(bn, id, prev, (!spring).then(|| raw.clone()), true, true);
                let lib = BlockPosition {
                    block_num: lib,
                    block_id: chain[lib as usize - 1].1,
                };
                store.append_with_sync(&record, lib, false)?;
            }
            store.sync_all()?;
            Ok(())
        };
        // Reopen with the streams the archive was written with, so that only the trim
        // could change its files. No block log: only the checkpoint and the archive's LIB
        // decide here.
        let no_log = BlockLog::open(tmp.path().join("no-log"))?;
        let resume = |dir: &std::path::Path,
                      format: ShipStorageFormat,
                      committed: u32|
         -> Result<ShipArchive> {
            let disk = ShipDiskStore::open_with_options(
                dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: streams(format),
                    ..ShipDiskStoreOptions::default()
                },
            )?;
            let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, false, disk);
            LegacyShipRecorder::resume(
                archive.clone(),
                test_ship_cfg(),
                spec.clone(),
                ShipTableRegistry::spring_shared(),
                committed,
                &no_log,
            )?;
            Ok(archive)
        };

        // Given history (a repack ahead of this node) is never dropped.
        let given = tmp.path().join("given");
        write(&given, ShipStorageFormat::NativeV2, |bn| bn)?;
        let before = dir_sizes_and_sha256(&given);
        let archive = resume(&given, ShipStorageFormat::NativeV2, 3)?;
        assert_eq!(archive.get_block_id(10), Some(chain[9].1));
        drop(archive);
        assert_eq!(dir_sizes_and_sha256(&given), before);

        // Records written at the head carry an older LIB. Everything above it is dropped,
        // and nothing at or below the node's own final floor is.
        let own = tmp.path().join("own");
        write(&own, ShipStorageFormat::NativeV2, |bn| {
            bn.saturating_sub(4).max(1)
        })?;
        let archive = resume(&own, ShipStorageFormat::NativeV2, 3)?;
        assert_eq!(archive.get_block_id(6), Some(chain[5].1));
        assert!(archive.get_block_id(7).is_none());
        drop(archive);
        let archive = resume(&own, ShipStorageFormat::NativeV2, 6)?;
        assert_eq!(archive.get_block_id(6), Some(chain[5].1));
        drop(archive);

        // Spring-format logs don't keep LIB, so nothing is dropped from them.
        let spring = tmp.path().join("spring");
        write(&spring, ShipStorageFormat::Spring, |bn| {
            bn.saturating_sub(4).max(1)
        })?;
        let before = dir_sizes_and_sha256(&spring);
        let archive = resume(&spring, ShipStorageFormat::Spring, 3)?;
        assert_eq!(archive.get_block_id(10), Some(chain[9].1));
        drop(archive);
        assert_eq!(dir_sizes_and_sha256(&spring), before);
        Ok(())
    }

    /// Issue #235 (extended #232 two-follower state-digest proof):
    /// One follower runs with pending speculative writes enabled (`speculative` mode), accepts
    /// dependent pending transaction pairs (`eosio` creates `dave`, then `dave` creates `erin`!)
    /// plus `dry_run`, `read_only`, and failing transactions between blocks, across a real fork
    /// switch, and across a restart. Post-block v8 snapshot SHA-256 state digests MUST remain
    /// 100% identical to a quiet follower that never saw any pending transaction, and the exact
    /// undo-depth invariant (`1` while open, `0` after every block/fork/flush) MUST hold.
    #[test]
    fn issue_235_speculative_pending_writes_two_follower_digest_fork_switch_and_restart()
    -> Result<()> {
        use crate::node_runtime::legacy_tests::signed_trx;
        let mut busy_fixture = Fixture::new()?;
        let mut quiet_fixture = Fixture::new()?;
        let mut busy = busy_fixture.open()?;
        busy.set_keep_speculative_writes(true)?;
        let mut quiet = quiet_fixture.open()?;
        assert!(!quiet.keeps_speculative_writes());

        let mut branch_a = busy_fixture.base.clone();
        let mut branch_b = busy_fixture.base.clone();
        let round = branch_a.round;
        let key = Arc::clone(&branch_a.key);
        let chain_id = busy_fixture.spec.network.chain_id;
        let timing = busy_fixture.spec.timing;
        let dave = name("dave");
        let erin = name("erin");
        let frank = name("frank");
        let mut policy = SpeculativeTrxPolicy::default();
        let scratch = tempfile::tempdir()?;

        let newaccount_by = |head: &BlockHeader,
                             creator: Name,
                             new_acct: Name,
                             exp_offset: i64|
         -> Result<PackedTransaction> {
            let auth = antelope_chain::Authority {
                threshold: 1,
                keys: vec![antelope_primitives::KeyWeight {
                    key: key.public_key(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            };
            let mut data = creator.to_fc_bytes()?;
            data.extend(new_acct.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            let act = Action {
                account: EOSIO_ACCOUNT,
                name: name("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: creator,
                    permission: name("active"),
                }],
                data,
            };
            signed_trx(chain_id, &timing, head, &key, vec![act], exp_offset)
        };

        let run_dependent_pair_and_non_squashing = |follower: &mut Follower,
                                                    policy: &mut SpeculativeTrxPolicy|
         -> Result<()> {
            let head = follower.head().clone();
            let tx1 = newaccount_by(&head, EOSIO_ACCOUNT, dave, 30)?;
            let tx2 = newaccount_by(&head, dave, erin, 30)?;
            let tx_dry = newaccount_by(&head, EOSIO_ACCOUNT, frank, 30)?;
            let ro_action = Action {
                account: EOSIO_ACCOUNT,
                name: name("hello"),
                authorization: Vec::new(),
                data: Vec::new(),
            };
            let tx_ro = PackedTransaction::from_signed_transaction(
                &antelope_primitives::SignedTransaction {
                    transaction: antelope_primitives::Transaction {
                        header: antelope_primitives::TransactionHeader {
                            expiration: ((timing.slot_to_timestamp_us(head.timestamp)? / 1_000_000)
                                + 30) as u32,
                            ref_block_num: (head.block_num() & 0xffff) as u16,
                            ref_block_prefix: u32::from_le_bytes(
                                head.block_id()?.as_bytes()[8..12].try_into().unwrap(),
                            ),
                            max_net_usage_words: antelope_primitives::VarUint32(0),
                            max_cpu_usage_ms: 0,
                            delay_sec: antelope_primitives::VarUint32(0),
                        },
                        context_free_actions: Vec::new(),
                        actions: vec![ro_action],
                        transaction_extensions: Vec::new(),
                    },
                    signatures: Vec::new(),
                    context_free_data: Vec::new(),
                },
                antelope_primitives::CompressionType::None,
            )?;
            let bad_expired = newaccount_by(&head, EOSIO_ACCOUNT, name("grace"), -1)?;

            // tx1 creates `dave` and stays squashed in the speculative pending block.
            speculate(follower, policy, &tx1).expect("tx1 newaccount dave");
            assert!(follower.has_speculative_block());
            assert_eq!(follower.state().undo_depth(), 1);
            assert!(follower.state().get_account(dave.as_u64())?.is_some());

            // Snapshot export MUST fail closed while a speculative pending block is open.
            assert!(
                state_digest(follower, scratch.path()).is_err(),
                "snapshot export must fail closed while speculative block is open"
            );

            // dry_run, read_only, and failed txs MUST NOT squash into pending state.
            follower
                .push_transaction_speculative(
                    policy,
                    &tx_dry,
                    None,
                    &SpeculativeTrxOptions {
                        dry_run: true,
                        ..SpeculativeTrxOptions::default()
                    },
                )
                .expect("dry_run succeeds");
            assert!(
                follower.state().get_account(frank.as_u64())?.is_none(),
                "dry_run must never squash into pending block"
            );
            follower
                .push_transaction_speculative(
                    policy,
                    &tx_ro,
                    None,
                    &SpeculativeTrxOptions {
                        read_only: true,
                        ..SpeculativeTrxOptions::default()
                    },
                )
                .expect("read_only succeeds");
            assert!(speculate(follower, policy, &bad_expired).is_err());
            assert_eq!(follower.state().undo_depth(), 1);

            // Dependent tx2 (`dave` creates `erin`) MUST succeed because `dave` is applied.
            speculate(follower, policy, &tx2).expect("dependent tx2 succeeds on pending dave");
            assert!(follower.has_speculative_block());
            assert_eq!(follower.state().undo_depth(), 1);
            assert!(follower.state().get_account(erin.as_u64())?.is_some());
            Ok(())
        };

        // 1. Apply 3 linear blocks on branch A, accepting dependent pending pairs between each.
        for slot in round..round + 3 {
            let block = branch_a.next(slot, 0)?;
            assert!(reversible(&mut busy, &block)?);
            assert!(reversible(&mut quiet, &block)?);
            assert!(!busy.has_speculative_block());
            assert_eq!(busy.state().undo_depth(), 0);
            assert_eq!(busy.id(), quiet.id());
            assert!(busy.state().get_account(dave.as_u64())?.is_none());
            assert!(busy.state().get_account(erin.as_u64())?.is_none());
            assert_eq!(
                state_digest(&busy, scratch.path())?,
                state_digest(&quiet, scratch.path())?,
                "post-block digest mismatch at #{} after speculative pending pairs",
                block.block_num()
            );

            run_dependent_pair_and_non_squashing(&mut busy, &mut policy)?;
        }

        // 1b. A forged linear block (`previous == head`, invalid signature) MUST be rejected by
        //     cheap header precheck WITHOUT aborting `busy`'s open speculative pending block.
        {
            let mut forged = branch_a.clone().next(round + 3, 0)?;
            let wrong_key = PrivateKey::from_k1_bytes([0xee; 32])?;
            forged.signed_header.producer_signature =
                wrong_key.sign_digest(&Checksum256([0x33; 32]))?;
            assert!(
                reversible(&mut busy, &forged).is_err(),
                "forged linear block must be rejected"
            );
            assert!(
                busy.has_speculative_block(),
                "forged linear block must NOT abort open speculative pending block"
            );
            assert_eq!(busy.state().undo_depth(), 1);
            assert!(busy.state().get_account(erin.as_u64())?.is_some());
        }

        // 2. Fork switch while `busy` has an active pending speculative block (`dave` + `erin`)!
        //    Branch B starts from the common ancestor with 4 blocks (longer than Branch A's 3).
        for (i, slot) in (round + 10..round + 14).enumerate() {
            let block = branch_b.next(slot, 0)?;
            let changed_busy = reversible(&mut busy, &block)?;
            let changed_quiet = reversible(&mut quiet, &block)?;
            assert_eq!(
                changed_busy, changed_quiet,
                "fork-choice mismatch at B[{i}]"
            );
            assert!(!busy.has_speculative_block());
            assert_eq!(busy.state().undo_depth(), 0);
            assert_eq!(busy.id(), quiet.id());
            assert!(busy.state().get_account(dave.as_u64())?.is_none());
            assert!(busy.state().get_account(erin.as_u64())?.is_none());
            assert_eq!(
                state_digest(&busy, scratch.path())?,
                state_digest(&quiet, scratch.path())?,
                "post-fork-block digest mismatch at B[{i}]"
            );
            // Push another dependent pair mid-fork-sequence as well.
            run_dependent_pair_and_non_squashing(&mut busy, &mut policy)?;
        }

        // 3. Abrupt crash-restart (NO `flush()`) while a dependent pending pair is open on
        //    `busy` (`has_speculative_block() == true`, `undo_depth == 1`): dropping `busy`
        //    unflushed MUST discard the in-memory pending writes, and reopening from disk MUST
        //    recover the exact canonical head and state digest of `quiet` bit-for-bit.
        assert!(busy.has_speculative_block());
        assert_eq!(busy.state().undo_depth(), 1);
        assert!(busy.state().get_account(dave.as_u64())?.is_some());
        assert!(busy.state().get_account(erin.as_u64())?.is_some());
        let expected_head = quiet.id();
        let expected_digest = state_digest(&quiet, scratch.path())?;
        drop(busy);

        let mut busy_restarted = busy_fixture.open()?;
        assert_eq!(busy_restarted.id(), expected_head);
        assert!(!busy_restarted.has_speculative_block());
        assert_eq!(busy_restarted.state().undo_depth(), 0);
        assert!(busy_restarted.state().get_account(dave.as_u64())?.is_none());
        assert!(busy_restarted.state().get_account(erin.as_u64())?.is_none());
        assert_eq!(
            state_digest(&busy_restarted, scratch.path())?,
            expected_digest,
            "crash-restarted speculative follower must match quiet follower bit-for-bit"
        );

        // 4. Also verify graceful shutdown `flush()` aborts an open speculative pending block
        //    cleanly (`undo_depth == 0`) and matches `quiet`'s state digest.
        busy_restarted.set_keep_speculative_writes(true)?;
        run_dependent_pair_and_non_squashing(&mut busy_restarted, &mut policy)?;
        assert!(busy_restarted.has_speculative_block());
        assert_eq!(busy_restarted.state().undo_depth(), 1);
        busy_restarted.flush()?;
        assert!(!busy_restarted.has_speculative_block());
        assert_eq!(busy_restarted.state().undo_depth(), 0);
        assert_eq!(
            state_digest(&busy_restarted, scratch.path())?,
            expected_digest,
            "gracefully flushed speculative follower must match quiet follower bit-for-bit"
        );
        Ok(())
    }
}

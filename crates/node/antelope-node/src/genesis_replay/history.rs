//! SHiP publication for verified genesis replay, before the normal chain writer starts.

use std::collections::VecDeque;

use antelope_primitives::{ChainSpec, Checksum256, SignedBlock};
use anyhow::{Context, Result, ensure};

use crate::{
    config::NodeStorageConfig,
    node_runtime::{NodeRuntimeConfig, open_runtime_ship_store},
    ship_server::{BlockPosition, ShipArchive, ShipBlockRecord},
    ship_store::{ShipDiskStore, ShipStorageFormat, ShipStreamMask},
    ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces},
};

use super::engine::{BlockHistory, Engine};

enum Archive {
    Disk(Box<ShipDiskStore>),
    Memory(ShipArchive),
}

pub(super) struct ReplayShipWriter {
    archive: Archive,
    pending: VecDeque<ShipBlockRecord>,
    pub emit_deltas: bool,
    emit_traces: bool,
    emit_finality: bool,
    debug: bool,
    store_raw_block: bool,
    allows_pruned_prefix: bool,
}

impl ReplayShipWriter {
    pub fn for_runtime(
        cfg: &NodeRuntimeConfig,
        storage: &NodeStorageConfig,
    ) -> Result<Option<Self>> {
        let mut store_raw_block = true;
        let archive = if let Some(dir) = &cfg.ship_dir {
            let store = open_runtime_ship_store(cfg, storage, dir, None)?;
            store_raw_block = store.format() != ShipStorageFormat::Spring;
            Archive::Disk(Box::new(store))
        } else if cfg.ship_listen.is_some() {
            Archive::Memory(ShipArchive::new(
                cfg.chain_id,
                crate::node_runtime::ship_memory_capacity(cfg.ship_retain_blocks),
                storage.ship_trace_history,
                storage.ship_chain_state_history,
                cfg.finality_data_history,
            ))
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
            archive,
            pending: VecDeque::new(),
            emit_deltas: storage.ship_chain_state_history,
            emit_traces: storage.ship_trace_history,
            emit_finality: cfg.finality_data_history,
            debug: storage.ship_trace_history_debug_mode,
            store_raw_block,
            allows_pruned_prefix: cfg.ship_retain_blocks > 0
                || storage.ship_max_retained_files.is_some(),
        }))
    }

    pub fn for_backfill(store: ShipDiskStore, streams: ShipStreamMask, debug: bool) -> Self {
        Self {
            archive: Archive::Disk(Box::new(store)),
            pending: VecDeque::new(),
            emit_deltas: streams.deltas,
            emit_traces: streams.traces,
            emit_finality: streams.finality_data,
            debug,
            store_raw_block: streams.raw_block,
            allows_pruned_prefix: false,
        }
    }

    pub fn hybrid_cutoff(&self) -> Option<u32> {
        match &self.archive {
            Archive::Disk(store) => store.hybrid_cutoff().map(|cutoff| cutoff.cutoff_block),
            Archive::Memory(_) => None,
        }
    }

    pub fn write_genesis(&mut self, engine: &Engine, raw: &[u8], id: Checksum256) -> Result<()> {
        self.pending.push_back(ShipBlockRecord {
            block_num: 1,
            block_id: id,
            prev_block_id: Some(Checksum256::default()),
            raw_block: self.store_raw_block.then(|| raw.to_vec()),
            // Synthetic block #1 seeds the database and executes no transactions.
            traces: self.emit_traces.then(|| vec![0]),
            deltas: self
                .emit_deltas
                .then(|| engine.genesis_deltas())
                .transpose()?,
            finality_data: None,
        });
        self.flush_through(BlockPosition {
            block_num: 1,
            block_id: id,
        })
    }

    pub fn stage(
        &mut self,
        spec: &ChainSpec,
        raw: &[u8],
        block: &SignedBlock,
        id: Checksum256,
        effects: BlockHistory,
    ) -> Result<()> {
        let header = &block.signed_header.header;
        let traces = if self.emit_traces {
            Some(pack_block_ship_traces(
                &ShipBlockTraceInputs {
                    block,
                    block_time_us: spec.timing.slot_to_timestamp_us(header.timestamp)?,
                    prev_block_id: &header.previous,
                    no_dup_deferred_id_active: effects.traces.no_dup_deferred_id_active,
                    onblock: effects.traces.onblock_trace.as_ref(),
                    onblock_extras: effects.traces.onblock_trace_extras.as_ref(),
                    traces: &effects.traces.transaction_traces,
                    extras: Some(&effects.traces.ship_trace_extras),
                    deltas: effects.deltas.as_ref(),
                },
                self.debug,
            )?)
        } else {
            None
        };
        let finality_data = match (self.emit_finality, effects.finality_data) {
            (true, Some(data)) => Some(data.to_ship_finality_data_bytes()?),
            _ => None,
        };
        self.pending.push_back(ShipBlockRecord {
            block_num: block.block_num(),
            block_id: id,
            prev_block_id: Some(header.previous),
            raw_block: self.store_raw_block.then(|| raw.to_vec()),
            traces,
            deltas: effects
                .deltas
                .map(|deltas| deltas.to_ship_bytes())
                .transpose()?,
            finality_data,
        });
        Ok(())
    }

    pub fn flush_through(&mut self, lib: BlockPosition) -> Result<()> {
        while self
            .pending
            .front()
            .is_some_and(|record| record.block_num <= lib.block_num)
        {
            let record = self.pending.pop_front().expect("front checked above");
            let head = BlockPosition {
                block_num: record.block_num,
                block_id: record.block_id,
            };
            match &mut self.archive {
                Archive::Disk(store) => {
                    if let Some(last) = store.last_block_num()
                        && head.block_num <= last
                    {
                        // Replay retries may see a durable prefix plus an ordinary runtime suffix.
                        // Verify overlap without replacing complete records or read-only history.
                        if self.allows_pruned_prefix && head.block_num < store.begin_block() {
                            continue;
                        }
                        let id = store.get_block_id(head.block_num)?;
                        // Spring has no raw-block catalog. With only finality enabled,
                        // legacy blocks precede the first catalog entry and have no ID.
                        // Still verify every block that should have a finality payload.
                        if id.is_none()
                            && store.format() == ShipStorageFormat::Spring
                            && !self.emit_traces
                            && !self.emit_deltas
                            && self.emit_finality
                            && record.finality_data.is_none()
                            && head.block_num < store.begin_block()
                        {
                            continue;
                        }
                        ensure!(
                            id == Some(head.block_id),
                            "existing SHiP history is missing block #{} or disagrees with genesis replay",
                            head.block_num
                        );
                        if store.holds_record(&record)? {
                            continue;
                        }
                        // If a crash left only some streams at the tip, the normal append path
                        // can regenerate that block. Preserve any later records.
                        ensure!(
                            head.block_num == last
                                && store
                                    .hybrid_cutoff()
                                    .is_none_or(|cutoff| head.block_num > cutoff.cutoff_block),
                            "existing SHiP history has missing streams at block #{}",
                            head.block_num
                        );
                    }
                    store
                        .replace_or_append_with_lib(&record, lib)
                        .with_context(|| {
                            format!("writing genesis SHiP block #{}", head.block_num)
                        })?;
                }
                Archive::Memory(archive) => archive.try_record_block(record, head, lib)?,
            }
        }
        Ok(())
    }

    /// Sync the finalized prefix and drop the disk writer before runtime reopens the same store.
    pub fn finish(self, lib: u32) -> Result<Option<ShipArchive>> {
        if let Some(cutoff) = self.hybrid_cutoff() {
            ensure!(
                cutoff <= lib,
                "Hybrid SHiP cutoff #{cutoff} exceeds genesis replay LIB #{lib}"
            );
        }
        match self.archive {
            Archive::Disk(mut store) => {
                store.flush_irreversible(lib)?;
                store.sync_all()?;
                Ok(None)
            }
            Archive::Memory(archive) => Ok(Some(archive)),
        }
    }
}

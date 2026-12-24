//! Drive the DPoS phase on the same command channel and provider as its Savanna successor.

use super::legacy_follower::{
    BranchSwitch, JoinedBlock, LegacyFollower, LegacyShipConfig, LegacyShipRecorder,
};
use super::*;

pub(super) struct LegacyWriter<B: FinalizedBackend> {
    follower: LegacyFollower<B>,
    provider: Arc<RuntimeBlockProvider>,
    info: PublishedChainInfo,
    timing: TimingSpec,
    telemetry: Arc<TelemetryHub>,
    snapshot_dir: PathBuf,
    snapshot_interval: Option<u64>,
    applied_since_boot: u64,
    prepared_ship: PreparedShip,
    blocks_hybrid_cutoff: Option<u32>,
    spec: ChainSpec,
    /// Transactions accepted on the head and not yet seen in a block: what the Savanna
    /// writer keeps in its pool, with the same bounds.
    mempool: PendingTrxPool,
    /// `mempool.eviction_epoch()` when the current speculative pending block was last synced.
    pending_block_eviction_epoch: u64,
    /// Zero-progress rebuild backoff key `(head_block_num, eviction_epoch, pool_len)`.
    pending_block_rebuild_backoff: Option<(u32, u64, usize)>,
    /// Incremental FIFO continuation cursor for multi-pass speculative pending-block rebuilds.
    pending_block_rebuild_cursor: Option<PendingRebuildCursor>,
    /// Set after a canonical block is applied with surviving pending transactions in speculative
    /// read mode so the writer runs one bounded rebuild pass once idle.
    speculative_rebuild_pending: bool,
    /// Test-only override for [`SpeculativeTrxHost::rebuild_pass_budget`].
    #[cfg(test)]
    rebuild_pass_budget_override: Option<Duration>,
    /// Number of queued/stashed priority writer commands (blocks, votes, snapshots, shutdown)
    /// waiting on the writer channel so speculative rebuilds yield promptly.
    pending_priority_commands: Arc<AtomicUsize>,
    /// Local policy and limits of speculative execution (never read by block application).
    trx_policy: antelope_chain::SpeculativeTrxPolicy,
    /// Spring-compatible `send_transaction2` (`retry_trx = true`) tracker.
    trx_retry: crate::trx_retry::TrxRetryDb,
    /// Optional P2P gossip hub for re-broadcasting unseen retry transactions.
    gossip: Option<GossipHub>,
    /// Wall clock behind retry expiration checks and LIB-stall expiry sweeps.
    clock: WallClock,
    /// Per-call ABI decode deadline for formatting block-applied retry responses.
    abi_serializer_max_time_ms: u64,
    critical_failure: Option<Arc<CriticalFailureSlot>>,
    /// Set by a node-local fault in a speculative transaction: the loop stops.
    fatal: Option<String>,
}

// A restart can return to the last legacy checkpoint after the previous run had already
// handed off to Savanna. The archive's tail then holds the Savanna writer's records (and
// its chain-state baseline), which the legacy recorder must leave alone.
fn reached_savanna(log: &BlockLog, forks: &ForkDbStore) -> Result<bool> {
    let not_legacy = |raw: &[u8]| -> Result<bool> {
        let block = SignedBlock::from_fc_bytes_exact(raw, "legacy restart block")?;
        Ok(!block.signed_header.header.is_legacy_block())
    };
    if let Some(last) = log.last_block_num()
        && let Some(raw) = log.get_raw_block_by_num(last)?
        && not_legacy(&raw)?
    {
        return Ok(true);
    }
    for entry in forks.entries() {
        if not_legacy(&entry.raw_signed_block)? {
            return Ok(true);
        }
    }
    Ok(false)
}

// `resume_from` is the committed checkpoint and the block log of a resumed boot, or `None`
// when the archive must be left as it is.
fn build_legacy_ship_recorder(
    config: &NodeRuntimeConfig,
    storage: &NodeStorageConfig,
    prepared_ship: &PreparedShip,
    ship_table_registry: Arc<antelope_chain::ShipTableRegistry>,
    origin: StateOrigin,
    resume_from: Option<(u32, &BlockLog)>,
) -> Result<Option<LegacyShipRecorder>> {
    let Some((archive, _)) = prepared_ship.archive.as_ref() else {
        return Ok(None);
    };
    let has_existing_ship = archive
        .disk_stats()
        .is_some_and(|st| st.total_block_count > 0);
    if origin != StateOrigin::Genesis && !has_existing_ship {
        return Ok(None);
    }
    let ship_cfg = LegacyShipConfig {
        emit_traces: storage.ship_trace_history,
        emit_deltas: storage.ship_chain_state_history,
        trace_debug_mode: storage.ship_trace_history_debug_mode,
        store_raw_block: prepared_ship.ship_store_raw_block,
        hybrid_cutoff: prepared_ship.ship_hybrid_cutoff,
        allows_pruned_prefix: config.ship_retain_blocks > 0
            || storage.ship_max_retained_files.is_some(),
    };
    if origin == StateOrigin::Resumed
        && let Some((committed, log)) = resume_from
    {
        return LegacyShipRecorder::resume(
            archive.clone(),
            ship_cfg,
            config.spec.clone(),
            ship_table_registry,
            committed,
            log,
        )
        .map(Some);
    }
    Ok(Some(LegacyShipRecorder::new(
        archive.clone(),
        ship_cfg,
        config.spec.clone(),
        ship_table_registry,
    )))
}

pub(super) fn verify_or_append_block_log(
    log: &mut BlockLog,
    entry: &ForkDbEntry,
    sync: bool,
) -> Result<()> {
    if log
        .last_block_num()
        .is_some_and(|last| entry.block_num <= last)
    {
        if let Some(stored) = log.get_raw_block_by_num(entry.block_num)? {
            ensure!(
                stored == entry.raw_signed_block,
                "existing block log disagrees with legacy replay at #{}",
                entry.block_num
            );
        } else {
            let stored_id = log.get_block_id_by_num(entry.block_num)?;
            ensure!(
                stored_id == Some(entry.block_id),
                "existing block log disagrees with legacy replay at #{}",
                entry.block_num
            );
        }
        return Ok(());
    }
    log.append_raw_with_sync(
        entry.block_num,
        entry.block_id,
        &entry.raw_signed_block,
        sync,
    )?;
    Ok(())
}

impl<B: FinalizedBackend> LegacyWriter<B> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        config: &NodeRuntimeConfig,
        storage: &NodeStorageConfig,
        feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
        ship_table_registry: Arc<antelope_chain::ShipTableRegistry>,
        native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
        action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
        code_binding: antelope_chain::CodeCacheBinding,
        state: ChainState<B>,
        cache_dir: Option<PathBuf>,
        mut log: BlockLog,
        forks: ForkDbStore,
        base: BlockLogBase,
        genesis_raw_block: Option<Vec<u8>>,
        replay_archive: Option<&crate::genesis_replay::archive::GenesisReplayArchive>,
        prepared_ship: PreparedShip,
        blocks_hybrid_cutoff: Option<u32>,
        snapshot_dir: PathBuf,
        telemetry: Arc<TelemetryHub>,
        light_cache_blocks: usize,
    ) -> Result<(Self, WriterStartupState)> {
        if base.origin == StateOrigin::Genesis {
            let raw_genesis = genesis_raw_block
                .as_deref()
                .context("missing legacy genesis block #1 bytes")?;
            if log.last_block_num().is_none() {
                log.append_raw_with_sync(base.block_num, base.block_id, raw_genesis, true)?;
            } else if let Some(stored) = log.get_raw_block_by_num(base.block_num)? {
                ensure!(
                    stored == raw_genesis,
                    "existing block log block #{} disagrees with legacy genesis",
                    base.block_num
                );
            }
        }
        // Below the checkpoint we have no predecessor signing context. Even a
        // perfectly linked fork_db index cannot authenticate the missing payloads.
        if let Some(last) = log.last_block_num() {
            ensure!(
                last >= base.block_num,
                "block log ends at #{last}, behind legacy checkpoint #{}; restore the matching log or move it aside",
                base.block_num
            );
            let first = log.first_block_num().context("missing block log start")?;
            ensure!(
                first <= base.block_num.saturating_add(1),
                "block log starts at #{first}, leaving a gap after legacy checkpoint #{}",
                base.block_num
            );
        }
        if let Some(id) = log.get_block_id_by_num(base.block_num)? {
            ensure!(
                id == base.block_id,
                "block log and legacy checkpoint disagree at #{}",
                base.block_num
            );
        }
        let resume_from = (!reached_savanna(&log, &forks)?).then_some((base.block_num, &log));
        let ship_recorder = build_legacy_ship_recorder(
            config,
            storage,
            &prepared_ship,
            Arc::clone(&ship_table_registry),
            base.origin,
            resume_from,
        )?;
        if base.origin != StateOrigin::Resumed
            && let Some((archive, _)) = &prepared_ship.archive
        {
            let base_pos = BlockPosition {
                block_num: base.block_num,
                block_id: base.block_id,
            };
            archive.set_initial_head(base_pos, base_pos);
        }
        if base.origin == StateOrigin::Genesis
            && let Some(recorder) = &ship_recorder
        {
            let raw_genesis = genesis_raw_block
                .as_deref()
                .context("missing legacy genesis block #1 bytes for SHiP")?;
            recorder.write_genesis(&state, raw_genesis, base.block_id)?;
        }
        let mut follower = LegacyFollower::open_with_ship_and_features(
            state,
            config.spec.clone(),
            feature_registry,
            ship_table_registry,
            native_action_registry,
            action_admission_registry,
            code_binding,
            config.engine,
            cache_dir,
            forks,
            ship_recorder,
            Some(&mut log),
            &mut |log, entry, sync| {
                let Some(log) = log else {
                    return Ok(());
                };
                verify_or_append_block_log(log, entry, sync)
            },
        )?;
        if matches!(
            config.engine,
            ExecutionTier::Cranelift | ExecutionTier::Tiered
        ) && let Err(reason) = follower.check_oop_compiler()
        {
            tracing::warn!(
                reason = %reason,
                "Cranelift compiler startup self-check failed; contracts will run on Winch until antelope-cranelift-compiler matches this node"
            );
        }
        if let Some(archive) = replay_archive
            && !follower.ready()
        {
            let head_num = follower.head().block_num();
            let last = archive.last_block_num();
            let overlap = head_num.min(last);
            if overlap >= 1 {
                let archive_raw = archive.read_raw(overlap)?;
                if let Some(stored_raw) = log.get_raw_block_by_num(overlap)? {
                    ensure!(
                        stored_raw == archive_raw,
                        "archive disagrees with the node's verified history at #{overlap}"
                    );
                } else if overlap == head_num {
                    let archive_id =
                        SignedBlock::from_fc_bytes_exact(&archive_raw, "Spring archive block")?
                            .block_id()?;
                    ensure!(
                        archive_id == follower.id(),
                        "archive disagrees with the node's verified history at #{overlap}"
                    );
                }
            }
            let start_height = head_num.saturating_add(1);
            if start_height <= last {
                let started = Instant::now();
                let mut applied = 0u32;
                for height in start_height..=last {
                    if follower.ready() {
                        break;
                    }
                    let raw = archive.read_raw(height)?;
                    let block = SignedBlock::from_fc_bytes_exact(&raw, "Spring archive block")?;
                    ensure!(
                        block.block_num() == height
                            && block.signed_header.header.previous == follower.id(),
                        "Spring archive block #{height} does not extend verified head"
                    );
                    follower
                        .push_archive_block(&block, &raw, &mut |entry, sync| {
                            verify_or_append_block_log(&mut log, entry, sync)
                        })
                        .with_context(|| format!("replaying Spring archive block #{height}"))?;
                    applied += 1;
                    if height.is_multiple_of(1000) {
                        tracing::info!(height, last, "replaying Spring archive");
                    }
                }
                follower.flush_archive_batch(&mut |entry, sync| {
                    verify_or_append_block_log(&mut log, entry, sync)
                })?;
                // Archive replay has no pool to settle: do not retain the last block's ids.
                follower.clear_joined_blocks();
                if applied > 0 {
                    let elapsed = started.elapsed();
                    let bps = f64::from(applied) / elapsed.as_secs_f64().max(1e-6);
                    tracing::info!(
                        replayed_blocks = applied,
                        head = follower.head().block_num(),
                        lib = follower.lib().0,
                        elapsed_ms = elapsed.as_millis() as u64,
                        blocks_per_sec = format_args!("{bps:.1}"),
                        "finished legacy Spring archive replay batch"
                    );
                }
            }
        }
        Self::from_follower(
            config,
            follower,
            log,
            base,
            prepared_ship,
            blocks_hybrid_cutoff,
            snapshot_dir,
            telemetry,
            light_cache_blocks,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_follower(
        config: &NodeRuntimeConfig,
        mut follower: LegacyFollower<B>,
        log: BlockLog,
        base: BlockLogBase,
        prepared_ship: PreparedShip,
        blocks_hybrid_cutoff: Option<u32>,
        snapshot_dir: PathBuf,
        telemetry: Arc<TelemetryHub>,
        light_cache_blocks: usize,
    ) -> Result<(Self, WriterStartupState)> {
        let (lib_block_num, lib_block_id) = follower.lib();
        let initial_head = HeadState {
            block_num: follower.head().block_num(),
            block_id: follower.id(),
            slot: follower.head().timestamp,
            last_irreversible_block_num: lib_block_num,
        };
        let head = ChainHeadInfo {
            head_block_id: initial_head.block_id,
            head_block_num: initial_head.block_num,
            lib_block_num,
            lib_block_id,
        };
        let boot_mode = match base.origin {
            StateOrigin::Resumed => BootMode::Resumed {
                backend: config.backend.as_str(),
                checkpoint_block_num: base.block_num,
                replayed_fork_db_blocks: (initial_head.block_num - base.block_num) as usize,
            },
            StateOrigin::Snapshot => BootMode::Snapshot {
                block_num: base.block_num,
            },
            StateOrigin::Genesis => BootMode::Genesis {
                block_num: base.block_num,
            },
        };
        let provider = Arc::new(RuntimeBlockProvider::new_with_light_cache_capacity(
            config.chain_id,
            log,
            head,
            None,
            light_cache_blocks,
        ));
        provider.set_block_log_base(base.block_num);
        if let Some((archive, _)) = &prepared_ship.archive {
            let head_pos = BlockPosition {
                block_num: initial_head.block_num,
                block_id: initial_head.block_id,
            };
            let lib_pos = BlockPosition {
                block_num: lib_block_num,
                block_id: lib_block_id,
            };
            if base.origin != StateOrigin::Resumed
                || archive.status_v1().base.head.block_num < initial_head.block_num
            {
                archive.set_initial_head(head_pos, lib_pos);
            }
            let reader = Arc::clone(&provider);
            archive.set_block_lookup(Some(Arc::new(move |height| {
                reader.get_raw_block_by_num(height)
            })));
        }
        follower.set_gate(Arc::clone(&provider.block_gate));
        let info = Arc::new(RwLock::new(None));
        let startup = WriterStartupState {
            provider: Arc::clone(&provider),
            ship_archive: prepared_ship
                .archive
                .as_ref()
                .map(|(archive, _)| archive.clone()),
            initial_head,
            boot_mode,
            active_chain_id: config.chain_id,
            latest_header_state: Default::default(),
            published_chain_info: Arc::clone(&info),
            execution_stack_bytes: crate::exec_stack::current_execution_stack_bytes(),
            finalizer_worker: None,
        };
        let writer = Self {
            follower,
            provider,
            info,
            timing: config.spec.timing,
            telemetry,
            snapshot_dir,
            snapshot_interval: config.snapshot_interval_blocks.filter(|&n| n > 0),
            applied_since_boot: 0,
            prepared_ship,
            blocks_hybrid_cutoff,
            spec: config.spec.clone(),
            mempool: PendingTrxPool::default(),
            pending_block_eviction_epoch: 0,
            pending_block_rebuild_backoff: None,
            pending_block_rebuild_cursor: None,
            speculative_rebuild_pending: false,
            #[cfg(test)]
            rebuild_pass_budget_override: None,
            pending_priority_commands: Arc::new(AtomicUsize::new(0)),
            trx_policy: antelope_chain::SpeculativeTrxPolicy::default(),
            trx_retry: crate::trx_retry::TrxRetryDb::disabled(),
            gossip: None,
            clock: crate::producer::system_wall_clock(),
            abi_serializer_max_time_ms: crate::http_api::DEFAULT_ABI_SERIALIZER_MAX_TIME_MS,
            critical_failure: None,
            fatal: None,
        };
        writer.publish(None)?;
        writer.telemetry.record_initial_head(
            initial_head.block_num,
            initial_head.block_id,
            lib_block_num,
            initial_head.slot,
            writer.follower.head().producer.to_string(),
            0,
            initial_head.block_num - lib_block_num,
            writer.follower.state().live_overlay_bytes(),
            writer.follower.len(),
        );
        tracing::info!(
            head = initial_head.block_num,
            lib = lib_block_num,
            "legacy DPoS follower ready"
        );
        Ok((writer, startup))
    }

    /// Applies the node's transaction settings, the ones the Savanna writer applies to its
    /// controller and pool: the pool bounds, the transaction time limits, contract console
    /// capture (speculative only — block replay stays unaffected), the filter lists, the
    /// resource greylist and subjective billing.
    pub(super) fn configure_transactions(
        &mut self,
        producer_cfg: &ProducerNodeConfig,
        contracts_console: bool,
        critical_failure: Arc<CriticalFailureSlot>,
        pending_priority_commands: Arc<AtomicUsize>,
    ) -> Result<()> {
        self.critical_failure = Some(critical_failure);
        self.pending_priority_commands = pending_priority_commands;
        self.mempool = PendingTrxPool::new(
            producer_cfg.max_mempool_trxs,
            producer_cfg.max_mempool_bytes,
        );
        self.pending_block_eviction_epoch = self.mempool.eviction_epoch();
        self.pending_block_rebuild_backoff = None;
        self.pending_block_rebuild_cursor = None;
        self.speculative_rebuild_pending = false;
        self.follower.set_keep_speculative_writes(
            producer_cfg.http_read_mode == HttpReadMode::Speculative,
        )?;
        let read_only_trx = crate::trx_time_limits::ResolvedReadOnlyTrx {
            threads: producer_cfg.read_only_trx.threads.unwrap_or(0),
            write_window_time_us: producer_cfg.read_only_trx.write_window_time_us,
            read_window_time_us: producer_cfg.read_only_trx.read_window_time_us,
        };
        crate::trx_time_limits::apply_startup_trx_time_limits(
            &mut self.trx_policy,
            producer_cfg.runtime_options.max_transaction_time,
            &read_only_trx,
        );
        self.trx_policy.set_contracts_console(contracts_console);
        self.trx_policy
            .set_filter_lists(producer_cfg.filter_lists.clone())
            .map_err(|e| anyhow!("failed applying startup filter lists: {e}"))?;
        self.trx_policy
            .set_resource_greylist(producer_cfg.resource_greylist.clone())
            .map_err(|e| anyhow!("failed applying startup resource greylist: {e}"))?;
        self.trx_policy
            .set_subjective_billing_config(producer_cfg.subjective_billing.clone())
            .map_err(|e| anyhow!("failed applying startup subjective billing config: {e}"))?;
        Ok(())
    }

    /// Configures transaction retry tracking (`send_transaction2` `retry_trx = true`) on the
    /// legacy writer. Kept separate from [`Self::configure_transactions`] so existing unit test
    /// callers remain unchanged; [`Self::take_trx_retry`] hands the tracker over intact across
    /// the legacy-to-Savanna switch.
    pub(super) fn configure_trx_retry(
        &mut self,
        trx_retry: crate::trx_retry::TrxRetryDb,
        gossip: GossipHub,
        clock: WallClock,
        abi_serializer_max_time_ms: u64,
    ) {
        self.trx_retry = trx_retry;
        self.gossip = Some(gossip);
        self.clock = clock;
        self.abi_serializer_max_time_ms = abi_serializer_max_time_ms;
    }

    /// Transfers ownership of the [`crate::trx_retry::TrxRetryDb`] to the Savanna writer upon
    /// activation handoff so tracked retry transactions survive the consensus switch.
    pub(super) fn take_trx_retry(&mut self) -> crate::trx_retry::TrxRetryDb {
        std::mem::replace(
            &mut self.trx_retry,
            crate::trx_retry::TrxRetryDb::disabled(),
        )
    }

    /// Marks the transactions of a block that joined the selected branch as included: they
    /// leave the pool, stay known as duplicates, and their pending subjective bills are
    /// settled, as the Savanna writer does for each block it applies. The ids are the ones
    /// the block execution produced, so no transaction is unpacked again here.
    fn settle_included(&mut self, joined: &JoinedBlock) {
        self.mempool.mark_included(&joined.included_trx_ids);
        let block_time_us = self.timing.slot_to_timestamp_us(joined.slot).unwrap_or(0);
        self.trx_policy.on_block_committed(
            &joined.included_trx_ids,
            joined.block_num,
            block_time_us,
        );
    }

    /// Pool upkeep after the selected head changed (`switch` is what selecting it dropped
    /// when it did not extend the head): the transactions of the blocks dropped go back to
    /// the pool, and each block that joined the selected branch is settled in order from
    /// the ids its execution traces carry.
    fn settle_pending_trxs(&mut self, switch: Option<BranchSwitch>) {
        let now = Instant::now();
        if let Some(switch) = switch {
            let now_sec = SpeculativeTrxHost::pool_now_sec(self);
            if let Some(min_dropped_block_num) = switch.dropped.iter().map(|e| e.block_num).min() {
                self.trx_retry.on_rollback_to(min_dropped_block_num, now);
            }
            for entry in &switch.dropped {
                self.mempool
                    .reinsert_from_popped_block(&entry.raw_signed_block, now_sec);
            }
        }
        let joined_blocks = self.follower.take_joined_blocks();
        for joined in joined_blocks {
            self.settle_included(&joined);
            if !self.trx_retry.is_empty() {
                let timing = self.timing;
                let abi_max_ms = Some(self.abi_serializer_max_time_ms);
                let state = self.follower.state();
                self.trx_retry.on_applied_block_transactions(
                    joined.block_num,
                    &joined.transaction_traces,
                    now,
                    |trace| {
                        crate::http_api::format_transaction_response_with_abi_lookup(
                            trace,
                            &timing,
                            abi_max_ms,
                            |account| antelope_chain::get_abi_bytes(state, account).ok().flatten(),
                        )
                    },
                );
                let rebroadcasts = self.trx_retry.on_accepted_block(joined.block_num, now);
                if let Some(gossip) = &self.gossip {
                    for raw in rebroadcasts {
                        gossip.broadcast_packed_transaction(raw);
                    }
                }
            }
        }
        if !self.trx_retry.is_empty() {
            let (lib_num, _) = self.follower.lib();
            let lib_ts_sec = (self
                .timing
                .slot_to_timestamp_us(self.follower.lib_slot())
                .unwrap_or(0)
                / 1_000_000) as u32;
            self.trx_retry.on_irreversible_block(lib_num, lib_ts_sec);
            let wall_now_sec = (u64::try_from((self.clock)()).unwrap_or(0) / 1_000_000) as u32;
            self.trx_retry.sweep_wall_clock_expired(wall_now_sec, now);
        }
    }

    fn head(&self) -> HeadState {
        HeadState {
            block_num: self.follower.head().block_num(),
            block_id: self.follower.id(),
            slot: self.follower.head().timestamp,
            last_irreversible_block_num: self.follower.lib().0,
        }
    }

    // Append and sync precede the durable state commit. The in-memory block cache is
    // only updated after both succeeded, and under one lock across a branch switch.
    fn publish(&self, linear: Option<Vec<u8>>) -> Result<()> {
        let header = self.follower.head();
        let (lib_block_num, lib_block_id) = self.follower.lib();
        let head = ChainHeadInfo {
            head_block_num: header.block_num(),
            head_block_id: self.follower.id(),
            lib_block_num,
            lib_block_id,
        };
        if let Some(raw) = linear {
            self.provider.record_applied_block(
                head,
                raw.into(),
                self.follower.canonical(head.head_block_num),
            );
        } else {
            self.provider
                .replace_reversible_branch(head, |height, _| self.follower.canonical(height));
        }
        self.provider.publish_committed_lib(lib_block_num);
        self.telemetry.record_committed_lib(lib_block_num);
        self.provider.finalized_tip.send_if_modified(|old| {
            let changed = *old != lib_block_num;
            *old = lib_block_num;
            changed
        });
        let db = self.follower.state();
        let limits = db
            .get_resource_limits_state()?
            .context("missing legacy resource limits")?;
        let cfg = db
            .get_global_property()?
            .context("missing legacy global property")?
            .configuration;
        let info = ChainInfoSnapshot {
            chain_id: self.provider.chain_id,
            head_block_num: head.head_block_num,
            head_block_id: head.head_block_id,
            head_block_slot: header.timestamp,
            head_block_time_us: self.timing.slot_to_timestamp_us(header.timestamp)?,
            head_block_producer: header.producer,
            last_irreversible_block_num: lib_block_num,
            last_irreversible_block_id: lib_block_id,
            last_irreversible_block_time_us: db
                .get_finalized_checkpoint_v2()?
                .map(|c| c.block_time_us),
            fork_db_head_block_num: head.head_block_num,
            fork_db_head_block_id: head.head_block_id,
            earliest_available_block_num: self.provider.earliest_available_block_num(),
            virtual_block_cpu_limit: limits.virtual_cpu_limit,
            virtual_block_net_limit: limits.virtual_net_limit,
            block_cpu_limit: u64::from(cfg.max_block_cpu_usage),
            block_net_limit: cfg.max_block_net_usage,
            total_cpu_weight: limits.total_cpu_weight,
            total_net_weight: limits.total_net_weight,
        };
        *self
            .info
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(info));
        self.provider.record_cache_bytes(&self.telemetry);
        Ok(())
    }

    fn export(&mut self, output: Option<PathBuf>) -> Result<(SnapshotExportSummary, i64)> {
        ensure!(
            self.follower.head().is_legacy_block(),
            "cannot export a transition header without a restorable consensus checkpoint"
        );
        self.follower.abort_pending_speculative_block()?;
        let head = self.head();
        let path = output.unwrap_or_else(|| {
            self.snapshot_dir.join(format!(
                "snapshot-h{}-{}.bin",
                head.block_num,
                &head.block_id.to_string()[..12]
            ))
        });
        let (uncompressed_sha256, total_rows) =
            crate::shadow::export_staged_snapshot_v8_atomic(self.follower.state(), &path)?;
        self.telemetry.record_snapshot_export(
            head.block_num,
            &path.display().to_string(),
            total_rows,
        );
        Ok((
            SnapshotExportSummary {
                block_num: head.block_num,
                block_id: head.block_id,
                path,
                uncompressed_sha256,
                total_rows,
            },
            self.timing.slot_to_timestamp_us(head.slot)?,
        ))
    }

    fn apply(
        &mut self,
        raw: Vec<u8>,
        parsed: Option<SignedBlock>,
    ) -> Result<WriterBlockApplyResult> {
        let start = Instant::now();
        let block = match parsed {
            Some(block) => block,
            None => SignedBlock::from_fc_bytes_exact(&raw, "legacy signed block")?,
        };
        let id = block.block_id()?;
        let known = self.follower.known(&id);
        let linear = block.signed_header.header.previous == self.follower.id();
        let provider = &self.provider;
        // Selection can prune losing entries before publish(). Keep the old read
        // view complete until the swap, even while fork_db is being persisted.
        let _pins = (!known && !linear).then(|| provider.pin_reversible_branch());
        let switch = (!known && !linear).then(|| {
            self.follower
                .branch_switch(block.signed_header.header.previous)
        });
        let telemetry = &self.telemetry;
        let changed = !known
            && self.follower.push(&block, &raw, &mut |entry, sync| {
                if provider.block_log_last_num() >= entry.block_num {
                    if let Some(stored) = provider.get_raw_block_by_num(entry.block_num) {
                        ensure!(
                            stored == entry.raw_signed_block,
                            "existing block log disagrees with legacy replay at #{}",
                            entry.block_num
                        );
                    } else {
                        let stored = provider.block_id_for_num(entry.block_num);
                        ensure!(
                            stored == Some(entry.block_id),
                            "existing block log disagrees with legacy replay at #{}",
                            entry.block_num
                        );
                    }
                } else {
                    provider.append_finalized_to_log_with_sync(
                        entry.block_num,
                        entry.block_id,
                        &entry.raw_signed_block,
                        sync,
                    )?;
                }
                provider.retire_logged(entry.block_num, entry.block_id, telemetry);
                Ok(())
            })?;
        let head = self.head();
        let outcome = BlockApplyOutcome {
            block_num: head.block_num,
            block_id: head.block_id,
            slot: head.slot,
            action_mroot: self.follower.head().action_mroot,
            finality_mroot_claim: None,
            last_irreversible_block_num: head.last_irreversible_block_num,
            transactions_applied: if changed {
                block.transactions.len() as u32
            } else {
                0
            },
            actions_executed: if changed {
                self.follower.actions_executed()
            } else {
                0
            },
            reversible_depth: head.block_num - head.last_irreversible_block_num,
        };
        if changed {
            self.settle_pending_trxs(switch);
            let raw_bytes = raw.len();
            self.publish(linear.then_some(raw))
                .map_err(PublicationFailure)?;
            let spill = self.follower.state().spillover_stats();
            self.telemetry.record_block(BlockTelemetryInput {
                block_num: head.block_num,
                block_id: head.block_id,
                slot: head.slot,
                producer: self.follower.head().producer.to_string(),
                lib_num: head.last_irreversible_block_num,
                transactions: outcome.transactions_applied,
                actions: outcome.actions_executed,
                reversible_depth: outcome.reversible_depth,
                raw_bytes,
                qc_verified: false,
                strong_qc: false,
                finalizer_policy_gen: 0,
                profile: BlockExecutionProfile {
                    total_us: start.elapsed().as_micros() as u64,
                    ..Default::default()
                },
                wasm_cache: self.follower.wasm_cache_stats(),
                live_overlay_bytes: spill.live_overlay_bytes,
                peak_live_overlay_bytes: spill.peak_live_overlay_bytes,
                spilled_blocks: spill.blocks_spilled_to_wal,
                fork_db_entries: self.follower.len(),
                mempool_len: self.mempool.len(),
                mempool_bytes: self.mempool.total_bytes(),
                produced_locally: false,
                action_samples: Vec::new(),
            });
            self.applied_since_boot += 1;
            if self
                .snapshot_interval
                .is_some_and(|n| self.applied_since_boot.is_multiple_of(n))
                && let Err(error) = self.export(None)
            {
                tracing::warn!(%error, "legacy periodic snapshot export failed");
            }
        }
        if !known && (!linear || !changed) {
            self.provider.block_gate.record_accepted(id);
        }
        Ok(WriterBlockApplyResult {
            outcome,
            applied_block_id: id,
            newly_applied: !known,
            emitted_votes: Vec::new(),
        })
    }

    pub(super) fn ready(&self) -> bool {
        self.follower.ready()
    }

    #[cfg(test)]
    pub(super) fn rebuild_pass_budget_override(&self) -> Option<Duration> {
        self.rebuild_pass_budget_override
    }

    /// Hands over to the Savanna writer. The transaction pool and the subjective billing
    /// ledger go with the state: a transaction accepted before the switch stays a known
    /// duplicate after it, and its accounts keep what they were billed.
    #[allow(clippy::type_complexity)]
    pub(super) fn handoff(
        self,
        tier: ExecutionTier,
    ) -> Result<(
        SavannaChainController<B>,
        ForkDbStore,
        PreparedShip,
        (PendingTrxPool, antelope_chain::SubjectiveBillingEngine),
    )> {
        let (controller, forks) = self.follower.into_savanna(tier)?;
        Ok((
            controller,
            forks,
            self.prepared_ship,
            (self.mempool, self.trx_policy.into_subjective_billing()),
        ))
    }

    fn verify_hybrid_cutoffs(&mut self) -> Result<()> {
        self.provider.sync_block_log()?;
        self.follower.flush()?;
        let committed_lib = self.follower.lib().0;
        if let Some(cutoff) = self.blocks_hybrid_cutoff {
            ensure!(
                cutoff <= committed_lib,
                "Hybrid BlockLog cutoff block #{cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
            );
        }
        if let Some(cutoff) = self.prepared_ship.ship_hybrid_cutoff {
            ensure!(
                cutoff <= committed_lib,
                "Hybrid SHiP cutoff block #{cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
            );
        }
        Ok(())
    }

    /// Stop consuming commands at the critical block. Already queued descendants
    /// belong to the Savanna writer, even if they arrived in the same network batch.
    ///
    /// HTTP API jobs run between commands, on the schedule the Savanna writer uses
    /// ([`ApiSchedule`]). Jobs still queued at the critical block stay queued for it.
    pub(super) fn run(
        &mut self,
        commands: &std_mpsc::Receiver<WriterCommand>,
        api_queue: &WriterApiQueue,
        mut api_schedule: ApiSchedule,
    ) -> Result<()> {
        while let Some(cmd) = api_schedule.next_command(self, commands, api_queue) {
            if let Some(msg) = &self.fatal {
                self.trx_retry.fail_all_on_shutdown();
                bail!("legacy writer halted: {msg}");
            }
            api_schedule.note_command(&cmd);
            match cmd {
                WriterCommand::Shutdown => break,
                WriterCommand::DrainApiQueue => {
                    api_schedule.drain(self, commands, api_queue, false);
                }
                WriterCommand::UntrackRetryTrx { tx_id } => {
                    self.trx_retry.untrack(&tx_id);
                }
                WriterCommand::HeadState { reply } => {
                    let _ = reply.send(self.head());
                }
                WriterCommand::MempoolLen { reply } => {
                    let _ = reply.send(self.mempool.len());
                }
                WriterCommand::PushTransactionAsync {
                    packed_trx,
                    pre_recovered,
                    read_only,
                    lane,
                    sender_left,
                    reply,
                } => {
                    let _ = reply.send(handle_push_trx_in_writer(
                        self,
                        packed_trx,
                        pre_recovered,
                        read_only,
                        lane,
                        sender_left,
                    ));
                }
                WriterCommand::ApplyRawBlock {
                    raw_signed_block,
                    parsed_block,
                    reply,
                    ..
                } => {
                    let prev_head_id = self.follower.id();
                    let result = self.apply(raw_signed_block, parsed_block);
                    if let Err(error) = &result
                        && (self.follower.failed() || error.is::<PublicationFailure>())
                    {
                        self.trx_retry.fail_all_on_shutdown();
                        let _ = reply.send(Err(anyhow!("legacy writer halted: {error:#}")));
                        return result.map(|_| ());
                    }
                    let head_changed = self.follower.id() != prev_head_id;
                    if head_changed {
                        self.pending_block_rebuild_cursor = None;
                        self.pending_block_rebuild_backoff = None;
                    }
                    let arm_idle_rebuild = !self.ready()
                        && head_changed
                        && self.follower.keeps_speculative_writes()
                        && !self.follower.has_speculative_block()
                        && !self.mempool.is_empty();
                    let _ = reply.send(result);
                    if self.ready() {
                        self.speculative_rebuild_pending = false;
                        break;
                    }
                    if arm_idle_rebuild {
                        self.speculative_rebuild_pending = true;
                    }
                }
                #[cfg(test)]
                WriterCommand::SetRebuildPassBudgetForTest { budget, reply } => {
                    self.rebuild_pass_budget_override = budget;
                    self.pending_block_rebuild_backoff = None;
                    let _ = reply.send(());
                }
                WriterCommand::ExportSnapshotAsync { output_path, reply } => {
                    let _ = reply.send(self.export(output_path).map(|(snapshot, _)| snapshot));
                }
                WriterCommand::ExportSnapshotSync { output_path, reply } => {
                    let _ = reply.send(self.export(output_path));
                }
                WriterCommand::VerifyHybridCutoffs { reply } => {
                    let _ = reply.send(self.verify_hybrid_cutoffs());
                }
                // Producer RPCs, votes and HA are disabled before dispatch; a closed
                // caller must never halt peer following.
                other => {
                    tracing::warn!(command = ?std::mem::discriminant(&other), "unsupported legacy writer command")
                }
            }
            if let Some(msg) = &self.fatal {
                self.trx_retry.fail_all_on_shutdown();
                bail!("legacy writer halted: {msg}");
            }
        }
        if let Some(msg) = &self.fatal {
            self.trx_retry.fail_all_on_shutdown();
            bail!("legacy writer halted: {msg}");
        }
        if !self.ready() {
            self.trx_retry.fail_all_on_shutdown();
        }
        self.provider.sync_block_log()?;
        self.follower.flush()
    }
}

impl<B: FinalizedBackend> SpeculativeTrxHost for LegacyWriter<B> {
    fn head_block_num(&self) -> u32 {
        self.follower.head().block_num()
    }

    fn chain_id(&self) -> Checksum256 {
        self.provider.chain_id
    }

    fn chain_spec(&self) -> &ChainSpec {
        &self.spec
    }

    fn pool_now_sec(&self) -> u32 {
        (self
            .timing
            .slot_to_timestamp_us(self.follower.head().timestamp)
            .unwrap_or(0)
            / 1_000_000) as u32
    }

    fn pending_block_time_us(&self) -> Option<i64> {
        let pending_slot =
            BlockSlot::new(self.follower.head().timestamp.as_u32().saturating_add(1));
        self.timing.slot_to_timestamp_us(pending_slot).ok()
    }

    fn trx_pool(&mut self) -> &mut PendingTrxPool {
        &mut self.mempool
    }

    fn record_tx_intake_activity(&self) {
        self.telemetry.record_tx_intake_activity();
    }

    fn keeps_speculative_writes(&self) -> bool {
        self.follower.keeps_speculative_writes()
    }

    fn has_speculative_block(&self) -> bool {
        self.follower.has_speculative_block()
    }

    fn speculative_block_generation(&self) -> u64 {
        self.follower.speculative_block_generation()
    }

    fn pending_block_eviction_epoch(&self) -> u64 {
        self.pending_block_eviction_epoch
    }

    fn set_pending_block_eviction_epoch(&mut self, epoch: u64) {
        self.pending_block_eviction_epoch = epoch;
    }

    fn rebuild_backoff(&self) -> Option<(u32, u64, usize)> {
        self.pending_block_rebuild_backoff
    }

    fn set_rebuild_backoff(&mut self, key: Option<(u32, u64, usize)>) {
        self.pending_block_rebuild_backoff = key;
    }

    fn rebuild_cursor(&self) -> Option<PendingRebuildCursor> {
        self.pending_block_rebuild_cursor
    }

    fn set_rebuild_cursor(&mut self, cursor: Option<PendingRebuildCursor>) {
        self.pending_block_rebuild_cursor = cursor;
    }

    #[cfg(test)]
    fn rebuild_pass_budget(&self) -> Duration {
        self.rebuild_pass_budget_override
            .unwrap_or(SPECULATIVE_REBUILD_BUDGET)
    }

    fn abort_pending_speculative_block(&mut self) -> Result<(), ChainError> {
        self.pending_block_eviction_epoch = self.mempool.eviction_epoch();
        self.pending_block_rebuild_backoff = None;
        self.pending_block_rebuild_cursor = None;
        self.speculative_rebuild_pending = false;
        self.follower
            .abort_pending_speculative_block()
            .map_err(|err| {
                self.halt(err.to_string());
                ChainError::LocalFault {
                    block_num: self.follower.head().block_num(),
                    component: "legacy_speculative_pending_block".to_owned(),
                    reason: err.to_string(),
                }
            })
    }

    fn has_pending_writer_command(&self) -> bool {
        self.pending_priority_commands.load(Ordering::Acquire) > 0
    }

    fn trx_time_limit_us(&self, read_only: bool) -> u64 {
        if read_only {
            self.trx_policy.read_only_max_transaction_time_us()
        } else {
            self.trx_policy.max_transaction_time_us()
        }
    }

    fn execute_speculative_classified(
        &mut self,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> Result<TransactionTrace, antelope_chain::SpeculativeExecError> {
        let result = self.follower.push_transaction_speculative_classified(
            &mut self.trx_policy,
            packed_trx,
            pre_recovered,
            opts,
        );
        if self.follower.failed() && self.fatal.is_none() {
            self.halt("a speculative transaction left the legacy follower unusable".into());
        }
        result
    }

    fn halt_on_local_fault(&mut self, error: &ChainError) {
        self.follower.mark_failed();
        self.halt(error.to_string());
    }

    fn clock_now_us(&self) -> u64 {
        u64::try_from((self.clock)()).unwrap_or(0)
    }

    fn trx_retry_mut(&mut self) -> Option<&mut crate::trx_retry::TrxRetryDb> {
        Some(&mut self.trx_retry)
    }
}

impl<B: FinalizedBackend> LegacyWriter<B> {
    /// Stops the loop: no block is applied and no transaction runs after a local fault.
    fn halt(&mut self, msg: String) {
        tracing::error!("legacy writer stopping after a local fault: {msg}");
        if self.fatal.is_none() {
            if let Some(slot) = &self.critical_failure {
                slot.record("antelope-chain-writer", msg.clone());
            }
            self.fatal = Some(msg);
        }
    }
}

impl<B: FinalizedBackend> ApiQueryHost<B> for LegacyWriter<B> {
    fn chain_state(&self) -> &ChainState<B> {
        self.follower.state()
    }

    fn read_head(&self) -> AccountReadHead {
        let header = self.follower.head();
        let slot = header.timestamp;
        let time_us = self.timing.slot_to_timestamp_us(slot).unwrap_or(0);
        AccountReadHead {
            block_num: header.block_num(),
            slot,
            time_us,
        }
    }

    fn subjective_cpu_bill_for_account(&self, account: Name) -> u64 {
        let head_time_us = self
            .timing
            .slot_to_timestamp_us(self.follower.head().timestamp)
            .unwrap_or(0);
        self.trx_policy
            .subjective_billing()
            .get_subjective_bill(account, head_time_us)
    }

    fn query_producer_schedule(&self) -> Result<ProducerScheduleInfo, ApiError> {
        let (active, pending) = self.follower.producer_schedules();
        query_producer_schedule_from_legacy(active, pending, self.follower.state())
    }

    fn query_finalizer_info(&self) -> Result<FinalizerInfoResult, ApiError> {
        Ok(FinalizerInfoResult::default())
    }

    fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ChainError> {
        self.follower.get_required_keys(trx, available_keys)
    }
}

impl<B: FinalizedBackend> ApiJobRunner for LegacyWriter<B> {
    fn run_api_job(&mut self, envelope: ApiEnvelope<WriterApiJob>, window_end: Option<Instant>) {
        if self.fatal.is_some() {
            envelope.job.skip(ApiSkip::Unavailable);
            return;
        }
        // Executes serially on this single writer actor against `self.follower.state()` at
        // reversible head, never concurrently with `apply()` or fork switches.
        run_api_job(self, envelope, window_end);
    }

    fn halted(&self) -> bool {
        self.fatal.is_some()
    }

    fn read_only_trx_budget(&self) -> Duration {
        Duration::from_micros(self.trx_policy.read_only_max_transaction_time_us())
    }

    fn has_pending_idle_speculative_rebuild(&self) -> bool {
        self.speculative_rebuild_pending && self.fatal.is_none()
    }

    fn maybe_idle_speculative_rebuild(&mut self) {
        if !self.speculative_rebuild_pending || self.fatal.is_some() {
            return;
        }
        self.speculative_rebuild_pending = false;
        maybe_rebuild_speculative_after_block(self);
    }

    fn has_tracked_retry_trxs(&self) -> bool {
        !self.trx_retry.is_empty() && self.fatal.is_none()
    }

    fn sweep_expired_retry_trxs(&mut self) {
        if self.trx_retry.is_empty() || self.fatal.is_some() {
            return;
        }
        let now_sec = (u64::try_from((self.clock)()).unwrap_or(0) / 1_000_000) as u32;
        self.trx_retry
            .sweep_wall_clock_expired(now_sec, Instant::now());
    }
}

#[derive(Debug, thiserror::Error)]
#[error("cannot publish committed legacy head: {0:#}")]
struct PublicationFailure(anyhow::Error);

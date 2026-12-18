//! Drive the DPoS phase on the same command channel and provider as its Savanna successor.

use super::legacy_follower::{LegacyFollower, LegacyShipConfig, LegacyShipRecorder};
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

    fn export(&self, output: Option<PathBuf>) -> Result<(SnapshotExportSummary, i64)> {
        ensure!(
            self.follower.head().is_legacy_block(),
            "cannot export a transition header without a restorable consensus checkpoint"
        );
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
                mempool_len: 0,
                mempool_bytes: 0,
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

    pub(super) fn handoff(
        self,
        tier: ExecutionTier,
    ) -> Result<(SavannaChainController<B>, ForkDbStore, PreparedShip)> {
        let (controller, forks) = self.follower.into_savanna(tier)?;
        Ok((controller, forks, self.prepared_ship))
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
    pub(super) fn run(&mut self, commands: &std_mpsc::Receiver<WriterCommand>) -> Result<()> {
        for cmd in commands {
            match cmd {
                WriterCommand::Shutdown => break,
                WriterCommand::HeadState { reply } => {
                    let _ = reply.send(self.head());
                }
                WriterCommand::MempoolLen { reply } => {
                    let _ = reply.send(0);
                }
                WriterCommand::ApplyRawBlock {
                    raw_signed_block,
                    parsed_block,
                    reply,
                    ..
                } => {
                    let result = self.apply(raw_signed_block, parsed_block);
                    if let Err(error) = &result
                        && (self.follower.failed() || error.is::<PublicationFailure>())
                    {
                        let _ = reply.send(Err(anyhow!("legacy writer halted: {error:#}")));
                        return result.map(|_| ());
                    }
                    let _ = reply.send(result);
                    if self.ready() {
                        break;
                    }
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
                // Producer RPCs, votes, transaction admission and HA are disabled
                // before dispatch; a closed caller must never halt peer following.
                other => {
                    tracing::warn!(command = ?std::mem::discriminant(&other), "unsupported legacy writer command")
                }
            }
        }
        self.provider.sync_block_log()?;
        self.follower.flush()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("cannot publish committed legacy head: {0:#}")]
struct PublicationFailure(anyhow::Error);

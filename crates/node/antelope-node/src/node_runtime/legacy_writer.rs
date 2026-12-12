//! Single-writer adapter for legacy-only checkpoints. Network admission, the block log,
//! snapshot publication and peer head announcements are shared with the Savanna writer.

use super::legacy_follower::LegacyFollower;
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
}

impl<B: FinalizedBackend> LegacyWriter<B> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        config: &NodeRuntimeConfig,
        state: ChainState<B>,
        cache_dir: Option<PathBuf>,
        mut log: BlockLog,
        forks: ForkDbStore,
        base: BlockLogBase,
        snapshot_dir: PathBuf,
        telemetry: Arc<TelemetryHub>,
    ) -> Result<(Self, WriterStartupState)> {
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
        let mut follower = LegacyFollower::open(
            state,
            config.spec.clone(),
            config.engine,
            cache_dir,
            forks,
            &mut log,
            &mut |log, entry, sync| {
                log.append_raw_with_sync(
                    entry.block_num,
                    entry.block_id,
                    &entry.raw_signed_block,
                    sync,
                )?;
                Ok(())
            },
        )?;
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
            StateOrigin::Genesis => bail!("legacy follower requires a trusted checkpoint"),
        };
        let provider = Arc::new(RuntimeBlockProvider::new_with_light_cache_capacity(
            config.chain_id,
            log,
            head,
            None,
            1,
        ));
        provider.set_block_log_base(base.block_num);
        follower.set_gate(Arc::clone(&provider.block_gate));
        let info = Arc::new(RwLock::new(None));
        let startup = WriterStartupState {
            provider: Arc::clone(&provider),
            ship_archive: None,
            initial_head,
            boot_mode,
            active_chain_id: config.chain_id,
            latest_header_state: None,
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
                head.head_block_num,
                head.head_block_id,
                raw.into(),
                head,
            )?;
        } else {
            // Finalized bytes (including the portion newly finalized on the winning
            // branch) are always available in the log. Never serve orphaned cache hits.
            // Build the complete replacement off-lock, so a failed spill cannot expose
            // a partial branch, and release the old scratch files after the swap.
            let rebuilt = RwLock::new(ReversibleBlockCache::new(head));
            for height in (lib_block_num..head.head_block_num).map(|n| n + 1) {
                let entry = self
                    .follower
                    .canonical(height)
                    .context("missing canonical legacy block")?;
                ReversibleBlockCache::record(
                    &rebuilt,
                    height,
                    entry.block_id,
                    Arc::from(entry.raw_signed_block.as_slice()),
                    head,
                )?;
            }
            let rebuilt = rebuilt
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old = std::mem::replace(
                &mut *self
                    .provider
                    .cache
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                rebuilt,
            );
            drop(old);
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
        let changed = !known
            && self.follower.push(&block, &raw, &mut |entry, sync| {
                provider.append_finalized_to_log_with_sync(
                    entry.block_num,
                    entry.block_id,
                    &entry.raw_signed_block,
                    sync,
                )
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
                wasm_cache: Default::default(),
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

    pub(super) fn run(mut self, commands: std_mpsc::Receiver<WriterCommand>) -> Result<()> {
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
                }
                WriterCommand::ExportSnapshotAsync { output_path, reply } => {
                    let _ = reply.send(self.export(output_path).map(|(snapshot, _)| snapshot));
                }
                WriterCommand::ExportSnapshotSync { output_path, reply } => {
                    let _ = reply.send(self.export(output_path));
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

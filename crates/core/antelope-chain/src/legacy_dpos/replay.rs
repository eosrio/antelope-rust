//! Execution-backed replay through Spring's IF genesis and critical block.

use std::sync::Arc;

use antelope_finality::{FinalizerPolicy, SavannaBlockHeaderState};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, FinalityLeafNode, IncrementalMerkleTree, KeyWeight, Name, PackedTransaction,
    ProducerAuthority, ProducerAuthoritySchedule, QcClaim, SavannaValidState, SignedBlock,
    Transaction, WirePublicKey,
};
use antelope_state::{ChainState, FinalizedBackend, FinalizedCheckpointV2, types as storage};

use crate::{
    ChainError, FeatureSet, ProtocolFeature, ProtocolFeatureRegistry, RuleFlags, SystemAccounts,
    TransactionTrace,
    exec::{LegacyBlockExecutor, LegacyBlockTraces, SpeculativeTrxOptions, SpeculativeTrxPolicy},
    prerecover::PreRecoveredTx,
    ship::ShipBlockDeltas,
    ship_registry::ShipTableRegistry,
};

use super::{LegacyDposState, LegacyExecutionContext, LegacyScheduleProposal};

/// Verified header and finality-tree state at the last DPoS-authenticated block.
/// The paired execution state must be on the same head before starting the Savanna controller.
pub struct VerifiedSavannaHandoff {
    spec: Arc<ChainSpec>,
    feature_registry: Arc<ProtocolFeatureRegistry>,
    head: TransitionHead,
}

struct TransitionHead {
    header: SavannaBlockHeaderState,
    valid: SavannaValidState,
}

impl VerifiedSavannaHandoff {
    pub(crate) fn into_parts<B: FinalizedBackend>(
        self,
        state: &ChainState<B>,
    ) -> Result<
        (
            ChainSpec,
            Arc<ProtocolFeatureRegistry>,
            SavannaBlockHeaderState,
            SavannaValidState,
        ),
        ChainError,
    > {
        let head = &self.head.header;
        verify_execution_head(state, head.block_num(), head.block_id())?;
        Ok((
            Arc::unwrap_or_clone(self.spec),
            self.feature_registry,
            self.head.header,
            self.head.valid,
        ))
    }
}

/// Replays legacy blocks with the active protocol features of their own branch, including
/// the transition blocks that still carry DPoS signatures.
pub struct LegacyReplayState {
    spec: Arc<ChainSpec>,
    legacy: Arc<LegacyDposState>,
    header: BlockHeader,
    actions_executed: u32,
    features: Arc<FeatureSet>,
    transition: Option<TransitionHead>,
}

impl LegacyReplayState {
    /// Start at Spring's synthetic block 1. Seed `ChainState` with the corresponding genesis
    /// rows and genesis intrinsic whitelist before applying successors.
    pub fn from_genesis(
        spec: ChainSpec,
        timestamp: BlockSlot,
        initial_key: WirePublicKey,
    ) -> Result<Self, ChainError> {
        let feature_registry =
            ProtocolFeatureRegistry::for_spec(&spec).map_err(|e| ChainError::ValidationFailed {
                block_num: 0,
                reason: e.to_string(),
            })?;
        Self::from_genesis_with_feature_registry(spec, timestamp, initial_key, feature_registry)
    }

    /// Start at Spring's synthetic block 1 using an explicitly built startup
    /// [`ProtocolFeatureRegistry`].
    pub fn from_genesis_with_feature_registry(
        spec: ChainSpec,
        timestamp: BlockSlot,
        initial_key: WirePublicKey,
        feature_registry: Arc<ProtocolFeatureRegistry>,
    ) -> Result<Self, ChainError> {
        spec.validate()?;
        let sys = SystemAccounts::from_identity(&spec.identity).map_err(|err| invalid(1, err))?;
        let header = BlockHeader {
            timestamp,
            action_mroot: spec.network.chain_id,
            ..Default::default()
        };
        let legacy = LegacyDposState::from_genesis_for_system(
            spec.network.chain_id,
            timestamp,
            initial_key,
            spec.timing,
            sys,
        )
        .map_err(|err| invalid(1, err))?;
        let features = FeatureSet::from_registry(feature_registry);
        Ok(Self {
            spec: Arc::new(spec),
            legacy: Arc::new(legacy),
            header,
            actions_executed: 0,
            features: Arc::new(features),
            transition: None,
        })
    }

    /// Resume a trusted, legacy-only Spring v8 snapshot or the durable state of a follower.
    /// The finalized database height is the anchor; the DPoS votes *at* that height normally
    /// trail it. Never replace those votes with the anchor when validating successors.
    pub fn from_chain_state<B: FinalizedBackend>(
        spec: ChainSpec,
        state: &mut ChainState<B>,
    ) -> Result<Self, ChainError> {
        let feature_registry =
            ProtocolFeatureRegistry::for_spec(&spec).map_err(|e| ChainError::ValidationFailed {
                block_num: 0,
                reason: e.to_string(),
            })?;
        Self::from_chain_state_with_feature_registry(spec, state, feature_registry)
    }

    /// Resume a trusted, legacy-only Spring v8 snapshot or follower using an explicitly built
    /// startup [`ProtocolFeatureRegistry`].
    pub fn from_chain_state_with_feature_registry<B: FinalizedBackend>(
        spec: ChainSpec,
        state: &mut ChainState<B>,
        feature_registry: Arc<ProtocolFeatureRegistry>,
    ) -> Result<Self, ChainError> {
        spec.validate()?;
        let anchor = state
            .get_finalized_checkpoint()?
            .ok_or_else(|| invalid(0, "missing finalized checkpoint"))?;
        let height = anchor.block_num;
        let committed = state.committed_lib_block_num();
        if state.reversible_head_block_num().is_some()
            || (committed != 0 && committed != height)
            || state
                .get_global_property()?
                .is_none_or(|gp| gp.chain_id != spec.network.chain_id.0)
        {
            return Err(invalid(
                height,
                "legacy checkpoint requires a matching finalized database",
            ));
        }
        let raw = state
            .get_block_state_raw()?
            .ok_or_else(|| invalid(height, "missing block_state"))?;
        let (legacy, header) = LegacyDposState::decode_checkpoint(&raw, spec.timing)
            .map_err(|err| invalid(height, err))?;
        if height == 1 {
            let sys =
                SystemAccounts::from_identity(&spec.identity).map_err(|err| invalid(1, err))?;
            if header.action_mroot != spec.network.chain_id
                || legacy.active_schedule().producers[0].producer_name != sys.system_account
            {
                return Err(invalid(
                    1,
                    "legacy genesis checkpoint does not match chain spec",
                ));
            }
        }
        let time = spec
            .timing
            .slot_to_timestamp_us(header.timestamp)
            .map_err(|err| invalid(height, err))?;
        if legacy.block_num() != height
            || legacy.id.0 != anchor.block_id
            || state
                .get_block_summary(height as u16)?
                .is_none_or(|row| row.block_id != anchor.block_id)
            || state.get_finalized_checkpoint_v2()?.is_some_and(|v2| {
                v2.block_num != height || v2.block_id != anchor.block_id || v2.block_time_us != time
            })
        {
            return Err(invalid(
                height,
                "legacy header and durable checkpoint disagree",
            ));
        }
        let protocol = state
            .get_protocol_state()?
            .ok_or_else(|| invalid(height, "missing protocol state"))?;
        let mut features = FeatureSet::from_registry(feature_registry);
        let mut previous = 0;
        if protocol.activated_protocol_features.len() != legacy.activated.len() {
            return Err(invalid(height, "legacy protocol feature count mismatch"));
        }
        for entry in protocol.activated_protocol_features {
            let digest = Checksum256(entry.feature_digest);
            if entry.activation_block_num < previous
                || entry.activation_block_num > height
                || !legacy.activated.contains(&digest)
            {
                return Err(invalid(height, "inconsistent legacy feature activation"));
            }
            features
                .verify_persisted_activation_allowed(&digest)
                .map_err(|reason| invalid(height, reason))?;
            features.validate_header_activations(time, &Default::default(), &[digest])?;
            features
                .load_persisted_activation(digest, entry.activation_block_num)
                .map_err(|reason| invalid(height, reason))?;
            previous = entry.activation_block_num;
        }
        state.set_committed_lib_block_num(height);
        Ok(Self {
            spec: Arc::new(spec),
            legacy: Arc::new(legacy),
            header,
            actions_executed: 0,
            features: Arc::new(features),
            transition: None,
        })
    }

    /// Authenticated header at this branch's execution head.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Encode Spring's unsigned synthetic block #1 as a restorable legacy checkpoint.
    pub fn encode_genesis_checkpoint(&self) -> Result<Vec<u8>, ChainError> {
        if self.header.block_num() != 1 || self.legacy.block_num() != 1 {
            return Err(invalid(
                self.header.block_num(),
                "encode_genesis_checkpoint requires synthetic block #1",
            ));
        }
        self.legacy
            .encode_genesis_checkpoint(&self.header)
            .map_err(|err| invalid(1, err))
    }

    /// Number of action receipts executed at this head, or zero at the initial anchor.
    pub fn actions_executed(&self) -> u32 {
        self.actions_executed
    }

    pub fn block_id(&self) -> Checksum256 {
        self.legacy.block_id()
    }

    /// Active and pending producer schedules at this head, as Spring's
    /// `active_producers()` and `pending_producers()` report them.
    pub fn producer_schedules(&self) -> (ProducerAuthoritySchedule, ProducerAuthoritySchedule) {
        self.legacy.producer_schedules()
    }

    /// Active protocol feature set on this legacy fork head.
    #[must_use]
    pub fn features(&self) -> &FeatureSet {
        &self.features
    }

    /// Fork-head [`RuleFlags`] derived from this branch's activated protocol features.
    #[must_use]
    pub fn rule_flags(&self) -> RuleFlags {
        self.features.rule_flags()
    }

    /// Share this parent's authenticated DPoS inputs without retaining its execution
    /// state, full header or feature registry when its branch is popped.
    pub fn signing_context(&self) -> Arc<LegacyDposState> {
        Arc::clone(&self.legacy)
    }

    /// DPoS LIB, capped at IF genesis during the handoff. Only Savanna can finalize beyond it.
    pub fn last_irreversible_block_num(&self) -> u32 {
        let dpos_lib = self.legacy.last_irreversible_block_num();
        self.transition.as_ref().map_or(dpos_lib, |head| {
            dpos_lib.min(head.header.core().last_final_block_num())
        })
    }

    pub fn is_ready_for_savanna(&self) -> bool {
        self.transition.as_ref().is_some_and(|head| {
            self.legacy.last_irreversible_block_num() >= head.header.core().last_final_block_num()
        })
    }

    /// Consume the last transitional head after DPoS made IF genesis irreversible.
    pub fn into_savanna(self) -> Result<VerifiedSavannaHandoff, ChainError> {
        match self.transition {
            Some(head)
                if self.legacy.last_irreversible_block_num()
                    >= head.header.core().last_final_block_num() =>
            {
                Ok(VerifiedSavannaHandoff {
                    spec: self.spec,
                    feature_registry: Arc::clone(self.features.registry_arc()),
                    head,
                })
            }
            _ => Err(invalid(
                self.legacy.block_num(),
                "IF genesis is not yet DPoS irreversible",
            )),
        }
    }

    /// Authenticate and execute a legacy block atomically. The returned head and the database
    /// advance together; on failure the database retains the parent's preactivation queue.
    /// Callers persist irreversible blocks using [`Self::last_irreversible_block_num`].
    pub fn apply_block<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        executor: &mut LegacyBlockExecutor,
        block: &SignedBlock,
    ) -> Result<Self, ChainError> {
        self.apply_block_with_history(state, executor, block, false)
            .map(|(next, _, _)| next)
    }

    /// Return execution traces and optionally collect SHiP deltas before committing the session.
    pub fn apply_block_with_history<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        executor: &mut LegacyBlockExecutor,
        block: &SignedBlock,
        emit_deltas: bool,
    ) -> Result<(Self, LegacyBlockTraces, Option<ShipBlockDeltas>), ChainError> {
        let height = block.block_num();
        if self.is_ready_for_savanna() || block.is_proper_svnn_block() {
            return Err(invalid(
                height,
                "proper Savanna requires a completed legacy handoff",
            ));
        }
        verify_execution_head(state, self.legacy.block_num(), self.block_id())?;
        let header = &block.signed_header.header;
        let extension = header
            .extract_finality_extension()
            .map_err(|err| invalid(height, err))?;
        let if_genesis = self.transition.is_none() && extension.is_some();
        let protocol = state
            .get_protocol_state()?
            .ok_or_else(|| invalid(height, "missing protocol state"))?;
        let mut global = state
            .get_global_property()?
            .ok_or_else(|| invalid(height, "missing global properties"))?;
        if global.chain_id != self.spec.network.chain_id.0 {
            return Err(invalid(
                height,
                "legacy execution state is for a different chain",
            ));
        }
        let stored_proposal = global
            .proposed_schedule_block_num
            .map(|origin| (origin, decode_schedule(&global.proposed_schedule)));
        let preactivated = protocol
            .preactivated_protocol_features
            .into_iter()
            .map(Checksum256)
            .collect::<Vec<_>>();
        let legacy = self
            .legacy
            .authenticate_block(
                block,
                &self.features,
                LegacyExecutionContext {
                    proposed_schedule: stored_proposal.as_ref().map(|(block_num, schedule)| {
                        LegacyScheduleProposal {
                            block_num: *block_num,
                            schedule,
                        }
                    }),
                    preactivated_features: &preactivated,
                },
                super::HeaderMode::Replay { if_genesis },
            )
            .map_err(|err| invalid(height, err))?;
        match (&self.transition, &extension) {
            (Some(_), None) => return Err(invalid(height, "legacy block after IF genesis")),
            (None, Some(ext)) => validate_if_genesis(height, &legacy, ext)?,
            _ => {}
        }

        let mut session = state.open_block_session()?;
        // A due proposal occupies the pending slot during start_block, even on
        // IF genesis where applying set_finalizers later cancels its announcement.
        let due = stored_proposal.as_ref().filter(|(height, _)| {
            *height <= legacy.last_irreversible_block_num()
                && self.legacy.pending_schedule().is_none()
        });
        if due.is_some() {
            global.proposed_schedule_block_num = None;
            global.proposed_schedule = storage::ProducerAuthoritySchedule::default();
            session.put_global_property(&global)?;
        }
        let proposal_base = due
            .map(|(_, schedule)| schedule)
            .filter(|schedule| !schedule.producers.is_empty())
            .or_else(|| self.legacy.pending_schedule().map(|(_, pending)| pending))
            .unwrap_or_else(|| legacy.active_schedule());
        let body = executor.execute(
            &mut session,
            &self.spec,
            &self.features,
            block,
            &self.header,
            legacy.active_schedule(),
            proposal_base,
            self.transition.is_some(),
        )?;
        if body.legacy_action_mroot != header.action_mroot {
            return Err(invalid(
                height,
                format!(
                    "legacy action root {} != executed {}",
                    header.action_mroot, body.legacy_action_mroot
                ),
            ));
        }
        let transition = match (&self.transition, extension) {
            (None, Some(ext)) => {
                let mut policy = body
                    .proposed_finalizers
                    .ok_or_else(|| invalid(height, "IF genesis did not execute set_finalizers"))?;
                policy.generation = 1;
                let diff = FinalizerPolicy::default()
                    .create_diff(&policy)
                    .map_err(|err| invalid(height, err))?;
                if ext.new_finalizer_policy_diff.as_ref() != Some(&diff) {
                    return Err(invalid(
                        height,
                        "IF genesis policy diff does not match executed set_finalizers",
                    ));
                }
                Some(start_savanna(&legacy, header, body.savanna_action_mroot)?)
            }
            (Some(previous), Some(_)) => Some(advance_savanna(
                previous,
                &legacy,
                header,
                body.savanna_action_mroot,
            )?),
            (None, None) if body.proposed_finalizers.is_none() => None,
            _ => {
                return Err(invalid(
                    height,
                    "unexpected finalizer policy outside IF genesis",
                ));
            }
        };
        let mut features = Arc::clone(&self.features);
        if !Arc::ptr_eq(&legacy.activated, &self.legacy.activated) {
            for &digest in legacy.activated.difference(&self.legacy.activated) {
                Arc::make_mut(&mut features)
                    .activate_digest_at(digest, height)
                    .map_err(|e| {
                        invalid(
                            height,
                            format!(
                                "registry/spec mismatch: protocol feature digest '{digest}' \
                                 unrecognized during legacy replay: {e}"
                            ),
                        )
                    })?;
            }
        }
        session.record_block_summary(height, legacy.block_id().0)?;
        if transition.is_none() {
            // Undo and LIB advancement must select the vote history belonging to the
            // corresponding execution writes, not the history of the current tip.
            let authority = &self.legacy.scheduled_producer(header.timestamp).authority;
            let bytes = legacy
                .encode_checkpoint(block, authority)
                .map_err(|err| invalid(height, err))?;
            session.put_block_state_raw_staged(bytes)?;
        } else if self.transition.is_none() {
            // IF genesis is no longer restorable as legacy-only state. Invalidate the
            // image in this block's undo session: popping it restores the parent, while
            // finalizing it cannot pair transition tables with a stale legacy header.
            session.delete_slot(
                antelope_state::StorageSlot::BlockState,
                &antelope_state::SINGLETON_KEY,
            )?;
        }
        session.put_checkpoint_v2_staged(FinalizedCheckpointV2 {
            block_num: height,
            block_id: legacy.id.0,
            block_time_us: self
                .spec
                .timing
                .slot_to_timestamp_us(header.timestamp)
                .map_err(|err| invalid(height, err))?,
        })?;
        let deltas = if emit_deltas {
            let spring_ship = ShipTableRegistry::spring();
            if !self.spec.extensions.profile.is_spring() {
                return Err(invalid(
                    height,
                    format!(
                        "legacy DPoS SHiP delta emission is restricted to built-in 'spring', got profile '{}'",
                        self.spec.extensions.profile
                    ),
                ));
            }
            if let Some(mismatch) = spring_ship.slot_map().describe_mismatch(session.slot_map()) {
                return Err(invalid(
                    height,
                    format!(
                        "legacy DPoS SHiP delta emission refused: slot map mismatch ({mismatch})"
                    ),
                ));
            }
            let diffs = session.uncommitted_table_diffs_ordered()?;
            let module_diffs = session.uncommitted_module_slot_diffs_ordered()?;
            Some(spring_ship.build_block_deltas(
                height,
                legacy.block_id(),
                &diffs,
                &module_diffs,
            )?)
        } else {
            None
        };
        session.commit_block_without_write_set(height, legacy.block_id())?;
        let next = Self {
            spec: Arc::clone(&self.spec),
            legacy: Arc::new(legacy),
            header: header.clone(),
            actions_executed: body.actions_executed,
            features,
            transition,
        };
        Ok((next, body.traces, deltas))
    }

    /// Executes a transaction speculatively on top of this head, as Spring does for a
    /// transaction it receives before the Savanna switch: with the checks, limits and
    /// subjective billing of
    /// [`crate::SavannaChainController::push_transaction_speculative_with_options`].
    ///
    /// `state` must be on this head. Every write of the transaction is rolled back before
    /// this returns, so [`Self::apply_block`] afterwards sees the state this head left.
    ///
    /// The pending block is taken to keep this head's active schedule. A proposed schedule
    /// that is due becomes the base `set_proposed_producers` compares against, as in
    /// [`Self::apply_block`], judged by this head's DPoS irreversibility.
    pub fn push_transaction_speculative<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        executor: &mut LegacyBlockExecutor,
        policy: &mut SpeculativeTrxPolicy,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
    ) -> Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_with_pending(
            state,
            executor,
            policy,
            packed_trx,
            pre_recovered,
            opts,
            false,
            None,
        )
    }

    /// Executes a speculative transaction on top of this legacy head, optionally keeping
    /// accepted signed non-dry-run writes squashed into an open speculative pending block
    /// session (`keep_speculative_writes == true`, Spring `read-mode = speculative`).
    #[allow(clippy::too_many_arguments)]
    pub fn push_transaction_speculative_with_pending<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        executor: &mut LegacyBlockExecutor,
        policy: &mut SpeculativeTrxPolicy,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
        keep_speculative_writes: bool,
        pending_block: Option<&mut crate::SpeculativePendingBlockState>,
    ) -> Result<TransactionTrace, ChainError> {
        self.push_transaction_speculative_classified(
            state,
            executor,
            policy,
            packed_trx,
            pre_recovered,
            opts,
            keep_speculative_writes,
            pending_block,
        )
        .map_err(crate::SpeculativeExecError::into_chain_error)
    }

    /// Classified variant of [`Self::push_transaction_speculative_with_pending`] returning
    /// [`crate::SpeculativeExecError`] so pending-block rebuild distinguishes permanent rejections
    /// from transient block-budget / deadline / cancel deferrals.
    #[allow(clippy::too_many_arguments)]
    pub fn push_transaction_speculative_classified<B: FinalizedBackend>(
        &self,
        state: &mut ChainState<B>,
        executor: &mut LegacyBlockExecutor,
        policy: &mut SpeculativeTrxPolicy,
        packed_trx: &PackedTransaction,
        pre_recovered: Option<&PreRecoveredTx>,
        opts: &SpeculativeTrxOptions,
        keep_speculative_writes: bool,
        pending_block: Option<&mut crate::SpeculativePendingBlockState>,
    ) -> Result<TransactionTrace, crate::SpeculativeExecError> {
        let height = self.legacy.block_num().saturating_add(1);
        if self.is_ready_for_savanna() {
            return Err(crate::SpeculativeExecError::Permanent(invalid(
                height,
                "proper Savanna requires a completed legacy handoff",
            )));
        }
        verify_execution_head(state, self.legacy.block_num(), self.block_id())?;
        let global = state
            .get_global_property()?
            .ok_or_else(|| invalid(height, "missing global properties"))?;
        let stored_proposal = global
            .proposed_schedule_block_num
            .map(|origin| (origin, decode_schedule(&global.proposed_schedule)));
        let due = stored_proposal.as_ref().filter(|(origin, _)| {
            *origin <= self.legacy.last_irreversible_block_num()
                && self.legacy.pending_schedule().is_none()
        });
        let proposal_base = due
            .map(|(_, schedule)| schedule)
            .filter(|schedule| !schedule.producers.is_empty())
            .or_else(|| self.legacy.pending_schedule().map(|(_, pending)| pending))
            .unwrap_or_else(|| self.legacy.active_schedule());
        executor.push_transaction_speculative(
            state,
            policy,
            &self.spec,
            &self.features,
            &self.header,
            self.legacy.active_schedule(),
            proposal_base,
            self.transition.is_some(),
            packed_trx,
            pre_recovered,
            opts,
            keep_speculative_writes,
            pending_block,
        )
    }

    /// The subset of `available_keys` that authorizes `trx` at this head.
    pub fn get_required_keys<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ChainError> {
        let sys = SystemAccounts::from_identity(&self.spec.identity)
            .map_err(|err| invalid(self.legacy.block_num(), err))?;
        crate::query::get_required_keys_for_system(
            state,
            &self.features,
            trx,
            available_keys,
            self.legacy.block_num(),
            sys,
        )
    }
}

fn verify_execution_head<B: FinalizedBackend>(
    state: &ChainState<B>,
    height: u32,
    id: Checksum256,
) -> Result<(), ChainError> {
    let state_head = state
        .reversible_head_block_num()
        .unwrap_or(state.committed_lib_block_num());
    // The block-1 TAPOS row is seeded before the first undo session or LIB commit.
    if (state_head != height && !(state_head == 0 && height == 1))
        || state
            .get_block_summary(height as u16)?
            .is_none_or(|row| row.block_id != id.0)
    {
        return Err(invalid(
            height,
            "execution state and authenticated head differ",
        ));
    }
    Ok(())
}

fn validate_if_genesis(
    height: u32,
    legacy: &LegacyDposState,
    extension: &FinalityExtension,
) -> Result<(), ChainError> {
    if !legacy
        .activated
        .contains(&ProtocolFeature::Savanna.default_digest())
    {
        return Err(invalid(height, "IF genesis before SAVANNA activation"));
    }
    if extension.qc_claim
        != (QcClaim {
            block_num: height,
            is_strong_qc: false,
        })
        || extension.new_proposer_policy_diff.is_some()
        || extension
            .new_finalizer_policy_diff
            .as_ref()
            .is_none_or(|diff| diff.generation != 1)
    {
        return Err(invalid(height, "invalid IF genesis claim or policy diff"));
    }
    Ok(())
}

fn start_savanna(
    legacy: &LegacyDposState,
    header: &BlockHeader,
    action_mroot: Checksum256,
) -> Result<TransitionHead, ChainError> {
    let state = SavannaBlockHeaderState::from_savanna_genesis(
        header.clone(),
        (*legacy.activated).clone(),
        legacy.active_schedule().clone(),
    )?;
    let leaf = FinalityLeafNode::new(
        state.block_num(),
        header.timestamp,
        BlockSlot::ZERO,
        state.strong_digest(),
        action_mroot,
    );
    let mut tree = IncrementalMerkleTree::default();
    tree.append(
        leaf.digest()
            .map_err(|err| invalid(state.block_num(), err))?,
    );
    Ok(TransitionHead {
        header: state,
        valid: SavannaValidState {
            validation_mroots: vec![tree.root()],
            validation_tree: tree,
        },
    })
}

fn advance_savanna(
    previous: &TransitionHead,
    legacy: &LegacyDposState,
    header: &BlockHeader,
    action_mroot: Checksum256,
) -> Result<TransitionHead, ChainError> {
    let state = previous
        .header
        .advance_authenticated_transition(header, &legacy.activated)?;
    let leaf = FinalityLeafNode::new(
        state.block_num(),
        header.timestamp,
        previous.header.timestamp(),
        state.strong_digest(),
        action_mroot,
    );
    let valid = previous
        .valid
        .advance(
            previous.header.core().last_final_block_num(),
            state.core().last_final_block_num(),
            &leaf,
        )
        .map_err(|err| invalid(state.block_num(), err))?;
    Ok(TransitionHead {
        header: state,
        valid,
    })
}

fn decode_schedule(schedule: &storage::ProducerAuthoritySchedule) -> ProducerAuthoritySchedule {
    ProducerAuthoritySchedule {
        version: schedule.version,
        producers: schedule
            .producers
            .iter()
            .map(|producer| {
                let storage::BlockSigningAuthority::V0 { threshold, keys } = &producer.authority;
                ProducerAuthority {
                    producer_name: Name(producer.producer_name),
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: *threshold,
                        keys: keys
                            .iter()
                            .map(|key| KeyWeight {
                                key: crate::state_pubkey_to_wire(&key.key),
                                weight: key.weight,
                            })
                            .collect(),
                    }),
                }
            })
            .collect(),
    }
}

fn invalid(block_num: u32, reason: impl std::fmt::Display) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: reason.to_string(),
    }
}

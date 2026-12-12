//! Execution-backed replay through Spring's IF genesis and critical block.

use std::sync::Arc;

use antelope_finality::{FinalizerPolicy, SavannaBlockHeaderState};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, FinalityLeafNode, IncrementalMerkleTree, KeyWeight, Name, ProducerAuthority,
    ProducerAuthoritySchedule, QcClaim, SavannaValidState, SignedBlock, WirePublicKey,
};
use antelope_state::{ChainState, FinalizedBackend, FinalizedCheckpointV2, types as storage};

use crate::{
    ChainError, FeatureSet, ProtocolFeature,
    exec::{LegacyBlockExecutor, LegacyBlockTraces},
    ship::{ShipBlockDeltas, build_ship_block_deltas_ordered},
};

use super::{LegacyDposState, LegacyExecutionContext, LegacyScheduleProposal};

/// Verified header and finality-tree state at the last DPoS-authenticated block.
/// The paired execution state must be on the same head before starting the Savanna controller.
pub struct VerifiedSavannaHandoff {
    spec: Arc<ChainSpec>,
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
    ) -> Result<(ChainSpec, SavannaBlockHeaderState, SavannaValidState), ChainError> {
        let head = &self.head.header;
        verify_execution_head(state, head.block_num(), head.block_id())?;
        Ok((
            Arc::unwrap_or_clone(self.spec),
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
        spec.validate()?;
        let header = BlockHeader {
            timestamp,
            action_mroot: spec.network.chain_id,
            ..Default::default()
        };
        let legacy = LegacyDposState::from_genesis(
            spec.network.chain_id,
            timestamp,
            initial_key,
            spec.timing,
        )
        .map_err(|err| invalid(1, err))?;
        let mut features = FeatureSet::empty();
        for name in &spec.extensions.custom_features {
            features.enable_custom_feature(name.clone());
        }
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
        let mut features = FeatureSet::empty();
        for name in &spec.extensions.custom_features {
            features.enable_custom_feature(name.clone());
        }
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
            features.validate_header_activations(time, &Default::default(), &[digest])?;
            features.activate_digest_at(digest, entry.activation_block_num);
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

    /// Number of action receipts executed at this head, or zero at the initial anchor.
    pub fn actions_executed(&self) -> u32 {
        self.actions_executed
    }

    pub fn block_id(&self) -> Checksum256 {
        self.legacy.block_id()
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
                Arc::make_mut(&mut features).activate_digest_at(digest, height);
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
            let diffs = session.uncommitted_table_diffs_ordered()?;
            Some(build_ship_block_deltas_ordered(
                height,
                legacy.block_id(),
                &diffs,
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

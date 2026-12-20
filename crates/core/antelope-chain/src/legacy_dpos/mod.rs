//! Authenticated pre-Savanna DPoS replay from genesis or a trusted Spring v8 checkpoint.
//!
//! Each state describes one fork head. Applying a block returns its child without changing
//! the parent. [`LegacyReplayState`] also executes the block and verifies the Savanna handoff.

mod checkpoint;
mod confirmations;
mod preactivation;
mod proposal;
mod replay;
mod schedule;
mod signing;

use std::collections::BTreeSet;
use std::sync::Arc;

use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, CodecError, LegacyProducerKey, LegacyProducerSchedule,
    Name, ProducerAuthority, ProducerAuthoritySchedule, SignedBlock, TimeError, TimingSpec,
    WirePublicKey,
};
use thiserror::Error;

use crate::{
    ChainError, FeatureError, FeatureSet, ProtocolFeature, SystemAccounts,
    verify_block_transaction_mroot,
};
pub use confirmations::ConfirmationError;
use confirmations::LegacyDposConfirmations;
pub use preactivation::PreactivationError;
pub use proposal::{LegacyScheduleProposal, ProposalError};
pub use replay::{LegacyReplayState, VerifiedSavannaHandoff};
pub use schedule::ScheduleError;
pub use signing::LegacySigningError;

/// Active and pending producer schedules of a legacy DPoS block-state checkpoint, the bytes a
/// chain stores in `StorageSlot::BlockState` before its Savanna switch. Used by chain API reads
/// of finalized state, which cannot decode this checkpoint as a Savanna block state.
///
/// The pending schedule is Spring's `pending_schedule.schedule`, which a legacy head always
/// has: once promoted (or never announced) its producer list is empty and it keeps the last
/// announced version, so it is returned as `{ version, producers: [] }` rather than omitted.
pub fn checkpoint_producer_schedules(
    bytes: &[u8],
    timing: TimingSpec,
) -> Result<(ProducerAuthoritySchedule, ProducerAuthoritySchedule), LegacyDposError> {
    let (state, _) = LegacyDposState::decode_checkpoint(bytes, timing)?;
    Ok(state.producer_schedules())
}

/// A legacy header failed consensus validation.
#[derive(Debug, Error)]
pub enum LegacyDposError {
    /// The supplied checkpoint cannot represent a consistent legacy fork head.
    #[error("invalid legacy checkpoint: {0}")]
    Checkpoint(&'static str),
    /// The block does not extend the supplied head.
    #[error("legacy block does not link to parent {0}")]
    Previous(Checksum256),
    /// The incoming block is not strictly later than its parent.
    #[error("legacy block timestamp must increase")]
    Timestamp,
    /// No successor is representable.
    #[error("legacy block number overflow")]
    HeightOverflow,
    /// The slot belongs to a different producer.
    #[error("expected producer {expected}, got {actual}")]
    Producer { expected: Name, actual: Name },
    /// The transaction receipts do not match the signed transaction root.
    #[error(transparent)]
    TransactionRoot(#[from] ChainError),
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    #[error(transparent)]
    Preactivation(#[from] PreactivationError),
    #[error(transparent)]
    Confirmations(#[from] ConfirmationError),
    #[error(transparent)]
    Schedule(#[from] ScheduleError),
    #[error(transparent)]
    Signing(#[from] LegacySigningError),
    #[error(transparent)]
    Feature(#[from] FeatureError),
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Timing(#[from] TimeError),
}

/// Consensus inputs read from the executed parent on the same fork, before starting the child.
#[derive(Clone, Copy, Debug)]
pub struct LegacyExecutionContext<'a> {
    /// Unconsumed proposal and its originating height in the parent's global property object.
    pub proposed_schedule: Option<LegacyScheduleProposal<'a>>,
    /// Digests queued by execution in the parent's protocol state object.
    pub preactivated_features: &'a [Checksum256],
}

enum HeaderMode {
    LegacyOnly,
    Replay { if_genesis: bool },
}

struct AuthenticatedHeader {
    id: Checksum256,
    parsed: schedule::ParsedLegacyHeader,
    blockroot_nodes: Vec<Checksum256>,
    wtmsig: bool,
}

/// Producer schedule, Merkle frontier and DPoS votes authenticated at a legacy fork head.
#[derive(Clone, Debug)]
pub struct LegacyDposState {
    id: Checksum256,
    timestamp: BlockSlot,
    timing: TimingSpec,
    active: Arc<ProducerAuthoritySchedule>,
    pending: Option<Arc<ProducerAuthoritySchedule>>,
    pending_height: u32,
    // Spring retains the announcement version even after clearing the producer list.
    pending_version: u32,
    // Spring retains this digest in subsequent signature preimages after promotion.
    pending_hash: Checksum256,
    blockroot_nodes: Vec<Checksum256>,
    confirmations: LegacyDposConfirmations,
    activated: Arc<BTreeSet<Checksum256>>,
}

impl LegacyDposState {
    /// Construct Spring's unsigned block 1 from the chain ID and the genesis document's
    /// timestamp and initial system block-signing key. The initial schedule is also pending
    /// at height zero and its hash uses the legacy single-key FC encoding.
    pub fn from_genesis(
        chain_id: Checksum256,
        timestamp: BlockSlot,
        initial_key: WirePublicKey,
        timing: TimingSpec,
    ) -> Result<Self, LegacyDposError> {
        Self::from_genesis_for_system(
            chain_id,
            timestamp,
            initial_key,
            timing,
            SystemAccounts::eosio_default(),
        )
    }

    /// Runtime-configurable variant of [`Self::from_genesis`] using `system_accounts`
    /// derived from `ChainSpec::identity`.
    pub fn from_genesis_for_system(
        chain_id: Checksum256,
        timestamp: BlockSlot,
        initial_key: WirePublicKey,
        timing: TimingSpec,
        system_accounts: SystemAccounts,
    ) -> Result<Self, LegacyDposError> {
        timing.validate()?;
        let header = BlockHeader {
            timestamp,
            action_mroot: chain_id,
            ..Default::default()
        };
        let (schedule, pending_hash) = schedule::normalize_legacy(&LegacyProducerSchedule {
            version: 0,
            producers: vec![LegacyProducerKey {
                producer_name: system_accounts.system_account,
                block_signing_key: initial_key,
            }],
        })?;
        let active = Arc::new(schedule);
        Ok(Self {
            id: header.block_id()?,
            timestamp,
            timing,
            pending: Some(Arc::clone(&active)),
            active,
            pending_version: 0,
            pending_height: 0,
            pending_hash,
            blockroot_nodes: Vec::new(),
            confirmations: LegacyDposConfirmations::default(),
            activated: Arc::default(),
        })
    }

    /// Verified head block ID, or the deterministic genesis ID before any successors.
    pub fn block_id(&self) -> Checksum256 {
        self.id
    }

    /// Height encoded in the head ID.
    pub fn block_num(&self) -> u32 {
        BlockHeader::num_from_id(&self.id)
    }

    /// Last irreversible block from the active producers' implied votes.
    pub fn last_irreversible_block_num(&self) -> u32 {
        self.confirmations.last_irreversible_block_num()
    }

    /// Latest first-stage DPoS proposal.
    pub fn proposed_irreversible_block_num(&self) -> u32 {
        self.confirmations.proposed_irreversible_block_num()
    }

    /// Active producer schedule for selecting the next block signer.
    pub fn active_schedule(&self) -> &ProducerAuthoritySchedule {
        &self.active
    }

    /// Nonempty schedule awaiting promotion and the block at which it was announced.
    pub fn pending_schedule(&self) -> Option<(u32, &ProducerAuthoritySchedule)> {
        self.pending.as_deref().map(|s| (self.pending_height, s))
    }

    /// Active and pending producer schedules as Spring's `active_producers()` and
    /// `pending_producers()` report them on a legacy DPoS head. Once promoted (or never
    /// announced), `pending` keeps the last announced version with an empty producer list.
    pub fn producer_schedules(&self) -> (ProducerAuthoritySchedule, ProducerAuthoritySchedule) {
        let pending = match self.pending_schedule() {
            Some((_, schedule)) => schedule.clone(),
            None => ProducerAuthoritySchedule {
                version: self.pending_version,
                producers: Vec::new(),
            },
        };
        (self.active_schedule().clone(), pending)
    }

    /// Feature digests activated on this branch through the head.
    pub fn activated_protocol_features(&self) -> &BTreeSet<Checksum256> {
        &self.activated
    }

    /// The scheduled producer for an absolute slot, including slots after missed blocks.
    pub fn scheduled_producer(&self, slot: BlockSlot) -> &ProducerAuthority {
        // Genesis and every promotable schedule are nonempty. Genesis validates the timing.
        let producers = &self.active.producers;
        let round = slot.as_u32() / self.timing.blocks_per_round;
        &producers[round as usize % producers.len()]
    }

    /// Authenticate a DPoS-signed candidate, including a transition block, before switching
    /// execution to this parent. This checks the signed transaction root and producer authority,
    /// not the executed proposal, feature queue, votes, finality claims or action receipts.
    /// It never substitutes for full replay.
    pub fn precheck_block(&self, block: &SignedBlock) -> Result<(), LegacyDposError> {
        self.authenticate_header(block, true)?;
        Ok(())
    }

    /// Verify the legacy header, producer signatures and transaction receipt root.
    /// The feature registry supplies this network's recognition policy. WTMSIG eligibility
    /// comes from this branch's signed ancestry. The caller executes the transactions
    /// and validates the signed action root against the resulting action receipts. Read
    /// `execution` from the parent before executing any transactions in this block. The
    /// replay driver consumes a due proposal and preactivations in its child database
    /// transaction only when the complete block is accepted.
    pub fn apply_block(
        &self,
        block: &SignedBlock,
        registry: &FeatureSet,
        execution: LegacyExecutionContext<'_>,
    ) -> Result<Self, LegacyDposError> {
        self.authenticate_block(block, registry, execution, HeaderMode::LegacyOnly)
    }

    fn authenticate_header(
        &self,
        block: &SignedBlock,
        allow_transition: bool,
    ) -> Result<AuthenticatedHeader, LegacyDposError> {
        let header = &block.signed_header.header;
        if header.previous != self.id {
            return Err(LegacyDposError::Previous(self.id));
        }
        let height = self
            .block_num()
            .checked_add(1)
            .ok_or(LegacyDposError::HeightOverflow)?;
        if header.timestamp <= self.timestamp {
            return Err(LegacyDposError::Timestamp);
        }
        let producer = self.scheduled_producer(header.timestamp);
        if producer.producer_name != header.producer {
            return Err(LegacyDposError::Producer {
                expected: producer.producer_name,
                actual: header.producer,
            });
        }
        let wtmsig = self
            .activated
            .contains(&ProtocolFeature::WtmsigBlockSignatures.default_digest());
        let parsed = if allow_transition {
            schedule::parse_transition_header(header, self.active.version, wtmsig)?
        } else {
            schedule::parse_header(header, self.active.version, wtmsig)?
        };
        let additional = schedule::additional_signatures(&block.block_extensions, wtmsig)?;
        // A new announcement changes this block's signing digest. Otherwise the
        // last announced hash survives even after promotion or IF cancellation.
        let pending_hash = parsed
            .schedule
            .as_ref()
            .map_or(&self.pending_hash, |(_, hash)| hash);

        // Before this append the tree contains IDs for heights 1 through parent height - 1.
        let mut count = u64::from(self.block_num() - 1);
        let mut blockroot_nodes = self.blockroot_nodes.clone();
        let root = signing::append_blockroot(&mut count, &mut blockroot_nodes, self.id)?;
        let digest = header.digest()?;
        signing::verify_signatures(
            &signing::signing_digest(&digest, &root, pending_hash),
            &producer.authority,
            &block.signed_header.producer_signature,
            &additional,
            wtmsig,
        )?;
        verify_block_transaction_mroot(block)?;
        let mut id = digest;
        id.0[..4].copy_from_slice(&height.to_be_bytes());
        Ok(AuthenticatedHeader {
            id,
            parsed,
            blockroot_nodes,
            wtmsig,
        })
    }

    fn authenticate_block(
        &self,
        block: &SignedBlock,
        registry: &FeatureSet,
        execution: LegacyExecutionContext<'_>,
        mode: HeaderMode,
    ) -> Result<Self, LegacyDposError> {
        let AuthenticatedHeader {
            id,
            parsed,
            blockroot_nodes,
            wtmsig,
        } = self.authenticate_header(block, matches!(mode, HeaderMode::Replay { .. }))?;
        let height = BlockHeader::num_from_id(&id);
        let header = &block.signed_header.header;
        let (confirmations, promoted) = self.confirmations.advance(
            height,
            header.producer,
            header.confirmed,
            self.active.producers.len(),
            self.pending_schedule(),
        )?;
        let if_genesis = matches!(mode, HeaderMode::Replay { if_genesis: true });
        proposal::validate_announcement(
            // Spring cancels a due announcement when the first finalizer policy
            // is executed. The replay driver must still verify that execution.
            if if_genesis {
                None
            } else {
                execution.proposed_schedule
            },
            parsed.schedule.as_ref().map(|(schedule, _)| schedule),
            confirmations.last_irreversible_block_num(),
            self.pending.is_some(),
            wtmsig,
        )?;
        preactivation::validate_preactivations(
            registry,
            execution.preactivated_features,
            &parsed.activations,
        )?;
        let mut activated = Arc::clone(&self.activated);
        if !parsed.activations.is_empty() {
            registry.validate_header_activations_strict_set(
                self.timing.slot_to_timestamp_us(header.timestamp)?,
                &activated,
                &parsed.activations,
            )?;
            Arc::make_mut(&mut activated).extend(parsed.activations);
        }

        let mut active = Arc::clone(&self.active);
        let mut pending = self.pending.clone();
        if promoted && let Some(promoted_schedule) = pending.take() {
            active = promoted_schedule;
        }
        let mut pending_hash = self.pending_hash;
        let mut pending_version = self.pending_version;
        let mut pending_height = self.pending_height;
        if let Some((proposal, hash)) = parsed.schedule {
            pending_version = proposal.version;
            pending = (!proposal.producers.is_empty()).then(|| Arc::new(proposal));
            pending_hash = hash;
            pending_height = height;
        } else if if_genesis {
            // The first executed finalizer policy cancels unpromoted producers
            // without changing the pending hash used by later DPoS signatures.
            // The replay driver checks execution before accepting this state.
            pending = None;
        }
        Ok(Self {
            id,
            timestamp: header.timestamp,
            timing: self.timing,
            active,
            pending,
            pending_version,
            pending_height,
            pending_hash,
            blockroot_nodes,
            confirmations,
            activated,
        })
    }
}

#[cfg(test)]
mod tests;

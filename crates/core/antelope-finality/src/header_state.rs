//! Full Savanna light-client block-header state machine (`block_header_state.{hpp,cpp}`,
//! `block_state.{hpp,cpp}`, and `controller.cpp:4053-4164`).
//!
//! [`SavannaBlockHeaderState`] bootstraps from either a Spring v8 portable snapshot
//! (`SavannaBootstrapState::from_snapshot_v8_section_bytes`) or a Savanna genesis block
//! (`SavannaBlockHeaderState::from_savanna_genesis`), then verifies consecutive signed
//! block headers and block extensions end-to-end:
//! 1. Header linkage, monotonicity, and `Proper Savanna Block` invariants.
//! 2. Parameterized proposer scheduling (`TimingSpec::blocks_per_round`) and producer
//!    ECDSA K1/R1/WebAuthn signature recovery over `block_id` (`EnforceCanonical`).
//! 3. `qc_claim` monotonicity/redundancy checks and dual-policy BLS12-381 QC verification
//!    via [`verify_qc`] (`SB-01` & `SB-02`).
//! 4. Exact `base_digest` and `finality_digest` (`strong_digest` / `weak_digest`)
//!    computation matching Spring `block_header_state.cpp:15-71` bit-for-bit.
//! 5. Proposer and finalizer policy promotions, protocol-feature activations, and
//!    structurally shared $O(N)$ [`FinalityCore`] two-chain LIB advancement.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use antelope_crypto::{
    CanonicalCheckMode, CryptoBackend, DefaultCryptoBackend, PublicKey, SavannaMerkle,
    SavannaMerkleProof, Signature, savanna_weak_digest, sha256,
};
use antelope_primitives::{
    AdditionalBlockSignaturesExtension, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSlot, Checksum256, CodecError, Extension, FcDecode, FcEncode, FcReader, FcWriter,
    FinalityExtension, FinalityLeafNode, HeaderExtension, IncrementalMerkleTree,
    LegacyProducerSchedule, Name, PqQc, PqQuorumCertificateExtension, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, ProtocolFeatureActivation,
    QuorumCertificateExtension, SavannaValidState, SignedBlockHeader, TimingSpec,
    WIRE_PQ_KEY_HINT_LEN, WirePublicKey, WireSignature,
};
use serde::{Deserialize, Serialize};

use crate::core::FinalityCore;
use crate::engine::{FinalityError, QcClaim};
use crate::qc::{
    ResolvedFinalizerPolicies, ResolvedPqFinalizerPolicies, VerifiedPqQcProof, VerifiedQcProof,
    verify_pq_qc_with_proof, verify_qc_with_proof,
};
use crate::quorum::{FinalizerPolicy, PqFinalizerPolicy};
use crate::safety::BlockRef;

/// Light-header protocol major version (`block_header_state.hpp:13`).
pub const LIGHT_HEADER_PROTOCOL_VERSION_MAJOR: u32 = 1;

/// Light-header protocol minor version (`block_header_state.hpp:14`).
pub const LIGHT_HEADER_PROTOCOL_VERSION_MINOR: u32 = 0;

type PqQcVerifier<'a> = &'a mut dyn FnMut(&PqQc) -> Result<(), FinalityError>;

/// Portable bootstrap state mapping 1-to-1 with Spring `snapshot_block_state_v8`
/// (`libraries/chain/include/eosio/chain/snapshot_detail.hpp:99-139`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavannaBootstrapState {
    /// Canonical block ID of the snapshot head block.
    pub block_id: Checksum256,
    /// Block header at the snapshot head.
    pub header: BlockHeader,
    /// Sorted set of activated protocol feature digests.
    pub activated_protocol_features: BTreeSet<Checksum256>,
    /// Savanna finality core (`links`, `refs`, `genesis_timestamp`).
    pub core: FinalityCore,
    /// Currently active finalizer policy.
    pub active_finalizer_policy: FinalizerPolicy,
    /// Currently active proposer policy.
    pub active_proposer_policy: ProposerPolicy,
    /// Most recently proposed proposer policy awaiting finalization, if any.
    pub latest_proposed_proposer_policy: Option<ProposerPolicy>,
    /// Pending proposer policy scheduled to activate on a future round boundary, if any.
    pub latest_pending_proposer_policy: Option<ProposerPolicy>,
    /// Queue of in-flight `(proposed_block_num, finalizer_policy)` proposals.
    pub proposed_finalizer_policies: Vec<(u32, FinalizerPolicy)>,
    /// Currently pending `(promoted_block_num, finalizer_policy)` during dual-policy transition.
    pub pending_finalizer_policy: Option<(u32, FinalizerPolicy)>,
    /// Historical active finalizer policy at `core.latest_qc_claim().block_num` if different
    /// from `active_finalizer_policy`.
    pub latest_qc_claim_block_active_finalizer_policy: Option<FinalizerPolicy>,
    /// Highest proposed finalizer policy generation seen so far.
    pub finalizer_policy_generation: u32,
    /// `SHA-256(fc::raw::pack(last_pending_finalizer_policy))`.
    pub last_pending_finalizer_policy_digest: Checksum256,
    /// Block slot when the last pending finalizer policy was promoted to pending.
    pub last_pending_finalizer_policy_start_timestamp: BlockSlot,
}

impl SavannaBootstrapState {
    /// Decodes a raw Spring v8 snapshot `block_state` section (`snapshot_block_state_data_v8`,
    /// `snapshot_detail.hpp:141-157, 201-222`) directly into a [`SavannaBootstrapState`].
    pub fn from_snapshot_v8_section_bytes(bytes: &[u8]) -> Result<Self, FinalityError> {
        let mut reader = FcReader::new(bytes);

        // `bs_l: std::optional<snapshot_block_header_state_legacy_v3>`
        let has_legacy = bool::fc_decode(&mut reader)?;
        if has_legacy {
            skip_snapshot_legacy_v3(&mut reader)?;
        }

        // `bs: std::optional<snapshot_block_state_v8>`
        let has_savanna = bool::fc_decode(&mut reader)?;
        if !has_savanna {
            return Err(FinalityError::InvalidBootstrap {
                reason: "v8 snapshot block_state section has no Savanna block_state (legacy chain)"
                    .into(),
            });
        }

        let block_id = Checksum256::fc_decode(&mut reader)?;
        let header = BlockHeader::fc_decode(&mut reader)?;

        let pfa_vec = Option::<Vec<Checksum256>>::fc_decode(&mut reader)?.ok_or_else(|| {
            FinalityError::InvalidBootstrap {
                reason: "snapshot_block_state_v8 missing activated_protocol_features".into(),
            }
        })?;
        let activated_protocol_features: BTreeSet<Checksum256> = pfa_vec.into_iter().collect();

        let core = FinalityCore::fc_decode(&mut reader)?;

        let active_finalizer_policy = Option::<FinalizerPolicy>::fc_decode(&mut reader)?
            .ok_or_else(|| FinalityError::InvalidBootstrap {
                reason: "snapshot_block_state_v8 missing active_finalizer_policy".into(),
            })?;
        let active_proposer_policy =
            Option::<ProposerPolicy>::fc_decode(&mut reader)?.ok_or_else(|| {
                FinalityError::InvalidBootstrap {
                    reason: "snapshot_block_state_v8 missing active_proposer_policy".into(),
                }
            })?;
        let latest_proposed_proposer_policy = Option::<ProposerPolicy>::fc_decode(&mut reader)?;
        let latest_pending_proposer_policy = Option::<ProposerPolicy>::fc_decode(&mut reader)?;

        let raw_proposed = Vec::<(u32, Option<FinalizerPolicy>)>::fc_decode(&mut reader)?;
        let mut proposed_finalizer_policies = Vec::with_capacity(raw_proposed.len());
        for (bn, opt_pol) in raw_proposed {
            let pol = opt_pol.ok_or_else(|| FinalityError::InvalidBootstrap {
                reason: format!("null finalizer policy pointer in proposed queue at block {bn}"),
            })?;
            proposed_finalizer_policies.push((bn, pol));
        }

        let pending_finalizer_policy =
            match Option::<(u32, Option<FinalizerPolicy>)>::fc_decode(&mut reader)? {
                None => None,
                Some((bn, Some(pol))) => Some((bn, pol)),
                Some((bn, None)) => {
                    return Err(FinalityError::InvalidBootstrap {
                        reason: format!("null pending_finalizer_policy pointer at block {bn}"),
                    });
                }
            };

        let latest_qc_claim_block_active_finalizer_policy =
            Option::<FinalizerPolicy>::fc_decode(&mut reader)?;
        let finalizer_policy_generation = u32::fc_decode(&mut reader)?;
        let last_pending_finalizer_policy_digest = Checksum256::fc_decode(&mut reader)?;
        let last_pending_finalizer_policy_start_timestamp = BlockSlot::fc_decode(&mut reader)?;

        // `valid: std::optional<valid_t>` -> `{ incremental_merkle_tree { mask: u64, trees: Vec<Checksum256> }, validation_mroots: Vec<Checksum256> }`
        let has_valid = bool::fc_decode(&mut reader)?;
        if has_valid {
            let _mask = u64::fc_decode(&mut reader)?;
            let _trees = Vec::<Checksum256>::fc_decode(&mut reader)?;
            let _validation_mroots = Vec::<Checksum256>::fc_decode(&mut reader)?;
        }

        if reader.remaining() != 0 {
            return Err(FinalityError::InvalidBootstrap {
                reason: format!(
                    "v8 snapshot block_state section has {} unread trailing bytes",
                    reader.remaining()
                ),
            });
        }

        Ok(Self {
            block_id,
            header,
            activated_protocol_features,
            core,
            active_finalizer_policy,
            active_proposer_policy,
            latest_proposed_proposer_policy,
            latest_pending_proposer_policy,
            proposed_finalizer_policies,
            pending_finalizer_policy,
            latest_qc_claim_block_active_finalizer_policy,
            finalizer_policy_generation,
            last_pending_finalizer_policy_digest,
            last_pending_finalizer_policy_start_timestamp,
        })
    }
}

fn skip_snapshot_legacy_v3(reader: &mut FcReader<'_>) -> Result<(), CodecError> {
    let _block_num = u32::fc_decode(reader)?;
    let _dpos_proposed_irb = u32::fc_decode(reader)?;
    let _dpos_irb = u32::fc_decode(reader)?;
    let _active_schedule = ProducerAuthoritySchedule::fc_decode(reader)?;
    // `incremental_merkle_tree_legacy`: `(_active_nodes)(_node_count)`
    let _active_nodes = Vec::<Checksum256>::fc_decode(reader)?;
    let _node_count = u64::fc_decode(reader)?;
    let _prod_last_produced = Vec::<(Name, u32)>::fc_decode(reader)?;
    let _prod_last_irb = Vec::<(Name, u32)>::fc_decode(reader)?;
    let _valid_signing_auth = BlockSigningAuthority::fc_decode(reader)?;
    let _confirm_count = Vec::<u8>::fc_decode(reader)?;
    let _id = Checksum256::fc_decode(reader)?;
    let _header = SignedBlockHeader::fc_decode(reader)?;
    // `detail::schedule_info`: `(schedule_lib_num)(schedule_hash)(schedule)`
    let _sched_lib_num = u32::fc_decode(reader)?;
    let _sched_hash = Checksum256::fc_decode(reader)?;
    let _sched = ProducerAuthoritySchedule::fc_decode(reader)?;
    let _activated_features = Option::<Vec<Checksum256>>::fc_decode(reader)?;
    let _additional_sigs = Vec::<WireSignature>::fc_decode(reader)?;
    Ok(())
}

/// Input fields for assembling a new Proper Savanna block header via
/// [`SavannaBlockHeaderState::build_next_header_state`] (`block_header_state.cpp:439-485`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHeaderBuildInput {
    /// Wire slot of the block being produced (must strictly exceed parent timestamp).
    pub timestamp: BlockSlot,
    /// Scheduled producer account name for `timestamp`.
    pub producer: Name,
    /// Savanna Merkle root of included transaction receipts.
    pub transaction_mroot: Checksum256,
    /// Best ancestor QC claim (either a newly aggregated QC or repeated parent claim).
    pub qc_claim: QcClaim,
    /// Savanna validation Merkle root at `next_core.latest_qc_claim().block_num` (or zero if genesis).
    pub finality_mroot_claim: Checksum256,
    /// Protocol feature digests activated at the start of this block.
    pub new_protocol_feature_activations: Vec<Checksum256>,
    /// Newly proposed proposer schedule from `set_proposed_producers*`, if any.
    pub new_proposer_policy: Option<ProposerPolicy>,
    /// Newly proposed finalizer policy from `set_finalizers`, if any.
    pub new_finalizer_policy: Option<FinalizerPolicy>,
}

/// Result of applying and verifying one Savanna block header and its block extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedHeader {
    /// Updated [`SavannaBlockHeaderState`] at the newly verified head block.
    pub state: SavannaBlockHeaderState,
    /// Canonical block ID of the newly applied block.
    pub block_id: Checksum256,
    /// Block number of the newly applied block.
    pub block_num: u32,
    /// Strong Savanna finality digest (`compute_finality_digest()`).
    pub strong_digest: Checksum256,
    /// Weak Savanna finality digest (`strong_digest || b"WEAK"`).
    pub weak_digest: [u8; 36],
    /// `true` iff this block carried and passed a BLS12-381 `QuorumCertificateExtension`.
    pub qc_verified: bool,
    /// The verified QC claim when `qc_verified == true`.
    pub verified_qc_claim: Option<QcClaim>,
    /// Previous last irreversible block number before applying this block.
    pub previous_lib: u32,
    /// Updated last irreversible block number after applying this block.
    pub new_lib: u32,
    /// `true` iff `new_lib > previous_lib`.
    pub lib_advanced: bool,
}

/// Verified Savanna light-client block-header state (`eosio::chain::block_header_state`
/// + cached `strong_digest`/`weak_digest` from `block_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavannaBlockHeaderState {
    block_id: Checksum256,
    header: BlockHeader,
    activated_protocol_features: Arc<BTreeSet<Checksum256>>,
    core: FinalityCore,
    active_finalizer_policy: Arc<FinalizerPolicy>,
    active_proposer_policy: Arc<ProposerPolicy>,
    latest_proposed_proposer_policy: Option<Arc<ProposerPolicy>>,
    latest_pending_proposer_policy: Option<Arc<ProposerPolicy>>,
    proposed_finalizer_policies: Vec<(u32, Arc<FinalizerPolicy>)>,
    pending_finalizer_policy: Option<(u32, Arc<FinalizerPolicy>)>,
    latest_qc_claim_block_active_finalizer_policy: Option<Arc<FinalizerPolicy>>,
    finalizer_policy_generation: u32,
    last_pending_finalizer_policy_digest: Checksum256,
    last_pending_finalizer_policy_start_timestamp: BlockSlot,
    strong_digest: Checksum256,
    weak_digest: [u8; 36],
}

impl SavannaBlockHeaderState {
    /// Bootstraps a [`SavannaBlockHeaderState`] from a [`SavannaBootstrapState`]
    /// (e.g. decoded from a Spring v8 portable snapshot).
    pub fn from_bootstrap(bootstrap: SavannaBootstrapState) -> Result<Self, FinalityError> {
        let computed_id = bootstrap.header.block_id()?;
        if computed_id != bootstrap.block_id {
            return Err(FinalityError::InvalidBootstrap {
                reason: format!(
                    "bootstrap block_id {} does not match header.block_id() {}",
                    bootstrap.block_id, computed_id
                ),
            });
        }
        let header_bn = bootstrap.header.block_num();
        if bootstrap.core.current_block_num() != header_bn {
            return Err(FinalityError::InvalidBootstrap {
                reason: format!(
                    "bootstrap core.current_block_num() {} != header.block_num() {header_bn}",
                    bootstrap.core.current_block_num()
                ),
            });
        }
        bootstrap.header.validate_and_extract_header_extensions()?;
        bootstrap.active_finalizer_policy.validate()?;
        if let Some((_, pending)) = &bootstrap.pending_finalizer_policy {
            pending.validate()?;
        }
        if bootstrap
            .active_proposer_policy
            .proposer_schedule
            .producers
            .is_empty()
        {
            return Err(FinalityError::InvalidBootstrap {
                reason: "bootstrap active_proposer_policy has empty producer schedule".into(),
            });
        }

        let mut state = Self {
            block_id: bootstrap.block_id,
            header: bootstrap.header,
            activated_protocol_features: Arc::new(bootstrap.activated_protocol_features),
            core: bootstrap.core,
            active_finalizer_policy: Arc::new(bootstrap.active_finalizer_policy),
            active_proposer_policy: Arc::new(bootstrap.active_proposer_policy),
            latest_proposed_proposer_policy: bootstrap
                .latest_proposed_proposer_policy
                .map(Arc::new),
            latest_pending_proposer_policy: bootstrap.latest_pending_proposer_policy.map(Arc::new),
            proposed_finalizer_policies: bootstrap
                .proposed_finalizer_policies
                .into_iter()
                .map(|(bn, pol)| (bn, Arc::new(pol)))
                .collect(),
            pending_finalizer_policy: bootstrap
                .pending_finalizer_policy
                .map(|(bn, pol)| (bn, Arc::new(pol))),
            latest_qc_claim_block_active_finalizer_policy: bootstrap
                .latest_qc_claim_block_active_finalizer_policy
                .map(Arc::new),
            finalizer_policy_generation: bootstrap.finalizer_policy_generation,
            last_pending_finalizer_policy_digest: bootstrap.last_pending_finalizer_policy_digest,
            last_pending_finalizer_policy_start_timestamp: bootstrap
                .last_pending_finalizer_policy_start_timestamp,
            strong_digest: Checksum256::ZERO,
            weak_digest: [0u8; 36],
        };

        let strong = state.compute_finality_digest()?;
        state.strong_digest = strong;
        state.weak_digest = savanna_weak_digest(&strong);
        Ok(state)
    }

    /// Bootstraps directly from a Savanna genesis transition block (`block_state::create_if_genesis_block`,
    /// `block_state.cpp:132-165`).
    pub fn from_savanna_genesis(
        header: BlockHeader,
        activated_protocol_features: BTreeSet<Checksum256>,
        active_schedule: ProducerAuthoritySchedule,
    ) -> Result<Self, FinalityError> {
        let block_id = header.block_id()?;
        let f_ext = header.extract_finality_extension()?.ok_or_else(|| {
            FinalityError::InvalidBootstrap {
                reason: "Savanna genesis header missing FinalityExtension".into(),
            }
        })?;
        let fin_diff =
            f_ext
                .new_finalizer_policy_diff
                .ok_or_else(|| FinalityError::InvalidBootstrap {
                    reason: "Savanna genesis FinalityExtension missing new_finalizer_policy_diff"
                        .into(),
                })?;
        let active_finalizer_policy = FinalizerPolicy::default().apply_diff(&fin_diff)?;
        active_finalizer_policy.validate()?;
        let last_pending_finalizer_policy_digest = active_finalizer_policy.digest()?;
        let core = FinalityCore::create_for_genesis_block(block_id, header.timestamp);

        let bootstrap = SavannaBootstrapState {
            block_id,
            header: header.clone(),
            activated_protocol_features,
            core,
            active_finalizer_policy,
            active_proposer_policy: ProposerPolicy {
                proposal_time: BlockSlot::ZERO,
                proposer_schedule: active_schedule,
            },
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: Vec::new(),
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: None,
            finalizer_policy_generation: 1,
            last_pending_finalizer_policy_digest,
            last_pending_finalizer_policy_start_timestamp: header.timestamp,
        };
        Self::from_bootstrap(bootstrap)
    }

    /// Advances IF-genesis or transitional state with a legacy-format transitional header.
    ///
    /// The caller must first authenticate the header and legacy producer signatures, transaction
    /// receipt root, feature activations, and executed action receipts using legacy chain state.
    /// `activated_protocol_features` is that branch's authenticated set through this block.
    /// This does not verify Savanna signatures or treat the legacy action root as a finality root.
    pub fn advance_authenticated_transition(
        &self,
        header: &BlockHeader,
        activated_protocol_features: &BTreeSet<Checksum256>,
    ) -> Result<Self, FinalityError> {
        if self.header.is_proper_svnn_block() || header.is_proper_svnn_block() {
            return Err(FinalityError::InvalidTransition {
                reason: "authenticated transition cannot follow or accept a Proper Savanna block",
            });
        }
        let block_num = header.block_num();
        if header.previous != self.block_id || self.block_num().checked_add(1) != Some(block_num) {
            return Err(FinalityError::InvalidLinkage {
                expected_previous: self.block_id,
                actual_previous: header.previous,
            });
        }
        if header.timestamp <= self.timestamp() {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: self.timestamp(),
                block_slot: header.timestamp,
            });
        }

        // The legacy verifier has already checked ordering, uniqueness, and other extensions.
        let extension = header.extract_finality_extension()?.ok_or_else(|| {
            FinalityError::InvalidExtension {
                block_num,
                reason: "transitional block missing FinalityExtension".into(),
            }
        })?;
        if extension.new_finalizer_policy_diff.is_some()
            || extension.new_proposer_policy_diff.is_some()
        {
            return Err(FinalityError::InvalidExtension {
                block_num,
                reason: "transitional block after IF genesis cannot contain policy diffs".into(),
            });
        }
        let claim = QcClaim::from(extension.qc_claim);
        if claim.is_strong
            || claim != self.latest_qc_claim()
            || !self.core.is_genesis_block_num(claim.block_num)
            || claim != self.extract_prev_qc_claim()?
        {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: "transitional block must repeat the parent block's weak IF-genesis claim"
                    .into(),
            });
        }
        if self.latest_proposed_proposer_policy.is_some()
            || self.latest_pending_proposer_policy.is_some()
            || !self.proposed_finalizer_policies.is_empty()
            || self.pending_finalizer_policy.is_some()
            || self.latest_qc_claim_block_active_finalizer_policy.is_some()
        {
            return Err(FinalityError::InvalidTransition {
                reason: "authenticated transition requires unchanged IF-genesis policies",
            });
        }

        // Spring's finish_next advances the core with the parent's cached digest. There are
        // no policies to promote before the first Proper Savanna block.
        let core = self.core.next(self.make_block_ref(), claim)?;
        let mut next = Self {
            block_id: header.block_id()?,
            header: header.clone(),
            activated_protocol_features: if activated_protocol_features
                == self.activated_protocol_features()
            {
                Arc::clone(&self.activated_protocol_features)
            } else {
                Arc::new(activated_protocol_features.clone())
            },
            core,
            active_finalizer_policy: Arc::clone(&self.active_finalizer_policy),
            active_proposer_policy: Arc::clone(&self.active_proposer_policy),
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: Vec::new(),
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: None,
            finalizer_policy_generation: self.finalizer_policy_generation,
            last_pending_finalizer_policy_digest: self.last_pending_finalizer_policy_digest,
            last_pending_finalizer_policy_start_timestamp: self
                .last_pending_finalizer_policy_start_timestamp,
            strong_digest: Checksum256::ZERO,
            weak_digest: [0; 36],
        };
        next.strong_digest = next.compute_finality_digest()?;
        next.weak_digest = savanna_weak_digest(&next.strong_digest);
        Ok(next)
    }

    /// Returns the canonical block ID of this state's block.
    #[must_use]
    pub const fn block_id(&self) -> Checksum256 {
        self.block_id
    }

    /// Returns the block number of this state's block.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.header.block_num()
    }

    /// Returns the wire block slot of this state's block.
    #[must_use]
    pub const fn timestamp(&self) -> BlockSlot {
        self.header.timestamp
    }

    /// Returns the block header.
    #[must_use]
    pub const fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Returns the structurally shared [`FinalityCore`].
    #[must_use]
    pub const fn core(&self) -> &FinalityCore {
        &self.core
    }

    /// Returns the cached strong Savanna finality digest (`compute_finality_digest()`).
    #[must_use]
    pub const fn strong_digest(&self) -> Checksum256 {
        self.strong_digest
    }

    /// Returns the cached 36-byte weak Savanna finality digest (`strong_digest || b"WEAK"`).
    #[must_use]
    pub const fn weak_digest(&self) -> &[u8; 36] {
        &self.weak_digest
    }

    /// Returns the current last irreversible (final) block number.
    #[must_use]
    pub fn last_final_block_num(&self) -> u32 {
        self.core.last_final_block_num()
    }

    /// Returns the latest QC claim recorded in `self.core`.
    #[must_use]
    pub fn latest_qc_claim(&self) -> QcClaim {
        self.core.latest_qc_claim()
    }

    /// Returns the active [`FinalizerPolicy`].
    #[must_use]
    pub fn active_finalizer_policy(&self) -> &FinalizerPolicy {
        &self.active_finalizer_policy
    }

    /// Returns the pending `(promoted_block_num, FinalizerPolicy)` during a dual-policy transition.
    #[must_use]
    pub fn pending_finalizer_policy(&self) -> Option<(u32, &FinalizerPolicy)> {
        self.pending_finalizer_policy
            .as_ref()
            .map(|(bn, p)| (*bn, p.as_ref()))
    }

    /// Returns the active [`ProposerPolicy`].
    #[must_use]
    pub fn active_proposer_policy(&self) -> &ProposerPolicy {
        &self.active_proposer_policy
    }

    /// Returns the highest proposed finalizer policy generation observed so far.
    #[must_use]
    pub const fn finalizer_policy_generation(&self) -> u32 {
        self.finalizer_policy_generation
    }

    /// Returns `true` iff a child descending from `self` needs a `QuorumCertificateExtension`
    /// carrying `qc_claim` (`block_header_state.hpp:195`: `qc_claim > core.latest_qc_claim()`).
    #[must_use]
    pub fn is_qc_claim_needed(&self, qc_claim: QcClaim) -> bool {
        qc_claim > self.core.latest_qc_claim()
    }

    /// Computes Spring's exact Savanna fork-choice tuple `(latest_qc_block_timestamp, timestamp,
    /// block_id)` (`libraries/chain/fork_database.cpp:68-75`). Larger tuples win.
    #[must_use]
    pub fn fork_choice_key(&self) -> (BlockSlot, BlockSlot, Checksum256) {
        (
            self.core.latest_qc_block_timestamp(),
            self.timestamp(),
            self.block_id,
        )
    }

    /// Returns `true` iff `self` beats `other` under Spring's Savanna `by_best_branch_if_t`
    /// ordering (`fork_database.cpp:68-75`).
    #[must_use]
    pub fn is_better_fork_than(&self, other: &Self) -> bool {
        self.fork_choice_key() > other.fork_choice_key()
    }

    /// Computes `finality_mroot_claim` (`header.action_mroot`) for a child block carrying
    /// `qc_claim`, matching Spring `block_state::get_finality_mroot_claim`
    /// (`libraries/chain/block_state.cpp:328-352`).
    pub fn finality_mroot_claim_for(
        &self,
        valid_state: &SavannaValidState,
        qc_claim: QcClaim,
    ) -> Result<Checksum256, FinalityError> {
        let next_meta = self.core.next_metadata(qc_claim)?;
        if self
            .core
            .is_genesis_block_num(next_meta.latest_qc_claim_block_num)
        {
            return Ok(Checksum256::ZERO);
        }
        let low = self.core.last_final_block_num();
        let target = next_meta.latest_qc_claim_block_num;
        let offset = target
            .checked_sub(low)
            .ok_or_else(|| FinalityError::InvalidQcClaim {
                block_num: self.block_num().saturating_add(1),
                reason: format!(
                    "latest_qc_claim_block_num {target} below validation window start {low}"
                ),
            })? as usize;
        valid_state
            .validation_mroots
            .get(offset)
            .copied()
            .ok_or_else(|| FinalityError::InvalidQcClaim {
                block_num: self.block_num().saturating_add(1),
                reason: format!(
                    "latest_qc_claim_block_num {target} exceeds validation_mroots window [{low}..{})",
                    low.saturating_add(valid_state.validation_mroots.len() as u32)
                ),
            })
    }

    /// Returns the sorted set of activated protocol feature digests.
    #[must_use]
    pub fn activated_protocol_features(&self) -> &BTreeSet<Checksum256> {
        &self.activated_protocol_features
    }

    /// Exports this state back into a serializable [`SavannaBootstrapState`].
    #[must_use]
    pub fn to_bootstrap(&self) -> SavannaBootstrapState {
        SavannaBootstrapState {
            block_id: self.block_id,
            header: self.header.clone(),
            activated_protocol_features: (*self.activated_protocol_features).clone(),
            core: self.core.clone(),
            active_finalizer_policy: (*self.active_finalizer_policy).clone(),
            active_proposer_policy: (*self.active_proposer_policy).clone(),
            latest_proposed_proposer_policy: self
                .latest_proposed_proposer_policy
                .as_deref()
                .cloned(),
            latest_pending_proposer_policy: self.latest_pending_proposer_policy.as_deref().cloned(),
            proposed_finalizer_policies: self
                .proposed_finalizer_policies
                .iter()
                .map(|(bn, p)| (*bn, (**p).clone()))
                .collect(),
            pending_finalizer_policy: self
                .pending_finalizer_policy
                .as_ref()
                .map(|(bn, p)| (*bn, (**p).clone())),
            latest_qc_claim_block_active_finalizer_policy: self
                .latest_qc_claim_block_active_finalizer_policy
                .as_deref()
                .cloned(),
            finalizer_policy_generation: self.finalizer_policy_generation,
            last_pending_finalizer_policy_digest: self.last_pending_finalizer_policy_digest,
            last_pending_finalizer_policy_start_timestamp: self
                .last_pending_finalizer_policy_start_timestamp,
        }
    }

    /// Constructs the [`BlockRef`] for `self` using cached `strong_digest`
    /// (`block_state.hpp:132-135`).
    #[must_use]
    pub fn make_block_ref(&self) -> BlockRef {
        BlockRef::new(
            self.block_id,
            self.timestamp(),
            self.strong_digest,
            self.active_finalizer_policy.generation,
            self.pending_finalizer_policy
                .as_ref()
                .map_or(0, |(_, p)| p.generation),
        )
    }

    /// Returns the last proposed finalizer policy, falling back to pending, then active
    /// (`block_header_state.cpp:126-133`).
    #[must_use]
    pub fn last_proposed_finalizer_policy(&self) -> &FinalizerPolicy {
        if let Some((_, last)) = self.proposed_finalizer_policies.last() {
            last
        } else if let Some((_, pending)) = &self.pending_finalizer_policy {
            pending
        } else {
            &self.active_finalizer_policy
        }
    }

    /// Returns the pending finalizer policy if present, else the active finalizer policy
    /// (`block_header_state.cpp:137-142`).
    #[must_use]
    pub fn last_pending_finalizer_policy(&self) -> &FinalizerPolicy {
        if let Some((_, pending)) = &self.pending_finalizer_policy {
            pending
        } else {
            &self.active_finalizer_policy
        }
    }

    /// Returns a scheduled, pending proposer policy before its activation.
    #[must_use]
    pub fn pending_proposer_policy(&self) -> Option<&ProposerPolicy> {
        self.latest_pending_proposer_policy.as_deref()
    }

    /// Returns the last proposed proposer policy, falling back to pending, then active
    /// (`block_header_state.cpp:206-215`).
    #[must_use]
    pub fn last_proposed_proposer_policy(&self) -> &ProposerPolicy {
        if let Some(proposed) = &self.latest_proposed_proposer_policy {
            proposed
        } else if let Some(pending) = &self.latest_pending_proposer_policy {
            pending
        } else {
            &self.active_proposer_policy
        }
    }

    /// Returns `header.action_mroot` for Proper Savanna Blocks, or `Checksum256::ZERO`
    /// for transition/genesis blocks (`block_header_state.hpp:164`).
    #[must_use]
    pub const fn finality_mroot(&self) -> Checksum256 {
        if self.header.is_proper_svnn_block() {
            self.header.action_mroot
        } else {
            Checksum256::ZERO
        }
    }

    /// Computes exact Spring `block_header_state::compute_base_digest()`
    /// (`block_header_state.cpp:15-37`).
    pub fn compute_base_digest(&self) -> Result<Checksum256, FinalityError> {
        let mut writer = FcWriter::new();

        // 1. header
        self.header.fc_encode(&mut writer)?;
        // 2. core.pack_for_digest()
        self.core.pack_for_digest(&mut writer)?;

        // 3. proposed_finalizer_policies: std::vector<std::pair<block_num_type, shared_ptr<finalizer_policy>>>
        let prop_len = u32::try_from(self.proposed_finalizer_policies.len()).map_err(|_| {
            CodecError::ArrayTooLarge {
                len: self.proposed_finalizer_policies.len(),
            }
        })?;
        writer.write_varuint32(prop_len);
        for (bn, pol) in &self.proposed_finalizer_policies {
            bn.fc_encode(&mut writer)?;
            true.fc_encode(&mut writer)?; // non-null shared_ptr prefix
            pol.fc_encode(&mut writer)?;
        }

        // 4. pending_finalizer_policy: std::optional<std::pair<block_num_type, shared_ptr<finalizer_policy>>>
        match &self.pending_finalizer_policy {
            None => false.fc_encode(&mut writer)?,
            Some((bn, pol)) => {
                true.fc_encode(&mut writer)?; // std::optional engaged
                bn.fc_encode(&mut writer)?;
                true.fc_encode(&mut writer)?; // non-null shared_ptr prefix
                pol.fc_encode(&mut writer)?;
            }
        }

        // 5. *active_proposer_policy (dereferenced — NO bool prefix!)
        self.active_proposer_policy.fc_encode(&mut writer)?;

        // 6. latest_proposed_proposer_policy (shared_ptr -> bool + optional)
        match &self.latest_proposed_proposer_policy {
            None => false.fc_encode(&mut writer)?,
            Some(pol) => {
                true.fc_encode(&mut writer)?;
                pol.fc_encode(&mut writer)?;
            }
        }

        // 7. latest_pending_proposer_policy (shared_ptr -> bool + optional)
        match &self.latest_pending_proposer_policy {
            None => false.fc_encode(&mut writer)?,
            Some(pol) => {
                true.fc_encode(&mut writer)?;
                pol.fc_encode(&mut writer)?;
            }
        }

        // 8. *activated_protocol_features (dereferenced flat_set<digest_type> sorted ascending byte-wise)
        let feat_len = u32::try_from(self.activated_protocol_features.len()).map_err(|_| {
            CodecError::ArrayTooLarge {
                len: self.activated_protocol_features.len(),
            }
        })?;
        writer.write_varuint32(feat_len);
        for digest in self.activated_protocol_features.iter() {
            digest.fc_encode(&mut writer)?;
        }

        Ok(sha256(&writer.into_bytes()))
    }

    /// Computes exact Spring `level_2_commitments_t` digest (`block_header_state.cpp:41-61`),
    /// which is committed alongside `(major=1, minor=0, active_gen, last_pending_gen, finality_mroot)`
    /// inside [`compute_finality_digest_v1`].
    pub fn compute_l2_commitments_digest(&self) -> Result<Checksum256, FinalityError> {
        let latest_qc_claim_block_num = self.core.latest_qc_claim().block_num;
        let latest_qc_claim_finality_digest = self.core.latest_qc_claim_finality_digest();
        let latest_qc_claim_timestamp = self.core.latest_qc_claim_timestamp();
        let reversible_blocks_mroot = self.core.get_reversible_blocks_mroot()?;
        let base_digest = self.compute_base_digest()?;

        // level_3_commitments_t
        let mut l3 = FcWriter::new();
        reversible_blocks_mroot.fc_encode(&mut l3)?;
        latest_qc_claim_block_num.fc_encode(&mut l3)?;
        latest_qc_claim_finality_digest.fc_encode(&mut l3)?;
        latest_qc_claim_timestamp.fc_encode(&mut l3)?;
        self.timestamp().fc_encode(&mut l3)?;
        base_digest.fc_encode(&mut l3)?;
        let l3_commitments_digest = sha256(&l3.into_bytes());

        // level_2_commitments_t
        let mut l2 = FcWriter::new();
        self.last_pending_finalizer_policy_digest
            .fc_encode(&mut l2)?;
        self.last_pending_finalizer_policy_start_timestamp
            .fc_encode(&mut l2)?;
        l3_commitments_digest.fc_encode(&mut l2)?;
        Ok(sha256(&l2.into_bytes()))
    }

    /// Computes exact Spring `block_header_state::compute_finality_digest()`
    /// (`block_header_state.cpp:39-71`).
    pub fn compute_finality_digest(&self) -> Result<Checksum256, FinalityError> {
        let l2_commitments_digest = self.compute_l2_commitments_digest()?;
        compute_finality_digest_v1(
            self.active_finalizer_policy.generation,
            self.last_pending_finalizer_policy().generation,
            self.finality_mroot(),
            l2_commitments_digest,
        )
    }

    /// Resolves the active (and optional pending) finalizer policies applicable to `block_num`
    /// (`core.latest_qc_claim().block_num <= block_num <= self.block_num()`), matching
    /// `block_state::get_finalizer_policies` (`block_state.hpp:192-196`, `block_header_state.cpp:148-189`).
    pub fn get_finalizer_policies(
        &self,
        block_num: u32,
    ) -> Result<ResolvedFinalizerPolicies, FinalityError> {
        let min_bn = self.core.latest_qc_claim().block_num;
        let max_bn = self.block_num();
        if block_num < min_bn || block_num > max_bn {
            return Err(FinalityError::InvalidPolicy {
                block_num,
                reason: format!(
                    "target block_num {block_num} outside QC policy window [{min_bn}, {max_bn}]"
                ),
            });
        }
        if block_num == max_bn {
            let self_ref = self.make_block_ref();
            self.get_finalizer_policies_for_ref(&self_ref)
        } else {
            let ancestor_ref = self.core.get_block_reference(block_num)?;
            self.get_finalizer_policies_for_ref(ancestor_ref)
        }
    }

    fn get_finalizer_policies_for_ref(
        &self,
        block_ref: &BlockRef,
    ) -> Result<ResolvedFinalizerPolicies, FinalityError> {
        let active_gen = block_ref.active_policy_generation;
        if active_gen == 0 {
            return Err(FinalityError::InvalidPolicy {
                block_num: block_ref.block_num,
                reason: "block_ref active_policy_generation cannot be 0".into(),
            });
        }

        let active_policy = if self.active_finalizer_policy.generation == active_gen {
            Arc::clone(&self.active_finalizer_policy)
        } else {
            match &self.latest_qc_claim_block_active_finalizer_policy {
                Some(pol) if pol.generation == active_gen => Arc::clone(pol),
                _ => {
                    return Err(FinalityError::InvalidPolicy {
                        block_num: block_ref.block_num,
                        reason: format!(
                            "cannot resolve active finalizer policy generation {active_gen}"
                        ),
                    });
                }
            }
        };

        let pending_gen = block_ref.pending_policy_generation;
        let pending_policy = if pending_gen == 0 {
            None
        } else if pending_gen == self.active_finalizer_policy.generation {
            Some(Arc::clone(&self.active_finalizer_policy))
        } else {
            match &self.pending_finalizer_policy {
                Some((_, pol)) if pol.generation == pending_gen => Some(Arc::clone(pol)),
                _ => {
                    return Err(FinalityError::InvalidPolicy {
                        block_num: block_ref.block_num,
                        reason: format!(
                            "cannot resolve pending finalizer policy generation {pending_gen}"
                        ),
                    });
                }
            }
        };

        Ok(ResolvedFinalizerPolicies {
            finality_digest: block_ref.finality_digest,
            active_policy,
            pending_policy,
        })
    }

    fn get_active_finalizer_policy_generation(&self, num: u32) -> Result<u32, FinalityError> {
        if num == self.block_num() {
            Ok(self.active_finalizer_policy.generation)
        } else {
            Ok(self.core.get_block_reference(num)?.active_policy_generation)
        }
    }

    /// Computes the active [`ProposerPolicy`] for a child block at `next_block_timestamp`,
    /// parameterized by `timing.blocks_per_round` (`block_header_state.cpp:74-103`).
    pub fn active_proposer_policy_for_block_at(
        &self,
        next_block_timestamp: BlockSlot,
        timing: &TimingSpec,
    ) -> Result<&Arc<ProposerPolicy>, FinalityError> {
        timing.validate()?;
        if next_block_timestamp <= self.timestamp() {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: self.timestamp(),
                block_slot: next_block_timestamp,
            });
        }

        let bpr = timing.blocks_per_round;
        if in_same_round(next_block_timestamp, self.timestamp(), bpr) {
            return Ok(&self.active_proposer_policy);
        }

        if self.latest_proposed_proposer_policy.is_none()
            && self.latest_pending_proposer_policy.is_none()
        {
            return Ok(&self.active_proposer_policy);
        }

        let last_final_ts = self.core.last_final_block_timestamp();
        let prior_round_start = prior_round_start_slot(self.timestamp(), bpr);

        if let (Some(proposed), Some(prior_start)) =
            (&self.latest_proposed_proposer_policy, prior_round_start)
            && proposed.proposal_time.as_u32() < prior_start
            && proposed.proposal_time <= last_final_ts
        {
            return Ok(proposed);
        }

        if let Some(pending) = &self.latest_pending_proposer_policy
            && pending.proposal_time <= last_final_ts
        {
            return Ok(pending);
        }

        Ok(&self.active_proposer_policy)
    }

    /// Resolves the scheduled [`ProducerAuthority`] for a child block at `next_block_timestamp`
    /// (`block_header_state.cpp:110-112`, parameterized by `timing.blocks_per_round`).
    pub fn producer_for_block_at(
        &self,
        next_block_timestamp: BlockSlot,
        timing: &TimingSpec,
    ) -> Result<&ProducerAuthority, FinalityError> {
        let policy = self.active_proposer_policy_for_block_at(next_block_timestamp, timing)?;
        scheduled_producer(
            &policy.proposer_schedule.producers,
            next_block_timestamp,
            timing.blocks_per_round,
            self.block_num().saturating_add(1),
        )
    }

    /// Validates and applies a consecutive Proper Savanna signed block header + block
    /// extensions against `self`, verifying producer ECDSA signatures, `qc_claim` rules,
    /// BLS12-381 QC aggregate signatures, policy transitions, and two-chain LIB advancement.
    pub fn apply_block_header(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
    ) -> Result<AppliedHeader, FinalityError> {
        self.apply_block_header_with_feature_validator_and_verified_qc(
            block,
            block_extensions,
            timing,
            None,
            |_, _, _| Ok(()),
        )
    }

    /// Validates and applies a consecutive Proper Savanna signed block header + block
    /// extensions against `self`, optionally reusing a cryptographically-bound
    /// [`VerifiedQcProof`] to avoid redundant BLS12-381 pairing verification when all 5 bound
    /// consensus inputs match (always running `verify_qc_basic` and falling back fail-closed to
    /// full BLS verification on any mismatch).
    pub fn apply_block_header_with_verified_qc(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
        verified_qc: Option<&VerifiedQcProof>,
    ) -> Result<AppliedHeader, FinalityError> {
        self.apply_block_header_with_feature_validator_and_verified_qc(
            block,
            block_extensions,
            timing,
            verified_qc,
            |_, _, _| Ok(()),
        )
    }

    /// Validates and applies a consecutive Proper Savanna signed block header + block
    /// extensions against `self`, invoking `validate_features(timestamp, currently_activated,
    /// new_protocol_features)` matching Spring `block_header_state` (`controller.cpp:4295-4304`).
    pub fn apply_block_header_with_feature_validator<F>(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
        validate_features: F,
    ) -> Result<AppliedHeader, FinalityError>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
    {
        self.apply_block_header_with_feature_validator_and_verified_qc(
            block,
            block_extensions,
            timing,
            None,
            validate_features,
        )
    }

    /// Validates and applies a consecutive Proper Savanna signed block header + block
    /// Verifies and applies one consecutive Proper Savanna [`SignedBlockHeader`] and block
    /// extensions against `self`, combining protocol-feature activation validation with an
    /// optional cryptographically-bound [`VerifiedQcProof`] fast path (fail-closed on any
    /// mismatch; [`verify_qc_basic`](crate::verify_qc_basic) always executes synchronously).
    pub fn apply_block_header_with_feature_validator_and_verified_qc<F>(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
        verified_qc: Option<&VerifiedQcProof>,
        validate_features: F,
    ) -> Result<AppliedHeader, FinalityError>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
    {
        self.apply_block_header_inner(
            block,
            block_extensions,
            timing,
            verified_qc,
            None,
            validate_features,
        )
    }

    /// Verifies and applies one consecutive Proper Savanna [`SignedBlockHeader`] and block
    /// extensions against `self` with an optional post-quantum [`PqQc`] verifier closure
    /// (ONLY passed when `PQ_SAVANNA_FINALITY` is active!).
    ///
    /// When `pq_qc_verifier` is `Some`, blocks may attach `BlockExtension::PqQuorumCertificate`
    /// (ID 4) instead of `BlockExtension::QuorumCertificate` (ID 3) (never both in the same
    /// block), advancing `FinalityCore`, 2-chain LIB, and `finality_mroot_claim` identically.
    pub fn apply_block_header_with_feature_validator_and_pq_qc<F, P>(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
        verified_qc: Option<&VerifiedQcProof>,
        mut pq_qc_verifier: P,
        validate_features: F,
    ) -> Result<AppliedHeader, FinalityError>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
        P: FnMut(&PqQc) -> Result<(), FinalityError>,
    {
        self.apply_block_header_inner(
            block,
            block_extensions,
            timing,
            verified_qc,
            Some(&mut pq_qc_verifier),
            validate_features,
        )
    }

    fn apply_block_header_inner<F>(
        &self,
        block: &SignedBlockHeader,
        block_extensions: &[Extension],
        timing: &TimingSpec,
        verified_qc: Option<&VerifiedQcProof>,
        mut pq_qc_verifier: Option<PqQcVerifier<'_>>,
        mut validate_features: F,
    ) -> Result<AppliedHeader, FinalityError>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
    {
        timing.validate()?;

        let header = &block.header;
        let block_num = header.block_num();

        // 1. Proper Savanna block & linkage checks.
        if !header.is_proper_svnn_block() {
            return Err(FinalityError::NotProperSavannaBlock {
                block_num,
                schedule_version: header.schedule_version,
            });
        }
        if header.previous != self.block_id {
            return Err(FinalityError::InvalidLinkage {
                expected_previous: self.block_id,
                actual_previous: header.previous,
            });
        }
        if self.block_num().checked_add(1) != Some(block_num) {
            return Err(FinalityError::InvalidLinkage {
                expected_previous: self.block_id,
                actual_previous: header.previous,
            });
        }
        if header.timestamp <= self.timestamp() {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: self.timestamp(),
                block_slot: header.timestamp,
            });
        }
        if header.new_producers.is_some() {
            return Err(FinalityError::InvalidExtension {
                block_num,
                reason: "legacy new_producers field must be None on Savanna blocks".into(),
            });
        }

        // 2. Validate & decode header extensions and signed-block extensions.
        let header_exts = header
            .validate_and_extract_header_extensions()
            .map_err(|e| FinalityError::InvalidExtension {
                block_num,
                reason: e.to_string(),
            })?;
        let decoded_block_exts = decode_and_validate_block_extensions(block_num, block_extensions)?;

        let mut new_protocol_features: Vec<Checksum256> = Vec::new();
        let mut finality_ext: Option<FinalityExtension> = None;
        for ext in header_exts {
            match ext {
                HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                    protocol_features,
                }) => {
                    new_protocol_features = protocol_features;
                }
                HeaderExtension::Finality(f) => {
                    finality_ext = Some(f);
                }
                HeaderExtension::ProducerScheduleChange(_) => {
                    return Err(FinalityError::InvalidExtension {
                        block_num,
                        reason:
                            "legacy ProducerScheduleChange extension unexpected on Savanna block"
                                .into(),
                    });
                }
            }
        }
        let f_ext = finality_ext.ok_or_else(|| FinalityError::InvalidExtension {
            block_num,
            reason: "Proper Savanna block missing FinalityExtension (ID 2)".into(),
        })?;

        // 2b. Validate header `protocol_feature_activation` digests (`controller.cpp:3692-3742, 4295-4304`).
        if !new_protocol_features.is_empty() {
            let mut seen_in_block = BTreeSet::new();
            for &digest in &new_protocol_features {
                if !seen_in_block.insert(digest) {
                    return Err(FinalityError::InvalidExtension {
                        block_num,
                        reason: format!(
                            "duplicate protocol feature activation in block header: {digest}"
                        ),
                    });
                }
                if self.activated_protocol_features.contains(&digest) {
                    return Err(FinalityError::InvalidExtension {
                        block_num,
                        reason: format!(
                            "protocol feature with digest '{digest}' has already been activated"
                        ),
                    });
                }
            }
        }
        // Spring `block_header_state.cpp:514`: `validator( timestamp(), ... )` validates
        // `earliest_allowed_activation_time` against the PARENT block timestamp (`self.timestamp()`).
        validate_features(
            self.timestamp(),
            &self.activated_protocol_features,
            &new_protocol_features,
        )
        .map_err(|reason| FinalityError::InvalidExtension { block_num, reason })?;

        let mut additional_signatures: Vec<WireSignature> = Vec::new();
        let mut qc_ext: Option<QuorumCertificateExtension> = None;
        let mut pq_qc_ext: Option<PqQuorumCertificateExtension> = None;
        for ext in decoded_block_exts {
            match ext {
                BlockExtension::AdditionalBlockSignatures(AdditionalBlockSignaturesExtension {
                    signatures,
                }) => {
                    additional_signatures = signatures;
                }
                BlockExtension::QuorumCertificate(boxed) => {
                    qc_ext = Some(*boxed);
                }
                BlockExtension::PqQuorumCertificate(boxed) => {
                    if pq_qc_verifier.is_none() {
                        return Err(FinalityError::InvalidExtension {
                            block_num,
                            reason: "PQ quorum certificate extension requires PQ_SAVANNA_FINALITY activation"
                                .to_owned(),
                        });
                    }
                    pq_qc_ext = Some(*boxed);
                }
            }
        }
        if qc_ext.is_some() && pq_qc_ext.is_some() {
            return Err(FinalityError::InvalidExtension {
                block_num,
                reason: "block cannot carry both QuorumCertificate (ID 3) and PqQuorumCertificate (ID 4)"
                    .to_owned(),
            });
        }

        // 3. Scheduled producer & producer signature verification over `new_block_id` (`block_state.cpp:14-57`).
        let scheduled = self.producer_for_block_at(header.timestamp, timing)?;
        if header.producer != scheduled.producer_name {
            return Err(FinalityError::WrongProducer {
                expected: scheduled.producer_name,
                actual: header.producer,
            });
        }

        let new_block_id = header.block_id()?;
        verify_producer_signatures(
            block_num,
            &block.producer_signature,
            &additional_signatures,
            &new_block_id,
            &scheduled.authority,
        )?;

        // 4. Validate `qc_claim` monotonicity, range, and QC-extension presence (`controller.cpp:4098-4148`).
        if self.header.is_legacy_block() {
            return Err(FinalityError::InvalidBootstrap {
                reason: format!(
                    "Proper Savanna block {block_num} cannot follow a legacy parent block"
                ),
            });
        }
        let prev_qc_claim = self.extract_prev_qc_claim()?;
        let new_qc_claim = QcClaim::from(f_ext.qc_claim);

        if new_qc_claim.block_num < prev_qc_claim.block_num {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: format!(
                    "qc_claim.block_num {} < previous block qc_claim.block_num {}",
                    new_qc_claim.block_num, prev_qc_claim.block_num
                ),
            });
        }
        if new_qc_claim.block_num > self.block_num() {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: format!(
                    "qc_claim.block_num {} > parent block_num {}",
                    new_qc_claim.block_num,
                    self.block_num()
                ),
            });
        }

        let mut qc_verified = false;
        let mut verified_qc_claim = None;

        if new_qc_claim == prev_qc_claim {
            if qc_ext.is_some() || pq_qc_ext.is_some() {
                return Err(FinalityError::InvalidQcClaim {
                    block_num,
                    reason:
                        "redundant QuorumCertificateExtension present when qc_claim equals previous"
                            .into(),
                });
            }
        } else {
            if new_qc_claim.block_num == prev_qc_claim.block_num && !new_qc_claim.is_strong {
                return Err(FinalityError::InvalidQcClaim {
                    block_num,
                    reason: "same-height qc_claim must upgrade from weak to strong".into(),
                });
            }
            if let Some(pq_extension) = pq_qc_ext {
                let pq_proof = &pq_extension.qc;
                if pq_proof.block_num != new_qc_claim.block_num {
                    return Err(FinalityError::InvalidQcClaim {
                        block_num,
                        reason: format!(
                            "pq_qc.block_num {} != header qc_claim.block_num {}",
                            pq_proof.block_num, new_qc_claim.block_num
                        ),
                    });
                }
                if pq_proof.is_strong() != new_qc_claim.is_strong {
                    return Err(FinalityError::InvalidQcClaim {
                        block_num,
                        reason: format!(
                            "pq_qc.is_strong() {} != header qc_claim.is_strong {}",
                            pq_proof.is_strong(),
                            new_qc_claim.is_strong
                        ),
                    });
                }
                let verify_pq = pq_qc_verifier.as_mut().ok_or_else(|| {
                    FinalityError::InvalidExtension {
                        block_num,
                        reason: "PQ quorum certificate extension requires PQ_SAVANNA_FINALITY activation"
                            .to_owned(),
                    }
                })?;
                verify_pq(pq_proof)?;
                qc_verified = true;
                verified_qc_claim = Some(QcClaim::from(pq_proof.to_qc_claim()));
            } else {
                let qc_extension = qc_ext.ok_or_else(|| FinalityError::InvalidQcClaim {
                    block_num,
                    reason: "new qc_claim requires QuorumCertificateExtension (ID 3)".into(),
                })?;
                let qc_proof = &qc_extension.qc;
                if qc_proof.block_num != new_qc_claim.block_num {
                    return Err(FinalityError::InvalidQcClaim {
                        block_num,
                        reason: format!(
                            "qc.block_num {} != header qc_claim.block_num {}",
                            qc_proof.block_num, new_qc_claim.block_num
                        ),
                    });
                }
                if qc_proof.is_strong() != new_qc_claim.is_strong {
                    return Err(FinalityError::InvalidQcClaim {
                        block_num,
                        reason: format!(
                            "qc.is_strong() {} != header qc_claim.is_strong {}",
                            qc_proof.is_strong(),
                            new_qc_claim.is_strong
                        ),
                    });
                }

                // 5. Real dual-policy BLS12-381 QC verification (`SB-01` & `SB-02`), reusing an
                //    optional matching `VerifiedQcProof` and falling back fail-closed on any mismatch.
                let policies = self.get_finalizer_policies(qc_proof.block_num)?;
                verify_qc_with_proof(qc_proof, &policies, verified_qc)?;
                qc_verified = true;
                verified_qc_claim = Some(QcClaim::from(qc_proof.to_qc_claim()));
            }
        }

        // 6. Validate finality-tree association against `action_mroot` (`block_header_state.cpp:524-535`).
        let next_meta = self.core.next_metadata(new_qc_claim)?;
        let no_finality_tree_associated = self
            .core
            .is_genesis_block_num(next_meta.latest_qc_claim_block_num);
        if no_finality_tree_associated != header.action_mroot.is_zero() {
            return Err(FinalityError::InvalidExtension {
                block_num,
                reason: format!(
                    "no_finality_tree_associated ({no_finality_tree_associated}) != action_mroot.is_zero() ({})",
                    header.action_mroot.is_zero()
                ),
            });
        }

        // 7. Execute `finish_next` (`block_header_state.cpp:329-410`).
        let previous_lib = self.last_final_block_num();

        let next_activated_features = if new_protocol_features.is_empty() {
            Arc::clone(&self.activated_protocol_features)
        } else {
            let mut updated = (*self.activated_protocol_features).clone();
            for digest in new_protocol_features {
                updated.insert(digest);
            }
            Arc::new(updated)
        };

        // Proposer policy promotion (BEFORE advancing `core`, matching `block_header_state.cpp:349`).
        let mut proposer_state =
            self.evaluate_proposer_policies_for_promotion(header.timestamp, timing)?;

        if let Some(proposer_diff) = &f_ext.new_proposer_policy_diff {
            let applied = self
                .last_proposed_proposer_policy()
                .apply_diff(proposer_diff)?;
            if applied.proposer_schedule.producers.is_empty() {
                return Err(FinalityError::InvalidPolicy {
                    block_num,
                    reason: "proposed proposer policy has empty producer schedule".into(),
                });
            }
            proposer_state.proposed = Some(Arc::new(applied));
        }

        // Advance `finality_core` with `self.make_block_ref()`.
        let next_core = self.core.next(self.make_block_ref(), new_qc_claim)?;
        let new_lib = next_core.last_final_block_num();

        // Finalizer policy promotion (AFTER advancing `core`, using `new_lib`).
        let mut finalizer_state =
            self.evaluate_finalizer_policies_for_promotion(new_lib, block_num, header.timestamp);

        let last_pending_pol_ref = match &finalizer_state.pending {
            Some((_, pol)) => pol.as_ref(),
            None => finalizer_state.active.as_ref(),
        };
        let next_last_pending_digest = last_pending_pol_ref.digest()?;

        let next_finalizer_policy_generation =
            if let Some(fin_diff) = &f_ext.new_finalizer_policy_diff {
                let new_pol = self.last_proposed_finalizer_policy().apply_diff(fin_diff)?;
                if new_pol.generation <= self.finalizer_policy_generation {
                    return Err(FinalityError::InvalidPolicy {
                        block_num,
                        reason: format!(
                            "new finalizer policy generation {} not greater than previous {}",
                            new_pol.generation, self.finalizer_policy_generation
                        ),
                    });
                }
                new_pol.validate()?;
                let new_gen = new_pol.generation;
                finalizer_state
                    .proposed
                    .push((block_num, Arc::new(new_pol)));
                new_gen
            } else {
                self.finalizer_policy_generation
            };

        // Track historical active finalizer policy at `next_core.latest_qc_claim().block_num`
        // (`block_header_state.cpp:396-405`).
        let next_latest_qc_bn = next_core.latest_qc_claim().block_num;
        let next_active_gen = finalizer_state.active.generation;
        let next_latest_qc_block_active_policy =
            if self.get_active_finalizer_policy_generation(next_latest_qc_bn)? != next_active_gen {
                let qc_ref = next_core.get_block_reference(next_latest_qc_bn)?;
                Some(self.get_finalizer_policies_for_ref(qc_ref)?.active_policy)
            } else {
                None
            };

        let mut next_state = Self {
            block_id: new_block_id,
            header: header.clone(),
            activated_protocol_features: next_activated_features,
            core: next_core,
            active_finalizer_policy: finalizer_state.active,
            active_proposer_policy: proposer_state.active,
            latest_proposed_proposer_policy: proposer_state.proposed,
            latest_pending_proposer_policy: proposer_state.pending,
            proposed_finalizer_policies: finalizer_state.proposed,
            pending_finalizer_policy: finalizer_state.pending,
            latest_qc_claim_block_active_finalizer_policy: next_latest_qc_block_active_policy,
            finalizer_policy_generation: next_finalizer_policy_generation,
            last_pending_finalizer_policy_digest: next_last_pending_digest,
            last_pending_finalizer_policy_start_timestamp: finalizer_state.last_pending_start_ts,
            strong_digest: Checksum256::ZERO,
            weak_digest: [0u8; 36],
        };

        let strong_digest = next_state.compute_finality_digest()?;
        let weak_digest = savanna_weak_digest(&strong_digest);
        next_state.strong_digest = strong_digest;
        next_state.weak_digest = weak_digest;

        Ok(AppliedHeader {
            state: next_state,
            block_id: new_block_id,
            block_num,
            strong_digest,
            weak_digest,
            qc_verified,
            verified_qc_claim,
            previous_lib,
            new_lib,
            lib_advanced: new_lib > previous_lib,
        })
    }

    /// Builds the next [`SavannaBlockHeaderState`] for a locally produced Proper Savanna Block,
    /// mirroring Spring `block_header_state::next(block_header_state_input&)`
    /// (`libraries/chain/block_header_state.cpp:439-485`).
    ///
    /// Constructs canonical sorted `header_extensions` (`ID 0 ProtocolFeatureActivation` if
    /// non-empty, `ID 2 FinalityExtension`), advances proposer/finalizer policies and
    /// `FinalityCore`, and computes exact `block_id`, `strong_digest`, and `weak_digest`.
    pub fn build_next_header_state(
        &self,
        input: NextHeaderBuildInput,
        timing: &TimingSpec,
    ) -> Result<AppliedHeader, FinalityError> {
        timing.validate()?;
        if self.header.is_legacy_block() {
            return Err(FinalityError::InvalidBootstrap {
                reason: "cannot produce Proper Savanna Block on top of a legacy parent block"
                    .into(),
            });
        }
        let block_num = self
            .block_num()
            .checked_add(1)
            .ok_or(FinalityError::InvalidLinkage {
                expected_previous: self.block_id,
                actual_previous: self.block_id,
            })?;
        if input.timestamp <= self.timestamp() {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: self.timestamp(),
                block_slot: input.timestamp,
            });
        }

        let scheduled = self.producer_for_block_at(input.timestamp, timing)?;
        if input.producer != scheduled.producer_name {
            return Err(FinalityError::WrongProducer {
                expected: scheduled.producer_name,
                actual: input.producer,
            });
        }

        let prev_qc_claim = self.extract_prev_qc_claim()?;
        if input.qc_claim.block_num < prev_qc_claim.block_num
            || input.qc_claim.block_num > self.block_num()
        {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: format!(
                    "produced qc_claim.block_num {} outside valid range [{}..={}]",
                    input.qc_claim.block_num,
                    prev_qc_claim.block_num,
                    self.block_num()
                ),
            });
        }
        if input.qc_claim.block_num == prev_qc_claim.block_num
            && prev_qc_claim.is_strong
            && !input.qc_claim.is_strong
        {
            return Err(FinalityError::InvalidQcClaim {
                block_num,
                reason: "cannot downgrade same-height strong qc_claim to weak".into(),
            });
        }

        // Validate finality-tree association against `finality_mroot_claim`.
        let next_meta = self.core.next_metadata(input.qc_claim)?;
        let no_finality_tree_associated = self
            .core
            .is_genesis_block_num(next_meta.latest_qc_claim_block_num);
        if no_finality_tree_associated != input.finality_mroot_claim.is_zero() {
            return Err(FinalityError::InvalidExtension {
                block_num,
                reason: format!(
                    "no_finality_tree_associated ({no_finality_tree_associated}) != finality_mroot_claim.is_zero() ({})",
                    input.finality_mroot_claim.is_zero()
                ),
            });
        }

        // Compute optional policy diffs relative to `last_proposed_*_policy`.
        let new_finalizer_policy_diff = match &input.new_finalizer_policy {
            Some(new_pol) => {
                new_pol.validate()?;
                if new_pol.generation <= self.finalizer_policy_generation {
                    return Err(FinalityError::InvalidPolicy {
                        block_num,
                        reason: format!(
                            "new finalizer policy generation {} must exceed {}",
                            new_pol.generation, self.finalizer_policy_generation
                        ),
                    });
                }
                Some(self.last_proposed_finalizer_policy().create_diff(new_pol)?)
            }
            None => None,
        };
        let new_proposer_policy_diff = match &input.new_proposer_policy {
            Some(new_pol) => {
                if new_pol.proposer_schedule.producers.is_empty() {
                    return Err(FinalityError::InvalidPolicy {
                        block_num,
                        reason: "proposed proposer policy has empty producer schedule".into(),
                    });
                }
                Some(self.last_proposed_proposer_policy().create_diff(new_pol)?)
            }
            None => None,
        };

        let f_ext = FinalityExtension {
            qc_claim: input.qc_claim.into(),
            new_finalizer_policy_diff,
            new_proposer_policy_diff,
        };

        // Construct header extensions strictly in ascending ID order (0, then 2).
        let mut header_extensions = Vec::with_capacity(2);
        if !input.new_protocol_feature_activations.is_empty() {
            let mut seen = BTreeSet::new();
            for &digest in &input.new_protocol_feature_activations {
                if !seen.insert(digest) {
                    return Err(FinalityError::InvalidExtension {
                        block_num,
                        reason: format!("duplicate protocol feature activation: {digest}"),
                    });
                }
                if self.activated_protocol_features.contains(&digest) {
                    return Err(FinalityError::InvalidExtension {
                        block_num,
                        reason: format!("protocol feature {digest} already activated"),
                    });
                }
            }
            header_extensions.push(
                HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                    protocol_features: input.new_protocol_feature_activations.clone(),
                })
                .to_extension()?,
            );
        }
        header_extensions.push(HeaderExtension::Finality(f_ext.clone()).to_extension()?);

        let header = BlockHeader {
            timestamp: input.timestamp,
            producer: input.producer,
            confirmed: 0,
            previous: self.block_id,
            transaction_mroot: input.transaction_mroot,
            action_mroot: input.finality_mroot_claim,
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            new_producers: None,
            header_extensions,
        };
        let new_block_id = header.block_id()?;

        // Run exact `finish_next` transitions (`block_header_state.cpp:329-410`).
        let previous_lib = self.last_final_block_num();
        let next_activated_features = if input.new_protocol_feature_activations.is_empty() {
            Arc::clone(&self.activated_protocol_features)
        } else {
            let mut updated = (*self.activated_protocol_features).clone();
            for digest in input.new_protocol_feature_activations {
                updated.insert(digest);
            }
            Arc::new(updated)
        };

        let mut proposer_state =
            self.evaluate_proposer_policies_for_promotion(header.timestamp, timing)?;
        if let Some(proposer_diff) = &f_ext.new_proposer_policy_diff {
            let applied = self
                .last_proposed_proposer_policy()
                .apply_diff(proposer_diff)?;
            proposer_state.proposed = Some(Arc::new(applied));
        }

        let next_core = self.core.next(self.make_block_ref(), input.qc_claim)?;
        let new_lib = next_core.last_final_block_num();

        let mut finalizer_state =
            self.evaluate_finalizer_policies_for_promotion(new_lib, block_num, header.timestamp);
        let last_pending_pol_ref = match &finalizer_state.pending {
            Some((_, pol)) => pol.as_ref(),
            None => finalizer_state.active.as_ref(),
        };
        let next_last_pending_digest = last_pending_pol_ref.digest()?;

        let next_finalizer_policy_generation =
            if let Some(fin_diff) = &f_ext.new_finalizer_policy_diff {
                let new_pol = self.last_proposed_finalizer_policy().apply_diff(fin_diff)?;
                let new_gen = new_pol.generation;
                finalizer_state
                    .proposed
                    .push((block_num, Arc::new(new_pol)));
                new_gen
            } else {
                self.finalizer_policy_generation
            };

        let next_latest_qc_bn = next_core.latest_qc_claim().block_num;
        let next_active_gen = finalizer_state.active.generation;
        let next_latest_qc_block_active_policy =
            if self.get_active_finalizer_policy_generation(next_latest_qc_bn)? != next_active_gen {
                let qc_ref = next_core.get_block_reference(next_latest_qc_bn)?;
                Some(self.get_finalizer_policies_for_ref(qc_ref)?.active_policy)
            } else {
                None
            };

        let mut next_state = Self {
            block_id: new_block_id,
            header,
            activated_protocol_features: next_activated_features,
            core: next_core,
            active_finalizer_policy: finalizer_state.active,
            active_proposer_policy: proposer_state.active,
            latest_proposed_proposer_policy: proposer_state.proposed,
            latest_pending_proposer_policy: proposer_state.pending,
            proposed_finalizer_policies: finalizer_state.proposed,
            pending_finalizer_policy: finalizer_state.pending,
            latest_qc_claim_block_active_finalizer_policy: next_latest_qc_block_active_policy,
            finalizer_policy_generation: next_finalizer_policy_generation,
            last_pending_finalizer_policy_digest: next_last_pending_digest,
            last_pending_finalizer_policy_start_timestamp: finalizer_state.last_pending_start_ts,
            strong_digest: Checksum256::ZERO,
            weak_digest: [0u8; 36],
        };
        let strong_digest = next_state.compute_finality_digest()?;
        let weak_digest = savanna_weak_digest(&strong_digest);
        next_state.strong_digest = strong_digest;
        next_state.weak_digest = weak_digest;

        let qc_attached = input.qc_claim != prev_qc_claim;
        Ok(AppliedHeader {
            state: next_state,
            block_id: new_block_id,
            block_num,
            strong_digest,
            weak_digest,
            qc_verified: qc_attached,
            verified_qc_claim: qc_attached.then_some(input.qc_claim),
            previous_lib,
            new_lib,
            lib_advanced: new_lib > previous_lib,
        })
    }

    /// Verifies a Savanna `bit_floor` Merkle inclusion proof for an action receipt digest
    /// against an `action_mroot` (`antelope_crypto::SavannaMerkle::verify_inclusion`).
    #[must_use]
    pub fn verify_action_receipt_inclusion(
        action_mroot: &Checksum256,
        receipt_digest: &Checksum256,
        proof: &SavannaMerkleProof,
    ) -> bool {
        SavannaMerkle::verify_inclusion(action_mroot, receipt_digest, proof)
    }
}

/// Verified block metadata required to anchor a [`SavannaActionProof`] to a BLS/PQ-certified
/// Savanna `finality_mroot_claim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavannaActionProofContext {
    /// Target block number whose action receipt is being proven.
    pub expected_block_num: u32,
    /// Target block timestamp slot from the verified block header.
    pub expected_timestamp: BlockSlot,
    /// Optional parent block timestamp slot (when known by the verifier).
    pub expected_parent_timestamp: Option<BlockSlot>,
    /// Target block's verified strong Savanna finality digest (`compute_finality_digest()`).
    pub expected_strong_digest: Checksum256,
    /// BLS/PQ-certified `finality_mroot_claim` (`header.action_mroot` of the subsequent block
    /// whose `qc_claim.block_num == expected_block_num`).
    pub claimed_finality_mroot: Checksum256,
}

/// Complete two-step trustless Savanna action inclusion proof anchoring an individual action
/// receipt digest all the way up to a BLS/PQ-certified `finality_mroot_claim`:
///
/// 1. `receipt_digest ∈ finality_leaf.action_mroot` via [`SavannaMerkleProof`].
/// 2. `pre_validation_tree.append(finality_leaf.digest()).root() == claimed_finality_mroot`,
///    with `finality_leaf` bound to the verified `(block_num, timestamp, strong_digest)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavannaActionProof {
    /// Savanna Finality Merkle Tree leaf committing to `action_mroot` and `finality_digest`.
    pub finality_leaf: FinalityLeafNode,
    /// Cumulative `validation_tree` frontier immediately prior to appending `finality_leaf`.
    pub pre_validation_tree: IncrementalMerkleTree,
    /// `SHA-256(fc::raw::pack(action_receipt))` proven to be in `finality_leaf.action_mroot`.
    pub receipt_digest: Checksum256,
    /// Savanna `bit_floor` Merkle inclusion proof inside `finality_leaf.action_mroot`.
    pub action_proof: SavannaMerkleProof,
}

/// Cryptographically verifies a two-step [`SavannaActionProof`] against a verified
/// [`SavannaActionProofContext`]. Returns the authenticated per-block `action_mroot` on success.
pub fn verify_savanna_action_proof(
    ctx: &SavannaActionProofContext,
    proof: &SavannaActionProof,
) -> Result<Checksum256, FinalityError> {
    let leaf = &proof.finality_leaf;
    if leaf.major_version != LIGHT_HEADER_PROTOCOL_VERSION_MAJOR
        || leaf.minor_version != LIGHT_HEADER_PROTOCOL_VERSION_MINOR
    {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "unsupported finality leaf version {}.{} (expected {}.{})",
                leaf.major_version,
                leaf.minor_version,
                LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
                LIGHT_HEADER_PROTOCOL_VERSION_MINOR
            ),
        });
    }
    if leaf.block_num != ctx.expected_block_num {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "finality leaf block_num {} != expected {}",
                leaf.block_num, ctx.expected_block_num
            ),
        });
    }
    if leaf.timestamp != ctx.expected_timestamp {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "finality leaf timestamp {:?} != expected {:?}",
                leaf.timestamp, ctx.expected_timestamp
            ),
        });
    }
    if let Some(expected_parent) = ctx.expected_parent_timestamp
        && leaf.parent_timestamp != expected_parent
    {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "finality leaf parent_timestamp {:?} != expected {:?}",
                leaf.parent_timestamp, expected_parent
            ),
        });
    }
    if leaf.finality_digest != ctx.expected_strong_digest {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "finality leaf strong_digest {} != verified {}",
                leaf.finality_digest, ctx.expected_strong_digest
            ),
        });
    }
    if proof.pre_validation_tree.trees.len() != proof.pre_validation_tree.mask.count_ones() as usize
    {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "malformed pre_validation_tree: {} trees != popcount(mask={})",
                proof.pre_validation_tree.trees.len(),
                proof.pre_validation_tree.mask
            ),
        });
    }

    let leaf_digest = leaf.digest()?;
    let mut post_tree = proof.pre_validation_tree.clone();
    post_tree.append(leaf_digest);
    let computed_finality_mroot = post_tree.root();
    if computed_finality_mroot != ctx.claimed_finality_mroot {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: format!(
                "validation_tree root mismatch: computed {computed_finality_mroot} != certified {}",
                ctx.claimed_finality_mroot
            ),
        });
    }

    if !SavannaMerkle::verify_inclusion(
        &leaf.action_mroot,
        &proof.receipt_digest,
        &proof.action_proof,
    ) {
        return Err(FinalityError::InvalidActionProof {
            block_num: ctx.expected_block_num,
            reason: "action receipt Merkle inclusion proof failed against leaf.action_mroot".into(),
        });
    }

    Ok(leaf.action_mroot)
}

impl SavannaBlockHeaderState {
    fn extract_prev_qc_claim(&self) -> Result<QcClaim, FinalityError> {
        if let Some(f_ext) = self.header.extract_finality_extension()? {
            Ok(QcClaim::from(f_ext.qc_claim))
        } else {
            Err(FinalityError::InvalidBootstrap {
                reason: "parent Savanna header missing FinalityExtension".into(),
            })
        }
    }

    fn evaluate_proposer_policies_for_promotion(
        &self,
        next_timestamp: BlockSlot,
        timing: &TimingSpec,
    ) -> Result<ProposerPolicyPromotion, FinalityError> {
        let mut next_active = Arc::clone(&self.active_proposer_policy);
        let mut next_proposed = self.latest_proposed_proposer_policy.clone();
        let mut next_pending = self.latest_pending_proposer_policy.clone();

        let new_policy = self.active_proposer_policy_for_block_at(next_timestamp, timing)?;
        if !Arc::ptr_eq(new_policy, &next_active) {
            next_active = Arc::clone(new_policy);
            if let Some(prop) = &next_proposed
                && Arc::ptr_eq(new_policy, prop)
            {
                next_proposed = None;
                next_pending = None;
            } else if let Some(pend) = &next_pending
                && Arc::ptr_eq(new_policy, pend)
            {
                next_pending = None;
            }
        }

        if first_block_of_round(next_timestamp, self.timestamp(), timing.blocks_per_round)
            && next_proposed.is_some()
            && next_pending.is_none()
        {
            next_pending = next_proposed.take();
        }

        Ok(ProposerPolicyPromotion {
            active: next_active,
            proposed: next_proposed,
            pending: next_pending,
        })
    }

    fn evaluate_finalizer_policies_for_promotion(
        &self,
        new_lib: u32,
        next_block_num: u32,
        next_timestamp: BlockSlot,
    ) -> FinalizerPolicyPromotion {
        let mut next_active = Arc::clone(&self.active_finalizer_policy);
        let mut next_proposed: Vec<(u32, Arc<FinalizerPolicy>)> = Vec::new();
        let mut next_pending: Option<(u32, Arc<FinalizerPolicy>)> = None;
        let mut next_last_pending_start_ts = self.last_pending_finalizer_policy_start_timestamp;

        if self.pending_finalizer_policy.is_none() && self.proposed_finalizer_policies.is_empty() {
            return FinalizerPolicyPromotion {
                active: next_active,
                proposed: next_proposed,
                pending: next_pending,
                last_pending_start_ts: next_last_pending_start_ts,
            };
        }

        let mut pending_slot_open = true;
        if let Some((pending_bn, pending_pol)) = &self.pending_finalizer_policy {
            if *pending_bn <= new_lib {
                next_active = Arc::clone(pending_pol);
            } else {
                next_pending = Some((*pending_bn, Arc::clone(pending_pol)));
                pending_slot_open = false;
            }
        }

        if self.proposed_finalizer_policies.is_empty() {
            return FinalizerPolicyPromotion {
                active: next_active,
                proposed: next_proposed,
                pending: next_pending,
                last_pending_start_ts: next_last_pending_start_ts,
            };
        }

        let first_rev_idx = self
            .proposed_finalizer_policies
            .iter()
            .position(|(bn, _)| *bn > new_lib)
            .unwrap_or(self.proposed_finalizer_policies.len());

        if first_rev_idx > 0 {
            let target_idx = first_rev_idx - 1;
            let (target_bn, target_pol) = &self.proposed_finalizer_policies[target_idx];
            if pending_slot_open {
                next_pending = Some((next_block_num, Arc::clone(target_pol)));
                next_last_pending_start_ts = next_timestamp;
            } else {
                next_proposed.push((*target_bn, Arc::clone(target_pol)));
            }
            for (bn, pol) in &self.proposed_finalizer_policies[first_rev_idx..] {
                next_proposed.push((*bn, Arc::clone(pol)));
            }
        } else {
            next_proposed = self
                .proposed_finalizer_policies
                .iter()
                .map(|(bn, pol)| (*bn, Arc::clone(pol)))
                .collect();
        }

        FinalizerPolicyPromotion {
            active: next_active,
            proposed: next_proposed,
            pending: next_pending,
            last_pending_start_ts: next_last_pending_start_ts,
        }
    }
}

struct ProposerPolicyPromotion {
    active: Arc<ProposerPolicy>,
    proposed: Option<Arc<ProposerPolicy>>,
    pending: Option<Arc<ProposerPolicy>>,
}

struct FinalizerPolicyPromotion {
    active: Arc<FinalizerPolicy>,
    proposed: Vec<(u32, Arc<FinalizerPolicy>)>,
    pending: Option<(u32, Arc<FinalizerPolicy>)>,
    last_pending_start_ts: BlockSlot,
}

fn current_round_start_slot(t: BlockSlot, blocks_per_round: u32) -> u32 {
    let slot = t.as_u32();
    slot - (slot % blocks_per_round)
}

fn in_same_round(next: BlockSlot, curr: BlockSlot, blocks_per_round: u32) -> bool {
    let curr_start = u64::from(current_round_start_slot(curr, blocks_per_round));
    u64::from(next.as_u32()) < curr_start + u64::from(blocks_per_round)
}

fn prior_round_start_slot(t: BlockSlot, blocks_per_round: u32) -> Option<u32> {
    if t.as_u32() < blocks_per_round {
        None
    } else {
        Some(current_round_start_slot(t, blocks_per_round) - blocks_per_round)
    }
}

fn first_block_of_round(curr: BlockSlot, parent: BlockSlot, blocks_per_round: u32) -> bool {
    parent.as_u32() < current_round_start_slot(curr, blocks_per_round)
}

fn scheduled_producer(
    producers: &[ProducerAuthority],
    slot: BlockSlot,
    blocks_per_round: u32,
    block_num: u32,
) -> Result<&ProducerAuthority, FinalityError> {
    if producers.is_empty() {
        return Err(FinalityError::InvalidPolicy {
            block_num,
            reason: "active proposer schedule has zero producers".into(),
        });
    }
    let bpr = u64::from(blocks_per_round);
    let round_slots =
        (producers.len() as u64)
            .checked_mul(bpr)
            .ok_or_else(|| FinalityError::InvalidPolicy {
                block_num,
                reason: "producer schedule round slot count overflow".into(),
            })?;
    let idx = ((u64::from(slot.as_u32()) % round_slots) / bpr) as usize;
    producers
        .get(idx)
        .ok_or_else(|| FinalityError::InvalidPolicy {
            block_num,
            reason: "scheduled producer index out of bounds".into(),
        })
}

fn decode_and_validate_block_extensions(
    block_num: u32,
    extensions: &[Extension],
) -> Result<Vec<BlockExtension>, FinalityError> {
    let mut out = Vec::with_capacity(extensions.len());
    let mut prev_id: Option<u16> = None;

    for ext in extensions {
        if let Some(prev) = prev_id {
            if ext.kind < prev {
                return Err(FinalityError::InvalidExtension {
                    block_num,
                    reason: "signed block extensions are not in ascending id order".into(),
                });
            }
            if ext.kind == prev {
                return Err(FinalityError::InvalidExtension {
                    block_num,
                    reason: format!("duplicate signed block extension id {}", ext.kind),
                });
            }
        }
        let decoded =
            BlockExtension::from_extension(ext).map_err(|e| FinalityError::InvalidExtension {
                block_num,
                reason: e.to_string(),
            })?;
        out.push(decoded);
        prev_id = Some(ext.kind);
    }

    Ok(out)
}

fn verify_producer_signatures(
    block_num: u32,
    producer_signature: &WireSignature,
    additional_signatures: &[WireSignature],
    block_id: &Checksum256,
    authority: &BlockSigningAuthority,
) -> Result<(), FinalityError> {
    let BlockSigningAuthority::V0(auth_v0) = authority;

    let total_sigs = 1usize
        .checked_add(additional_signatures.len())
        .ok_or_else(|| FinalityError::InvalidProducerSignature {
            block_num,
            reason: "signature count overflow".into(),
        })?;
    if total_sigs > auth_v0.keys.len() {
        return Err(FinalityError::InvalidProducerSignature {
            block_num,
            reason: format!(
                "block carries {total_sigs} signatures but authority only has {} keys",
                auth_v0.keys.len()
            ),
        });
    }

    let crypto = DefaultCryptoBackend;
    let mut recovered_keys: HashSet<PublicKey> = HashSet::with_capacity(total_sigs);

    let verify_one_sig = |wire_sig: &WireSignature,
                          label: &str,
                          recovered: &mut HashSet<PublicKey>|
     -> Result<(), FinalityError> {
        let sig =
            Signature::try_from(wire_sig).map_err(|e| FinalityError::InvalidProducerSignature {
                block_num,
                reason: format!("failed converting {label}: {e}"),
            })?;
        let key =
            match wire_sig {
                WireSignature::MlDsa { key_hint, .. }
                | WireSignature::MlDsa65 { key_hint, .. }
                | WireSignature::FnDsa512 { key_hint, .. }
                | WireSignature::FnDsa1024 { key_hint, .. }
                | WireSignature::Lms { key_hint, .. } => {
                    let matched =
                        auth_v0
                            .keys
                            .iter()
                            .find_map(|kw| match (wire_sig, &kw.key) {
                                (WireSignature::MlDsa { .. }, WirePublicKey::MlDsa(pk_bytes))
                                    if sha256(pk_bytes.as_slice()).0 == *key_hint =>
                                {
                                    Some(&kw.key)
                                }
                                (
                                    WireSignature::MlDsa65 { .. },
                                    WirePublicKey::MlDsa65(pk_bytes),
                                ) if sha256(pk_bytes.as_slice()).0 == *key_hint => Some(&kw.key),
                                (
                                    WireSignature::FnDsa512 { .. },
                                    WirePublicKey::FnDsa512(pk_bytes),
                                ) if sha256(pk_bytes.as_slice()).0 == *key_hint => Some(&kw.key),
                                (
                                    WireSignature::FnDsa1024 { .. },
                                    WirePublicKey::FnDsa1024(pk_bytes),
                                ) if sha256(pk_bytes.as_slice()).0 == *key_hint => Some(&kw.key),
                                (WireSignature::Lms { .. }, WirePublicKey::Lms(pk_bytes))
                                    if sha256(pk_bytes.as_slice()).0 == *key_hint =>
                                {
                                    Some(&kw.key)
                                }
                                _ => None,
                            });
                    let Some(wire_pk) = matched else {
                        return Err(FinalityError::InvalidProducerSignature {
                            block_num,
                            reason: format!(
                                "{label} PQ key_hint does not match any key in producer authority"
                            ),
                        });
                    };
                    let auth_pk = PublicKey::try_from(wire_pk).map_err(|e| {
                        FinalityError::InvalidProducerSignature {
                            block_num,
                            reason: format!("invalid PQ authority public key for {label}: {e}"),
                        }
                    })?;
                    let ok = crypto
                        .verify_signature(&auth_pk, block_id.as_bytes(), &sig)
                        .map_err(|e| FinalityError::InvalidProducerSignature {
                            block_num,
                            reason: format!("PQ verification error on {label}: {e}"),
                        })?;
                    if !ok {
                        return Err(FinalityError::InvalidProducerSignature {
                            block_num,
                            reason: format!("invalid post-quantum signature on {label}"),
                        });
                    }
                    auth_pk
                }
                _ => crypto
                    .recover_key(block_id, &sig, CanonicalCheckMode::EnforceCanonical)
                    .map_err(|e| FinalityError::InvalidProducerSignature {
                        block_num,
                        reason: format!("failed recovering {label}: {e}"),
                    })?,
            };
        if !recovered.insert(key) {
            return Err(FinalityError::InvalidProducerSignature {
                block_num,
                reason: "block signed by the same key twice".into(),
            });
        }
        Ok(())
    };

    verify_one_sig(
        producer_signature,
        "producer_signature",
        &mut recovered_keys,
    )?;

    for (idx, wire_sig) in additional_signatures.iter().enumerate() {
        verify_one_sig(
            wire_sig,
            &format!("additional signature #{idx}"),
            &mut recovered_keys,
        )?;
    }

    let mut accumulated_weight: u32 = 0;
    let mut relevant_sig_count: usize = 0;
    for kw in &auth_v0.keys {
        let auth_key =
            PublicKey::try_from(&kw.key).map_err(|e| FinalityError::InvalidProducerSignature {
                block_num,
                reason: format!("invalid authority public key: {e}"),
            })?;
        if recovered_keys.contains(&auth_key) {
            relevant_sig_count += 1;
            accumulated_weight = accumulated_weight.saturating_add(u32::from(kw.weight));
        }
    }

    if relevant_sig_count != recovered_keys.len() {
        return Err(FinalityError::InvalidProducerSignature {
            block_num,
            reason: format!(
                "block signed by unexpected key (relevant={relevant_sig_count}, recovered={})",
                recovered_keys.len()
            ),
        });
    }

    if accumulated_weight < auth_v0.threshold {
        return Err(FinalityError::InvalidProducerSignature {
            block_num,
            reason: format!(
                "recovered signing weight {accumulated_weight} < threshold {}",
                auth_v0.threshold
            ),
        });
    }

    Ok(())
}

/// Computes the canonical Spring Savanna `finality_digest_data_v1` strong finality digest
/// (`block_header_state.cpp:63-70`):
/// `SHA-256(major=1 || minor=0 || active_policy_gen || last_pending_policy_gen || finality_mroot || l2_commitments_digest)`.
///
/// Single cryptographic source of truth shared by [`SavannaBlockHeaderState::compute_finality_digest`]
/// and [`PqFinalityState::apply_block_with_preimage`] so PQ light clients cryptographically bind
/// `finality_mroot_claim` into the QC-signed digest.
pub fn compute_finality_digest_v1(
    active_policy_generation: u32,
    last_pending_policy_generation: u32,
    finality_mroot: Checksum256,
    l2_commitments_digest: Checksum256,
) -> Result<Checksum256, FinalityError> {
    let mut fd = FcWriter::new();
    LIGHT_HEADER_PROTOCOL_VERSION_MAJOR.fc_encode(&mut fd)?;
    LIGHT_HEADER_PROTOCOL_VERSION_MINOR.fc_encode(&mut fd)?;
    active_policy_generation.fc_encode(&mut fd)?;
    last_pending_policy_generation.fc_encode(&mut fd)?;
    finality_mroot.fc_encode(&mut fd)?;
    l2_commitments_digest.fc_encode(&mut fd)?;
    Ok(sha256(&fd.into_bytes()))
}

/// Cryptographic preimage binding a Post-Quantum Savanna block's `finality_mroot_claim` to its
/// canonical `finality_digest_data_v1` digest ([`compute_finality_digest_v1`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqFinalityDigestPreimage {
    /// `header.action_mroot` (`finality_mroot_claim` certifying `qc.block_num`, or `ZERO` if none).
    pub finality_mroot_claim: Checksum256,
    /// Level-2 Savanna commitments digest ([`SavannaBlockHeaderState::compute_l2_commitments_digest`]).
    pub l2_commitments_digest: Checksum256,
}

#[derive(Debug, Clone, Copy)]
enum PqDigestSource {
    Opaque(Checksum256),
    Preimage {
        preimage: PqFinalityDigestPreimage,
        expected: Option<Checksum256>,
    },
}

/// Outcome of applying one block through [`PqFinalityState::apply_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqFinalityBlockOutcome {
    /// Block height just applied.
    pub block_num: u32,
    /// Previous last irreversible block number.
    pub previous_lib: u32,
    /// Updated last irreversible block number.
    pub new_lib: u32,
    /// `true` iff `new_lib > previous_lib`.
    pub lib_advanced: bool,
    /// `true` iff a [`PqQc`] was verified on this block.
    pub qc_verified: bool,
    /// `true` iff the verified QC certified BOTH active and pending policies.
    pub dual_policy_qc_verified: bool,
    /// `true` iff the block advanced active-only finality while a pending PQ policy was stalled
    /// (aborted-cutover resilience).
    pub active_only_fallback_used: bool,
    /// `true` iff a pending PQ policy was atomically promoted to `active_policy` on this block.
    pub policy_promoted: bool,
    /// Active policy generation after applying this block.
    pub active_policy_generation: u32,
    /// Pending policy generation after applying this block (`0` if none).
    pub pending_policy_generation: u32,
}

/// Savanna dual-policy BLS12-381 -> Post-Quantum (`ML-DSA-87` or `LMS/HSS`) hot-swap finality
/// state machine built directly over [`FinalityCore`] and [`verify_pq_qc`].
///
/// Guarantees:
/// - **Zero finality pause during BLS -> PQ cutover:** 2 consecutive strong dual-policy QCs
///   certifying blocks under `(active = BLS, pending = PQ)` advance LIB via two-chain finality
///   and atomically promote PQ to `active_policy`.
/// - **Aborted-cutover safety:** if a pending PQ policy lacks quorum, active-only BLS QCs
///   continue advancing LIB uninterrupted, the uncertified pending PQ policy is NEVER promoted,
///   and operators can abort or supersede it cleanly.
/// - **Full `SB-01` & `SB-02` enforcement:** every [`PqQc`] runs [`verify_pq_qc`] before
///   advancing [`FinalityCore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqFinalityState {
    core: FinalityCore,
    head_ref: BlockRef,
    active_policy: Arc<PqFinalizerPolicy>,
    pending_policy: Option<(u32, Arc<PqFinalizerPolicy>)>,
    proposed_policies: Vec<(u32, Arc<PqFinalizerPolicy>)>,
    policies_by_gen: BTreeMap<u32, Arc<PqFinalizerPolicy>>,
    finalizer_policy_generation: u32,
    consecutive_strong_dual_qcs: u32,
    last_dual_strong_target_block: Option<u32>,
    dual_strong_streak_start: Option<u32>,
    promotions_completed: u64,
    aborted_cutovers: u64,
}

impl PqFinalityState {
    /// Initializes a [`PqFinalityState`] from a Savanna genesis block and initial [`PqFinalizerPolicy`].
    pub fn from_genesis(
        genesis_block_id: Checksum256,
        genesis_timestamp: BlockSlot,
        genesis_finality_digest: Checksum256,
        active_policy: PqFinalizerPolicy,
    ) -> Result<Self, FinalityError> {
        active_policy.validate()?;
        if active_policy.generation == 0 {
            return Err(FinalityError::InvalidPolicy {
                block_num: BlockHeader::num_from_id(&genesis_block_id),
                reason: "active PQ finalizer policy generation must be >= 1".into(),
            });
        }
        let policy_gen = active_policy.generation;
        let active_arc = Arc::new(active_policy);
        let core = FinalityCore::create_for_genesis_block(genesis_block_id, genesis_timestamp);
        let head_ref = BlockRef::new(
            genesis_block_id,
            genesis_timestamp,
            genesis_finality_digest,
            policy_gen,
            0,
        );
        let mut policies_by_gen = BTreeMap::new();
        policies_by_gen.insert(policy_gen, Arc::clone(&active_arc));
        Ok(Self {
            core,
            head_ref,
            active_policy: active_arc,
            pending_policy: None,
            proposed_policies: Vec::new(),
            policies_by_gen,
            finalizer_policy_generation: policy_gen,
            consecutive_strong_dual_qcs: 0,
            last_dual_strong_target_block: None,
            dual_strong_streak_start: None,
            promotions_completed: 0,
            aborted_cutovers: 0,
        })
    }

    /// Initializes a [`PqFinalityState`] from a classical BLS12-381 [`FinalizerPolicy`], ready
    /// for a live BLS12-381 -> ML-DSA-87 / LMS dual-policy hot-swap.
    pub fn from_bls_genesis(
        genesis_block_id: Checksum256,
        genesis_timestamp: BlockSlot,
        genesis_finality_digest: Checksum256,
        bls_policy: &FinalizerPolicy,
    ) -> Result<Self, FinalityError> {
        Self::from_genesis(
            genesis_block_id,
            genesis_timestamp,
            genesis_finality_digest,
            PqFinalizerPolicy::from_bls_policy(bls_policy),
        )
    }

    /// Returns the underlying structurally shared [`FinalityCore`].
    #[must_use]
    pub const fn core(&self) -> &FinalityCore {
        &self.core
    }

    /// Returns the current head [`BlockRef`].
    #[must_use]
    pub const fn head_ref(&self) -> &BlockRef {
        &self.head_ref
    }

    /// Returns the current head block height.
    #[must_use]
    pub const fn head_block_num(&self) -> u32 {
        self.head_ref.block_num
    }

    /// Returns the current last irreversible block number.
    #[must_use]
    pub fn last_final_block_num(&self) -> u32 {
        self.core.last_final_block_num()
    }

    /// Returns the currently active [`PqFinalizerPolicy`].
    #[must_use]
    pub fn active_policy(&self) -> &Arc<PqFinalizerPolicy> {
        &self.active_policy
    }

    /// Returns the currently pending `(start_block_num, PqFinalizerPolicy)` during a hot-swap.
    #[must_use]
    pub fn pending_policy(&self) -> Option<(u32, &Arc<PqFinalizerPolicy>)> {
        self.pending_policy.as_ref().map(|(bn, p)| (*bn, p))
    }

    /// Returns the number of consecutive strong dual-policy QCs observed for the pending policy.
    #[must_use]
    pub const fn consecutive_strong_dual_qcs(&self) -> u32 {
        self.consecutive_strong_dual_qcs
    }

    /// Returns the total number of atomic policy promotions completed.
    #[must_use]
    pub const fn promotions_completed(&self) -> u64 {
        self.promotions_completed
    }

    /// Returns the total number of aborted or superseded pending cutovers.
    #[must_use]
    pub const fn aborted_cutovers(&self) -> u64 {
        self.aborted_cutovers
    }

    /// Queues a new [`PqFinalizerPolicy`] proposal at the current head block height. Once the
    /// proposal height becomes final (LIB >= proposed height), it automatically enters `pending`.
    pub fn propose_policy(&mut self, policy: PqFinalizerPolicy) -> Result<(), FinalityError> {
        policy.validate()?;
        if policy.generation <= self.finalizer_policy_generation {
            return Err(FinalityError::InvalidPolicy {
                block_num: self.head_ref.block_num,
                reason: format!(
                    "proposed PQ policy generation {} must exceed {}",
                    policy.generation, self.finalizer_policy_generation
                ),
            });
        }
        let policy_gen = policy.generation;
        let arc = Arc::new(policy);
        self.policies_by_gen.insert(policy_gen, Arc::clone(&arc));
        self.proposed_policies.push((self.head_ref.block_num, arc));
        self.finalizer_policy_generation = policy_gen;
        Ok(())
    }

    /// Immediately stages a validated [`PqFinalizerPolicy`] as pending starting at the current
    /// head block (used when a governance proposal has already finalized and enters dual-policy
    /// voting on the next block).
    pub fn stage_pending_policy(&mut self, policy: PqFinalizerPolicy) -> Result<(), FinalityError> {
        policy.validate()?;
        if self.pending_policy.is_some() {
            return Err(FinalityError::InvalidPolicy {
                block_num: self.head_ref.block_num,
                reason: "a pending PQ finalizer policy is already active; abort or supersede first"
                    .into(),
            });
        }
        if policy.generation <= self.finalizer_policy_generation {
            return Err(FinalityError::InvalidPolicy {
                block_num: self.head_ref.block_num,
                reason: format!(
                    "pending PQ policy generation {} must exceed {}",
                    policy.generation, self.finalizer_policy_generation
                ),
            });
        }
        let policy_gen = policy.generation;
        let arc = Arc::new(policy);
        self.policies_by_gen.insert(policy_gen, Arc::clone(&arc));
        self.pending_policy = Some((self.head_ref.block_num, arc));
        self.head_ref.pending_policy_generation = policy_gen;
        self.finalizer_policy_generation = policy_gen;
        self.consecutive_strong_dual_qcs = 0;
        self.last_dual_strong_target_block = None;
        self.dual_strong_streak_start = None;
        Ok(())
    }

    /// Aborts a stalled pending PQ policy cutover without interrupting active policy finality.
    pub fn abort_pending_policy(&mut self) -> Option<Arc<PqFinalizerPolicy>> {
        let removed = self.pending_policy.take().map(|(_, p)| p);
        if removed.is_some() {
            self.head_ref.pending_policy_generation = 0;
            self.consecutive_strong_dual_qcs = 0;
            self.last_dual_strong_target_block = None;
            self.dual_strong_streak_start = None;
            self.aborted_cutovers += 1;
        }
        removed
    }

    /// Atomically aborts any stalled pending policy and stages a validated replacement PQ policy.
    pub fn supersede_pending_policy(
        &mut self,
        replacement: PqFinalizerPolicy,
    ) -> Result<Option<Arc<PqFinalizerPolicy>>, FinalityError> {
        replacement.validate()?;
        if replacement.generation <= self.finalizer_policy_generation {
            return Err(FinalityError::InvalidPolicy {
                block_num: self.head_ref.block_num,
                reason: format!(
                    "replacement PQ policy generation {} must exceed {}",
                    replacement.generation, self.finalizer_policy_generation
                ),
            });
        }
        let old = self.abort_pending_policy();
        self.stage_pending_policy(replacement)?;
        Ok(old)
    }

    /// Resolves `(finality_digest, active_policy, pending_policy)` for a target `block_num` in
    /// `[core.latest_qc_claim().block_num ..= head_block_num()]`.
    pub fn policies_for_block(
        &self,
        block_num: u32,
    ) -> Result<ResolvedPqFinalizerPolicies, FinalityError> {
        let block_ref = if block_num == self.head_ref.block_num {
            &self.head_ref
        } else {
            self.core.get_block_reference(block_num)?
        };
        let active_policy = self
            .policies_by_gen
            .get(&block_ref.active_policy_generation)
            .cloned()
            .ok_or_else(|| FinalityError::InvalidPolicy {
                block_num,
                reason: format!(
                    "cannot resolve active PQ policy generation {}",
                    block_ref.active_policy_generation
                ),
            })?;
        let pending_policy = if block_ref.pending_policy_generation == 0 {
            None
        } else {
            Some(
                self.policies_by_gen
                    .get(&block_ref.pending_policy_generation)
                    .cloned()
                    .ok_or_else(|| FinalityError::InvalidPolicy {
                        block_num,
                        reason: format!(
                            "cannot resolve pending PQ policy generation {}",
                            block_ref.pending_policy_generation
                        ),
                    })?,
            )
        };
        Ok(ResolvedPqFinalizerPolicies {
            finality_digest: block_ref.finality_digest,
            active_policy,
            pending_policy,
        })
    }

    /// Applies one consecutive block with an optional [`PqQc`] and optional new policy proposal.
    pub fn apply_block(
        &mut self,
        block_id: Checksum256,
        timestamp: BlockSlot,
        finality_digest: Checksum256,
        qc: Option<&PqQc>,
        new_policy_proposal: Option<PqFinalizerPolicy>,
    ) -> Result<PqFinalityBlockOutcome, FinalityError> {
        self.apply_block_with_proof(
            block_id,
            timestamp,
            finality_digest,
            qc,
            None,
            new_policy_proposal,
        )
    }

    /// Applies one consecutive block with an optional [`PqQc`], an optional cryptographically-bound
    /// [`VerifiedPqQcProof`] fast path (fail-closed on any mismatch), and an optional new policy
    /// proposal.
    pub fn apply_block_with_proof(
        &mut self,
        block_id: Checksum256,
        timestamp: BlockSlot,
        finality_digest: Checksum256,
        qc: Option<&PqQc>,
        qc_proof: Option<&VerifiedPqQcProof>,
        new_policy_proposal: Option<PqFinalizerPolicy>,
    ) -> Result<PqFinalityBlockOutcome, FinalityError> {
        let (outcome, _digest) = self.apply_block_inner(
            block_id,
            timestamp,
            PqDigestSource::Opaque(finality_digest),
            qc,
            qc_proof,
            new_policy_proposal,
        )?;
        Ok(outcome)
    }

    /// Applies one consecutive block deriving its canonical `finality_digest_data_v1` digest
    /// directly from `preimage` and this state's authoritative post-block
    /// `(active_policy_generation, last_pending_policy_generation)`.
    ///
    /// If `expected_finality_digest` is `Some(exp)` and differs from the recomputed digest, fails
    /// closed with [`FinalityError::InvalidQcClaim`] **before mutating any state**.
    ///
    /// Returns `(outcome, derived_finality_digest)`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_with_preimage(
        &mut self,
        block_id: Checksum256,
        timestamp: BlockSlot,
        preimage: PqFinalityDigestPreimage,
        expected_finality_digest: Option<Checksum256>,
        qc: Option<&PqQc>,
        qc_proof: Option<&VerifiedPqQcProof>,
        new_policy_proposal: Option<PqFinalizerPolicy>,
    ) -> Result<(PqFinalityBlockOutcome, Checksum256), FinalityError> {
        self.apply_block_inner(
            block_id,
            timestamp,
            PqDigestSource::Preimage {
                preimage,
                expected: expected_finality_digest,
            },
            qc,
            qc_proof,
            new_policy_proposal,
        )
    }

    fn apply_block_inner(
        &mut self,
        block_id: Checksum256,
        timestamp: BlockSlot,
        digest_source: PqDigestSource,
        qc: Option<&PqQc>,
        qc_proof: Option<&VerifiedPqQcProof>,
        new_policy_proposal: Option<PqFinalizerPolicy>,
    ) -> Result<(PqFinalityBlockOutcome, Checksum256), FinalityError> {
        let block_num = BlockHeader::num_from_id(&block_id);
        if self.head_ref.block_num.checked_add(1) != Some(block_num) {
            return Err(FinalityError::InvalidLinkage {
                expected_previous: self.head_ref.block_id,
                actual_previous: block_id,
            });
        }
        if timestamp <= self.head_ref.timestamp {
            return Err(FinalityError::InvalidTimestamp {
                prev_slot: self.head_ref.timestamp,
                block_slot: timestamp,
            });
        }

        // Validate any new policy proposal upfront BEFORE computing or mutating any state so
        // `apply_block` is strictly atomic on `Err`.
        if let Some(ref new_pol) = new_policy_proposal {
            new_pol.validate()?;
            if new_pol.generation <= self.finalizer_policy_generation {
                return Err(FinalityError::InvalidPolicy {
                    block_num,
                    reason: format!(
                        "proposed PQ policy generation {} must exceed {}",
                        new_pol.generation, self.finalizer_policy_generation
                    ),
                });
            }
        }

        let previous_lib = self.last_final_block_num();
        let mut qc_verified = false;
        let mut dual_policy_qc_verified = false;
        let mut active_only_fallback_used = false;
        let mut qc_target_pending_gen: Option<u32> = None;
        let mut next_consecutive_strong_dual = self.consecutive_strong_dual_qcs;
        let mut next_last_dual_strong_target = self.last_dual_strong_target_block;
        let mut next_dual_strong_streak_start = self.dual_strong_streak_start;
        let prev_claim = self.core.latest_qc_claim();

        let next_claim = if let Some(pq_qc) = qc {
            let claim = QcClaim::from(pq_qc.to_qc_claim());
            if claim < prev_claim {
                return Err(FinalityError::InvalidQcClaim {
                    block_num,
                    reason: format!(
                        "PQ QC claim {} regressed below {}",
                        claim.block_num, prev_claim.block_num
                    ),
                });
            }
            if claim.block_num > self.head_ref.block_num {
                return Err(FinalityError::InvalidQcClaim {
                    block_num,
                    reason: format!(
                        "PQ QC claim block {} exceeds head {}",
                        claim.block_num, self.head_ref.block_num
                    ),
                });
            }
            let target_policies = self.policies_for_block(pq_qc.block_num)?;
            qc_target_pending_gen = target_policies
                .pending_policy
                .as_ref()
                .map(|p| p.generation);
            if target_policies.pending_policy.is_some() && pq_qc.pending_policy_sig.is_none() {
                // Aborted-cutover resilience: pending PQ lacked quorum, so verify the active
                // policy leg alone and continue active finality uninterrupted!
                verify_pq_qc_with_proof(
                    pq_qc,
                    &target_policies.active_policy,
                    None,
                    &target_policies.finality_digest,
                    qc_proof,
                )?;
                qc_verified = true;
                active_only_fallback_used = true;
                next_consecutive_strong_dual = 0;
                next_last_dual_strong_target = None;
                next_dual_strong_streak_start = None;
            } else {
                verify_pq_qc_with_proof(
                    pq_qc,
                    &target_policies.active_policy,
                    target_policies.pending_policy.as_deref(),
                    &target_policies.finality_digest,
                    qc_proof,
                )?;
                qc_verified = true;
                if pq_qc.pending_policy_sig.is_some() {
                    dual_policy_qc_verified = true;
                    if pq_qc.is_strong() {
                        let is_consecutive = next_last_dual_strong_target
                            .is_some_and(|prev_bn| pq_qc.block_num == prev_bn.saturating_add(1));
                        if is_consecutive {
                            next_consecutive_strong_dual =
                                next_consecutive_strong_dual.saturating_add(1);
                        } else {
                            next_consecutive_strong_dual = 1;
                            next_dual_strong_streak_start = Some(pq_qc.block_num);
                        }
                        next_last_dual_strong_target = Some(pq_qc.block_num);
                    } else {
                        next_consecutive_strong_dual = 0;
                        next_last_dual_strong_target = None;
                        next_dual_strong_streak_start = None;
                    }
                }
            }
            claim
        } else {
            prev_claim
        };

        // Advance FinalityCore and compute post-block policy generations BEFORE mutating `self`
        // so preimage-derived `finality_digest_data_v1` verification is strictly atomic on `Err`.
        let next_core = self.core.next(self.head_ref.clone(), next_claim)?;
        let new_lib = next_core.last_final_block_num();

        let will_promote = if let Some((pending_start_bn, pending_arc)) = &self.pending_policy {
            let pending_gen = pending_arc.generation;
            let target_matches_pending =
                dual_policy_qc_verified && qc_target_pending_gen == Some(pending_gen);
            let streak_finalized =
                next_dual_strong_streak_start.is_some_and(|start| new_lib >= start);
            new_lib >= *pending_start_bn
                && next_consecutive_strong_dual >= 2
                && streak_finalized
                && target_matches_pending
        } else {
            false
        };

        let pending_slot_will_be_empty = self.pending_policy.is_none() || will_promote;
        let promote_proposal_count =
            if pending_slot_will_be_empty && !self.proposed_policies.is_empty() {
                self.proposed_policies
                    .iter()
                    .position(|(bn, _)| *bn > new_lib)
                    .unwrap_or(self.proposed_policies.len())
            } else {
                0
            };

        let next_active_gen = if will_promote {
            self.pending_policy
                .as_ref()
                .expect("will_promote requires pending_policy")
                .1
                .generation
        } else {
            self.active_policy.generation
        };
        let next_pending_gen = if !pending_slot_will_be_empty {
            self.pending_policy
                .as_ref()
                .map_or(0, |(_, p)| p.generation)
        } else if promote_proposal_count > 0 {
            self.proposed_policies[promote_proposal_count - 1]
                .1
                .generation
        } else {
            0
        };

        let finality_digest = match digest_source {
            PqDigestSource::Opaque(d) => d,
            PqDigestSource::Preimage { preimage, expected } => {
                let last_pending_gen = if next_pending_gen != 0 {
                    next_pending_gen
                } else {
                    next_active_gen
                };
                let derived = compute_finality_digest_v1(
                    next_active_gen,
                    last_pending_gen,
                    preimage.finality_mroot_claim,
                    preimage.l2_commitments_digest,
                )?;
                if let Some(exp) = expected
                    && exp != derived
                {
                    return Err(FinalityError::InvalidQcClaim {
                        block_num,
                        reason: format!(
                            "PQ finality_digest mismatch at block {block_num}: supplied {exp} != recomputed {derived} from finality_digest_data_v1 preimage (active_gen={next_active_gen}, last_pending_gen={last_pending_gen}, mroot={})",
                            preimage.finality_mroot_claim
                        ),
                    });
                }
                derived
            }
        };

        // All validation succeeded — commit state transitions atomically (infallible below).
        self.core = next_core;
        self.consecutive_strong_dual_qcs = next_consecutive_strong_dual;
        self.last_dual_strong_target_block = next_last_dual_strong_target;
        self.dual_strong_streak_start = next_dual_strong_streak_start;

        let mut policy_promoted = false;
        if will_promote && let Some((_, pending_arc)) = self.pending_policy.take() {
            self.active_policy = pending_arc;
            self.consecutive_strong_dual_qcs = 0;
            self.last_dual_strong_target_block = None;
            self.dual_strong_streak_start = None;
            self.promotions_completed += 1;
            policy_promoted = true;
        }

        // Promote finalized proposals into the pending slot when vacant.
        if promote_proposal_count > 0 {
            let (_, chosen) = self.proposed_policies[promote_proposal_count - 1].clone();
            self.proposed_policies.drain(0..promote_proposal_count);
            self.pending_policy = Some((block_num, chosen));
            self.consecutive_strong_dual_qcs = 0;
            self.last_dual_strong_target_block = None;
            self.dual_strong_streak_start = None;
        }

        if let Some(new_pol) = new_policy_proposal {
            let policy_gen = new_pol.generation;
            let arc = Arc::new(new_pol);
            self.policies_by_gen.insert(policy_gen, Arc::clone(&arc));
            self.proposed_policies.push((block_num, arc));
            self.finalizer_policy_generation = policy_gen;
        }

        let active_gen = self.active_policy.generation;
        let pending_gen = self
            .pending_policy
            .as_ref()
            .map_or(0, |(_, p)| p.generation);
        debug_assert_eq!(active_gen, next_active_gen);
        debug_assert_eq!(pending_gen, next_pending_gen);

        self.head_ref = BlockRef::new(
            block_id,
            timestamp,
            finality_digest,
            active_gen,
            pending_gen,
        );

        Ok((
            PqFinalityBlockOutcome {
                block_num,
                previous_lib,
                new_lib,
                lib_advanced: new_lib > previous_lib,
                qc_verified,
                dual_policy_qc_verified,
                active_only_fallback_used,
                policy_promoted,
                active_policy_generation: active_gen,
                pending_policy_generation: pending_gen,
            },
            finality_digest,
        ))
    }
}

/// Ensures `LegacyProducerSchedule` and `WIRE_PQ_KEY_HINT_LEN` remain referenced cleanly.
const _: fn(&LegacyProducerSchedule) = |_| {};
const _: usize = WIRE_PQ_KEY_HINT_LEN;

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_crypto::{
        MerkleTree, bls_aggregate_signatures, bls_public_key_from_secret, bls_secret_key_from_seed,
        bls_sign, sign_k1_compact,
    };
    use antelope_primitives::{
        BlockSigningAuthorityV0, DynamicBitset, KeyWeight, Qc, QcSig, WireBlsSignature,
        WirePublicKey,
    };

    use super::*;
    use crate::quorum::FinalizerAuthority;

    fn k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
        let mut sk = [0u8; 32];
        sk[0] = seed_byte;
        sk[31] = seed_byte.wrapping_add(1);
        // Recover compressed pubkey by signing a probe digest.
        let probe = Checksum256([0x55u8; 32]);
        let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
        let pk_bytes =
            antelope_crypto::recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical)
                .expect("recover probe");
        (sk, WirePublicKey::K1(pk_bytes))
    }

    fn bls_finalizer(seed_byte: u8) -> ([u8; 32], FinalizerAuthority) {
        let mut seed = [0u8; 32];
        seed[0] = seed_byte;
        seed[31] = seed_byte.wrapping_mul(13).wrapping_add(3);
        let sk = bls_secret_key_from_seed(&seed).expect("bls sk");
        let pk = bls_public_key_from_secret(&sk).expect("bls pk");
        (
            sk,
            FinalizerAuthority {
                description: format!("bp-{seed_byte}"),
                weight: 1,
                public_key: pk,
            },
        )
    }

    #[test]
    fn synthetic_savanna_chain_verifies_signatures_bls_qcs_and_advances_lib() {
        let (prod_sk, prod_pk) = k1_keypair(7);
        let prod_name = Name::from_str("eosio").expect("name");
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: prod_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_pk,
                        weight: 1,
                    }],
                }),
            }],
        };

        let (fin_sk0, fin0) = bls_finalizer(1);
        let (fin_sk1, fin1) = bls_finalizer(2);
        let (_fin_sk2, fin2) = bls_finalizer(3);
        let genesis_policy = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![fin0, fin1, fin2],
        };
        let fin_diff = FinalizerPolicy::default()
            .create_diff(&genesis_policy)
            .expect("genesis diff");

        // Block 10: Savanna genesis transition block (`qc_claim = {10, false}`).
        let mut prev_id = [0x01u8; 32];
        prev_id[0..4].copy_from_slice(&9u32.to_be_bytes());
        let genesis_f_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: 10,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(fin_diff),
            new_proposer_policy_diff: None,
        };
        let genesis_header = BlockHeader {
            timestamp: BlockSlot::new(1000),
            producer: prod_name,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256([0xABu8; 32]),
            schedule_version: 1, // transition block, not yet PROPER_SVNN
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(genesis_f_ext)
                    .to_extension()
                    .expect("ext"),
            ],
        };

        let timing = TimingSpec::ANTELOPE_500MS;
        let s10 = SavannaBlockHeaderState::from_savanna_genesis(
            genesis_header,
            BTreeSet::new(),
            schedule,
        )
        .expect("s10 genesis");
        assert_eq!(s10.block_num(), 10);
        assert_eq!(s10.last_final_block_num(), 10);

        // Helper to build & sign a Proper Savanna block on top of `prev`.
        let build_block = |prev: &SavannaBlockHeaderState,
                           slot: u32,
                           action_mroot: Checksum256,
                           qc_claim: antelope_primitives::QcClaim,
                           qc_opt: Option<Qc>|
         -> (SignedBlockHeader, Vec<Extension>) {
            let f_ext = FinalityExtension {
                qc_claim,
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            };
            let header = BlockHeader {
                timestamp: BlockSlot::new(slot),
                producer: prod_name,
                confirmed: 0,
                previous: prev.block_id(),
                transaction_mroot: Checksum256::ZERO,
                action_mroot,
                schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(f_ext)
                        .to_extension()
                        .expect("fext"),
                ],
            };
            let id = header.block_id().expect("id");
            let sig = sign_k1_compact(&prod_sk, &id).expect("sign block");
            let block_exts = match qc_opt {
                Some(qc) => vec![
                    BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                        .to_extension()
                        .expect("qc ext"),
                ],
                None => Vec::new(),
            };
            (
                SignedBlockHeader {
                    header,
                    producer_signature: WireSignature::K1(sig),
                },
                block_exts,
            )
        };

        // Block 11: same qc_claim `{10, false}` as genesis -> NO QC ext, action_mroot MUST be ZERO (genesis has no finality tree).
        let (b11, e11) = build_block(
            &s10,
            1001,
            Checksum256::ZERO,
            antelope_primitives::QcClaim {
                block_num: 10,
                is_strong_qc: false,
            },
            None,
        );
        let a11 = s10
            .apply_block_header(&b11, &e11, &timing)
            .expect("apply b11");
        assert!(!a11.qc_verified);
        assert!(!a11.lib_advanced);
        assert_eq!(a11.new_lib, 10);

        // Finalizers 0 & 1 sign Strong QC over block 11!
        let mut bits = DynamicBitset::new(3);
        bits.set(0, true);
        bits.set(1, true);
        let qc11 = Qc {
            block_num: 11,
            active_policy_sig: QcSig {
                strong_votes: Some(bits.clone()),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        bls_sign(&fin_sk0, a11.strong_digest.as_bytes()).expect("s0"),
                        bls_sign(&fin_sk1, a11.strong_digest.as_bytes()).expect("s1"),
                    ])
                    .expect("agg"),
                ),
            },
            pending_policy_sig: None,
        };

        // Block 12 carries Strong QC on 11 -> action_mroot MUST be non-zero now!
        let (b12, e12) = build_block(
            &a11.state,
            1002,
            Checksum256([0x22u8; 32]),
            antelope_primitives::QcClaim {
                block_num: 11,
                is_strong_qc: true,
            },
            Some(qc11),
        );
        let a12 = a11
            .state
            .apply_block_header(&b12, &e12, &timing)
            .expect("apply b12");
        assert!(a12.qc_verified);
        assert_eq!(a12.new_lib, 10); // Block 11 linked to 10 -> LIB still 10

        // Finalizers 0 & 1 sign Strong QC over block 12!
        let qc12 = Qc {
            block_num: 12,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature::from(
                    bls_aggregate_signatures(&[
                        bls_sign(&fin_sk0, a12.strong_digest.as_bytes()).expect("s0"),
                        bls_sign(&fin_sk1, a12.strong_digest.as_bytes()).expect("s1"),
                    ])
                    .expect("agg"),
                ),
            },
            pending_policy_sig: None,
        };

        // Block 13 carries Strong QC on 12 (whose link points 12 -> 11) -> LIB ADVANCES 10 -> 11!
        let (b13, e13) = build_block(
            &a12.state,
            1003,
            Checksum256([0x33u8; 32]),
            antelope_primitives::QcClaim {
                block_num: 12,
                is_strong_qc: true,
            },
            Some(qc12),
        );
        let a13 = a12
            .state
            .apply_block_header(&b13, &e13, &timing)
            .expect("apply b13");
        assert!(a13.qc_verified);
        assert!(a13.lib_advanced);
        assert_eq!(a13.previous_lib, 10);
        assert_eq!(a13.new_lib, 11);

        // Verify action receipt inclusion proof helper.
        let leaves = vec![
            sha256(b"receipt-0"),
            sha256(b"receipt-1"),
            sha256(b"receipt-2"),
        ];
        let root = SavannaMerkle.root(&leaves);
        let proof = SavannaMerkle::generate_inclusion_proof(&leaves, 1).expect("proof");
        assert!(SavannaBlockHeaderState::verify_action_receipt_inclusion(
            &root, &leaves[1], &proof
        ));
        assert!(!SavannaBlockHeaderState::verify_action_receipt_inclusion(
            &root, &leaves[0], &proof
        ));
    }

    #[test]
    fn alcor_200ms_30_block_round_producer_scheduling() {
        let (_, pk_a) = k1_keypair(50);
        let (_, pk_b) = k1_keypair(51);
        let prod_a = Name::from_str("producera").expect("a");
        let prod_b = Name::from_str("producerb").expect("b");

        let make_auth = |name: Name, pk: WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![make_auth(prod_a, pk_a), make_auth(prod_b, pk_b)],
        };

        let (_, fin0) = bls_finalizer(60);
        let policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![fin0],
        };
        let fin_diff = FinalizerPolicy::default()
            .create_diff(&policy)
            .expect("diff");
        let header = BlockHeader {
            timestamp: BlockSlot::new(29), // last slot of producer A's 30-block round (slots 0..29)
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256::ZERO,
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256([1u8; 32]),
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(FinalityExtension {
                    qc_claim: antelope_primitives::QcClaim {
                        block_num: 1,
                        is_strong_qc: false,
                    },
                    new_finalizer_policy_diff: Some(fin_diff),
                    new_proposer_policy_diff: None,
                })
                .to_extension()
                .expect("ext"),
            ],
        };

        let state =
            SavannaBlockHeaderState::from_savanna_genesis(header, BTreeSet::new(), schedule)
                .expect("genesis");
        // Under Alcor 30-block rounds, slot 30 belongs to producer B (slots 30..59)!
        assert_eq!(
            state
                .producer_for_block_at(BlockSlot::new(30), &TimingSpec::ALCOR_200MS)
                .expect("alcor slot 30")
                .producer_name,
            prod_b
        );
        // Under standard 12-block rounds, slot 30 is round 2 -> index 2 % 2 == 0 -> producer A!
        assert_eq!(
            state
                .producer_for_block_at(BlockSlot::new(30), &TimingSpec::ANTELOPE_500MS)
                .expect("500ms slot 30")
                .producer_name,
            prod_a
        );
    }

    #[test]
    fn dual_policy_finalizer_and_proposer_rotation_end_to_end() {
        let (sk_a, pk_a) = k1_keypair(70);
        let (sk_b, pk_b) = k1_keypair(71);
        let prod_a = Name::from_str("proda").expect("a");
        let prod_b = Name::from_str("prodb").expect("b");

        let auth = |name: Name, pk: WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let sched_v1 = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![auth(prod_a, pk_a.clone())],
        };
        let sched_v2 = ProducerAuthoritySchedule {
            version: 2,
            producers: vec![auth(prod_b, pk_b.clone())],
        };

        let (fsk0, f0) = bls_finalizer(80);
        let (fsk1, f1) = bls_finalizer(81);
        let (_fsk2, f2) = bls_finalizer(82);
        let (fsk3, f3) = bls_finalizer(83);

        let pol_g1 = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: vec![f0, f1.clone(), f2.clone()],
        };
        let pol_g2 = FinalizerPolicy {
            generation: 2,
            threshold: 2,
            finalizers: vec![f1, f2, f3],
        };

        let timing = TimingSpec::ANTELOPE_500MS;

        // Block 100 (slot 100): Savanna genesis with pol_g1 and sched_v1.
        let mut prev_id = [0x01u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let genesis_header = BlockHeader {
            timestamp: BlockSlot::new(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256([0x11u8; 32]),
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(FinalityExtension {
                    qc_claim: antelope_primitives::QcClaim {
                        block_num: 100,
                        is_strong_qc: false,
                    },
                    new_finalizer_policy_diff: Some(
                        FinalizerPolicy::default().create_diff(&pol_g1).expect("g1"),
                    ),
                    new_proposer_policy_diff: None,
                })
                .to_extension()
                .expect("ext"),
            ],
        };
        let mut state = SavannaBlockHeaderState::from_savanna_genesis(
            genesis_header,
            BTreeSet::new(),
            sched_v1,
        )
        .expect("genesis");

        let make_qc_g1 = |bn: u32, digest: &Checksum256| -> Qc {
            let mut bits = DynamicBitset::new(3);
            bits.set(0, true);
            bits.set(1, true);
            Qc {
                block_num: bn,
                active_policy_sig: QcSig {
                    strong_votes: Some(bits),
                    weak_votes: None,
                    sig: WireBlsSignature::from(
                        bls_aggregate_signatures(&[
                            bls_sign(&fsk0, digest.as_bytes()).expect("s0"),
                            bls_sign(&fsk1, digest.as_bytes()).expect("s1"),
                        ])
                        .expect("agg"),
                    ),
                },
                pending_policy_sig: None,
            }
        };

        let make_dual_qc = |bn: u32, digest: &Checksum256| -> Qc {
            // Dual finalizer f1 votes strong in both; f0 in g1 only; f3 in g2 only; f2 abstains in both.
            let mut a_bits = DynamicBitset::new(3);
            a_bits.set(0, true); // f0
            a_bits.set(1, true); // f1
            let mut p_bits = DynamicBitset::new(3);
            p_bits.set(0, true); // f1
            p_bits.set(2, true); // f3
            Qc {
                block_num: bn,
                active_policy_sig: QcSig {
                    strong_votes: Some(a_bits),
                    weak_votes: None,
                    sig: WireBlsSignature::from(
                        bls_aggregate_signatures(&[
                            bls_sign(&fsk0, digest.as_bytes()).expect("s0"),
                            bls_sign(&fsk1, digest.as_bytes()).expect("s1"),
                        ])
                        .expect("a agg"),
                    ),
                },
                pending_policy_sig: Some(QcSig {
                    strong_votes: Some(p_bits),
                    weak_votes: None,
                    sig: WireBlsSignature::from(
                        bls_aggregate_signatures(&[
                            bls_sign(&fsk1, digest.as_bytes()).expect("s1"),
                            bls_sign(&fsk3, digest.as_bytes()).expect("s3"),
                        ])
                        .expect("p agg"),
                    ),
                }),
            }
        };

        let make_qc_g2 = |bn: u32, digest: &Checksum256| -> Qc {
            let mut bits = DynamicBitset::new(3);
            bits.set(0, true); // f1
            bits.set(2, true); // f3
            Qc {
                block_num: bn,
                active_policy_sig: QcSig {
                    strong_votes: Some(bits),
                    weak_votes: None,
                    sig: WireBlsSignature::from(
                        bls_aggregate_signatures(&[
                            bls_sign(&fsk1, digest.as_bytes()).expect("s1"),
                            bls_sign(&fsk3, digest.as_bytes()).expect("s3"),
                        ])
                        .expect("g2 agg"),
                    ),
                },
                pending_policy_sig: None,
            }
        };

        let sign_and_apply = |prev: &SavannaBlockHeaderState,
                              slot: u32,
                              producer: Name,
                              sk: &[u8; 32],
                              action_mroot: Checksum256,
                              f_ext: FinalityExtension,
                              qc_opt: Option<Qc>|
         -> AppliedHeader {
            let header = BlockHeader {
                timestamp: BlockSlot::new(slot),
                producer,
                confirmed: 0,
                previous: prev.block_id(),
                transaction_mroot: Checksum256::ZERO,
                action_mroot,
                schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(f_ext)
                        .to_extension()
                        .expect("fext"),
                ],
            };
            let id = header.block_id().expect("id");
            let sig = sign_k1_compact(sk, &id).expect("sign");
            let block_exts = match qc_opt {
                Some(qc) => vec![
                    BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                        .to_extension()
                        .expect("qc ext"),
                ],
                None => Vec::new(),
            };
            let sbh = SignedBlockHeader {
                header,
                producer_signature: WireSignature::K1(sig),
            };
            prev.apply_block_header(&sbh, &block_exts, &timing)
                .expect("apply block")
        };

        // Block 101 (slot 101): proposes BOTH pol_g2 AND sched_v2 (proposal_time=101)!
        let fin_diff_g2 = pol_g1.create_diff(&pol_g2).expect("fin diff");
        let prop_diff_v2 = state
            .active_proposer_policy()
            .create_diff(&ProposerPolicy {
                proposal_time: BlockSlot::new(101),
                proposer_schedule: sched_v2,
            })
            .expect("prop diff");
        let a101 = sign_and_apply(
            &state,
            101,
            prod_a,
            &sk_a,
            Checksum256::ZERO,
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 100,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: Some(fin_diff_g2),
                new_proposer_policy_diff: Some(prop_diff_v2),
            },
            None,
        );
        state = a101.state;
        assert_eq!(state.active_finalizer_policy().generation, 1);
        assert!(state.pending_finalizer_policy().is_none());

        // Block 102 (slot 102): Strong QC on 101 -> LIB stays 100.
        let qc101 = make_qc_g1(101, &state.strong_digest());
        let a102 = sign_and_apply(
            &state,
            102,
            prod_a,
            &sk_a,
            Checksum256([1u8; 32]),
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 101,
                    is_strong_qc: true,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            },
            Some(qc101),
        );
        state = a102.state;
        assert_eq!(state.last_final_block_num(), 100);

        // Block 103 (slot 108, first block of next round! 108 = 9*12):
        // Strong QC on 102 -> LIB advances 100 -> 101!
        // Block 101's proposed pol_g2 now promotes to PENDING at block 103!
        // Also sched_v2 moves proposed -> pending at first block of round 108.
        let qc102 = make_qc_g1(102, &state.strong_digest());
        let a103 = sign_and_apply(
            &state,
            108,
            prod_a,
            &sk_a,
            Checksum256([2u8; 32]),
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 102,
                    is_strong_qc: true,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            },
            Some(qc102),
        );
        state = a103.state;
        assert_eq!(state.last_final_block_num(), 101);
        assert_eq!(state.active_finalizer_policy().generation, 1);
        assert_eq!(
            state
                .pending_finalizer_policy()
                .map(|(bn, p)| (bn, p.generation)),
            Some((103, 2))
        );

        // Block 104 (slot 120, next round boundary! 120 = 10*12):
        // Now pending proposer policy sched_v2 (proposal_time=101 <= LIB timestamp 101) activates!
        // So block 104 MUST be produced and signed by `prod_b` (`sk_b`)!
        // AND QC on block 103 MUST be a DUAL-POLICY QC covering both g1 (active) and g2 (pending)!
        let dual_qc103 = make_dual_qc(103, &state.strong_digest());
        let a104 = sign_and_apply(
            &state,
            120,
            prod_b,
            &sk_b,
            Checksum256([3u8; 32]),
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 103,
                    is_strong_qc: true,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            },
            Some(dual_qc103),
        );
        state = a104.state;
        assert_eq!(state.last_final_block_num(), 102);
        assert_eq!(state.active_proposer_policy().proposer_schedule.version, 2);
        assert_eq!(state.active_finalizer_policy().generation, 1);
        assert_eq!(
            state
                .pending_finalizer_policy()
                .map(|(bn, p)| (bn, p.generation)),
            Some((103, 2))
        );

        // Block 105 (slot 121): Dual-policy Strong QC on 104 -> LIB advances 102 -> 103!
        // Since pending_finalizer_policy was promoted at block 103 <= LIB 103,
        // pol_g2 now promotes to ACTIVE (generation 2) and pending becomes None!
        // Meanwhile latest_qc_claim (104) had active generation 1 != new active generation 2,
        // exercising Spring issue #694 `latest_qc_claim_block_active_finalizer_policy`!
        let dual_qc104 = make_dual_qc(104, &state.strong_digest());
        let a105 = sign_and_apply(
            &state,
            121,
            prod_b,
            &sk_b,
            Checksum256([4u8; 32]),
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 104,
                    is_strong_qc: true,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            },
            Some(dual_qc104),
        );
        state = a105.state;
        assert_eq!(state.last_final_block_num(), 103);
        assert_eq!(state.active_finalizer_policy().generation, 2);
        assert!(state.pending_finalizer_policy().is_none());

        // Block 106 (slot 122): Single-policy Strong QC under NEW active generation 2 on block 105!
        let qc105 = make_qc_g2(105, &state.strong_digest());
        let a106 = sign_and_apply(
            &state,
            122,
            prod_b,
            &sk_b,
            Checksum256([5u8; 32]),
            FinalityExtension {
                qc_claim: antelope_primitives::QcClaim {
                    block_num: 105,
                    is_strong_qc: true,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            },
            Some(qc105),
        );
        assert!(a106.qc_verified);
        assert_eq!(a106.new_lib, 104);
        assert_eq!(a106.state.active_finalizer_policy().generation, 2);
    }

    #[test]
    fn build_next_header_state_round_trips_apply_block_header_and_fork_choice() {
        let sk_a = [0x31u8; 32];
        let sk_b = [0x32u8; 32];
        let pk_a = antelope_crypto::PrivateKey::from_k1_bytes(sk_a)
            .unwrap()
            .public_key();
        let pk_b = antelope_crypto::PrivateKey::from_k1_bytes(sk_b)
            .unwrap()
            .public_key();
        let prod_a = "proda".parse::<Name>().unwrap();
        let prod_b = "prodb".parse::<Name>().unwrap();
        let timing = TimingSpec::ANTELOPE_500MS;

        let fin_sks: Vec<[u8; 32]> = (1u8..=3).map(|i| [i.wrapping_mul(17); 32]).collect();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: antelope_crypto::bls_public_key_from_secret(
                        &antelope_crypto::bls_secret_key_from_seed(sk).unwrap(),
                    )
                    .unwrap(),
                })
                .collect(),
        };
        let mk_prod = |name: Name, pk: antelope_primitives::WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(antelope_primitives::BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![antelope_primitives::KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![mk_prod(prod_a, pk_a), mk_prod(prod_b, pk_b)],
        };
        let gen_fin_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(
                FinalizerPolicy::default().create_diff(&fin_pol).unwrap(),
            ),
            new_proposer_policy_diff: None,
        };
        let mut prev_id_bytes = [0u8; 32];
        prev_id_bytes[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id_bytes),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(gen_fin_ext)
                    .to_extension()
                    .unwrap(),
            ],
        };
        let parent =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .expect("genesis");

        let built = parent
            .build_next_header_state(
                NextHeaderBuildInput {
                    timestamp: BlockSlot(101),
                    producer: prod_a,
                    transaction_mroot: Checksum256([0xabu8; 32]),
                    qc_claim: QcClaim {
                        block_num: 100,
                        is_strong: false,
                    },
                    finality_mroot_claim: Checksum256::ZERO,
                    new_protocol_feature_activations: vec![Checksum256([0x44u8; 32])],
                    new_proposer_policy: None,
                    new_finalizer_policy: None,
                },
                &timing,
            )
            .expect("build next header state");

        // Sign built.state.header().block_id() and verify `apply_block_header` produces IDENTICAL state!
        let sig = antelope_crypto::sign_k1_compact(&sk_a, &built.block_id).unwrap();
        let signed = SignedBlockHeader {
            header: built.state.header().clone(),
            producer_signature: WireSignature::K1(sig),
        };
        let verified = parent
            .apply_block_header(&signed, &[], &timing)
            .expect("built header must pass apply_block_header");
        assert_eq!(verified.block_id, built.block_id);
        assert_eq!(verified.strong_digest, built.strong_digest);
        assert_eq!(verified.weak_digest, built.weak_digest);
        assert_eq!(verified.state, built.state);

        // Competing fork at later slot 102 beats slot 101 under Savanna fork choice.
        let built_later = parent
            .build_next_header_state(
                NextHeaderBuildInput {
                    timestamp: BlockSlot(102),
                    producer: prod_a,
                    transaction_mroot: Checksum256([0xabu8; 32]),
                    qc_claim: QcClaim {
                        block_num: 100,
                        is_strong: false,
                    },
                    finality_mroot_claim: Checksum256::ZERO,
                    new_protocol_feature_activations: Vec::new(),
                    new_proposer_policy: None,
                    new_finalizer_policy: None,
                },
                &timing,
            )
            .expect("build later");
        assert!(built_later.state.is_better_fork_than(&built.state));
        assert!(!built.state.is_better_fork_than(&built_later.state));
    }

    #[test]
    fn savanna_action_proof_verifies_end_to_end_and_rejects_every_tamper() {
        use antelope_crypto::MerkleTree;

        let mut valid = SavannaValidState::default();
        // Append 5 historical blocks first to populate a non-trivial validation_tree frontier.
        for bn in 1u32..=5 {
            let leaf = FinalityLeafNode::new(
                bn,
                BlockSlot(100 + bn),
                BlockSlot(99 + bn),
                sha256(&bn.to_le_bytes()),
                sha256(&[bn as u8, 0xaa]),
            );
            valid = valid.advance(0, 0, &leaf).unwrap();
        }

        let target_bn = 6u32;
        let target_ts = BlockSlot(106);
        let parent_ts = BlockSlot(105);
        let strong_digest = sha256(b"block-6-strong-digest");
        let receipts: Vec<Checksum256> = (0u8..7)
            .map(|i| sha256(&[b"receipt-".as_slice(), &[i]].concat()))
            .collect();
        let action_mroot = SavannaMerkle.root(&receipts);
        let leaf =
            FinalityLeafNode::new(target_bn, target_ts, parent_ts, strong_digest, action_mroot);
        let pre_validation_tree = valid.validation_tree.clone();
        let next_valid = valid.advance(0, 4, &leaf).unwrap();
        let claimed_finality_mroot = next_valid.validation_tree.root();

        let action_proof = SavannaMerkle::generate_inclusion_proof(&receipts, 4).unwrap();
        let proof = SavannaActionProof {
            finality_leaf: leaf,
            pre_validation_tree,
            receipt_digest: receipts[4],
            action_proof,
        };
        let ctx = SavannaActionProofContext {
            expected_block_num: target_bn,
            expected_timestamp: target_ts,
            expected_parent_timestamp: Some(parent_ts),
            expected_strong_digest: strong_digest,
            claimed_finality_mroot,
        };

        assert_eq!(
            verify_savanna_action_proof(&ctx, &proof).unwrap(),
            action_mroot
        );

        // 1. Tamper receipt digest
        let mut bad = proof.clone();
        bad.receipt_digest.0[0] ^= 0x01;
        assert!(verify_savanna_action_proof(&ctx, &bad).is_err());

        // 2. Tamper action_mroot inside leaf
        let mut bad = proof.clone();
        bad.finality_leaf.action_mroot.0[31] ^= 0x80;
        assert!(verify_savanna_action_proof(&ctx, &bad).is_err());

        // 3. Tamper pre_validation_tree hash
        let mut bad = proof.clone();
        bad.pre_validation_tree.trees[0].0[0] ^= 0x01;
        assert!(verify_savanna_action_proof(&ctx, &bad).is_err());

        // 4. Malformed pre_validation_tree popcount mismatch
        let mut bad = proof.clone();
        bad.pre_validation_tree.mask ^= 0x100;
        assert!(verify_savanna_action_proof(&ctx, &bad).is_err());

        // 5. Wrong claimed_finality_mroot
        let mut bad_ctx = ctx;
        bad_ctx.claimed_finality_mroot.0[0] ^= 0xff;
        assert!(verify_savanna_action_proof(&bad_ctx, &proof).is_err());

        // 6. Wrong strong_digest binding
        let mut bad_ctx = ctx;
        bad_ctx.expected_strong_digest.0[1] ^= 0x01;
        assert!(verify_savanna_action_proof(&bad_ctx, &proof).is_err());

        // 7. Wrong block_num / parent_timestamp
        let mut bad_ctx = ctx;
        bad_ctx.expected_block_num += 1;
        assert!(verify_savanna_action_proof(&bad_ctx, &proof).is_err());
        let mut bad_ctx = ctx;
        bad_ctx.expected_parent_timestamp = Some(BlockSlot(999));
        assert!(verify_savanna_action_proof(&bad_ctx, &proof).is_err());
    }

    #[test]
    fn pq_apply_block_with_preimage_matches_savanna_digest_v1_and_is_atomic_on_mismatch() {
        use crate::quorum::{PqFinalizerAuthority, PqFinalizerPolicy};
        use antelope_primitives::WireFinalizerPublicKey;

        let bls_sk = bls_secret_key_from_seed(b"preimage-parity-bls-000000000001").unwrap();
        let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();
        let pol = PqFinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![PqFinalizerAuthority {
                description: "fin0".into(),
                weight: 1,
                public_key: WireFinalizerPublicKey::Bls(bls_pk.0),
            }],
        };
        let mut g_id = [0x11u8; 32];
        g_id[0..4].copy_from_slice(&100u32.to_be_bytes());
        let mut b101_id = [0x22u8; 32];
        b101_id[0..4].copy_from_slice(&101u32.to_be_bytes());

        let mut pq = PqFinalityState::from_genesis(
            Checksum256(g_id),
            BlockSlot::new(500),
            sha256(b"g100"),
            pol,
        )
        .unwrap();
        let before = pq.clone();

        let claim = sha256(b"claim-mroot");
        let l2 = sha256(b"l2-commitments");
        let expected = compute_finality_digest_v1(1, 1, claim, l2).unwrap();
        let mut wrong = expected;
        wrong.0[0] ^= 0xFF;

        // Mismatched expected digest MUST fail atomically with zero state mutation!
        assert!(matches!(
            pq.apply_block_with_preimage(
                Checksum256(b101_id),
                BlockSlot::new(501),
                PqFinalityDigestPreimage {
                    finality_mroot_claim: claim,
                    l2_commitments_digest: l2,
                },
                Some(wrong),
                None,
                None,
                None,
            ),
            Err(FinalityError::InvalidQcClaim { block_num: 101, .. })
        ));
        assert_eq!(pq.head_ref(), before.head_ref());

        // Authentic preimage succeeds and stores exact derived `finality_digest_data_v1`!
        let (out, derived) = pq
            .apply_block_with_preimage(
                Checksum256(b101_id),
                BlockSlot::new(501),
                PqFinalityDigestPreimage {
                    finality_mroot_claim: claim,
                    l2_commitments_digest: l2,
                },
                Some(expected),
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(out.block_num, 101);
        assert_eq!(derived, expected);
        assert_eq!(pq.head_ref().finality_digest, expected);
    }
}

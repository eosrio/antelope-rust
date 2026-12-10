//! Core stateful Savanna BFT & Post-Quantum light-client verifiers and stateless
//! cryptographic proof verification routines backing `antelope-light-wasm`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;
use std::sync::Arc;

use antelope_crypto::{
    BlsPublicKey, MerkleTree, SavannaMerkle, SavannaMerkleProof, bls_public_key_to_str,
};
use antelope_finality::{
    AppliedHeader, FinalizerPolicy, PqFinalityDigestPreimage, PqFinalityState, PqFinalizerPolicy,
    ResolvedFinalizerPolicies, ResolvedPqFinalizerPolicies, SavannaActionProof,
    SavannaActionProofContext, SavannaBlockHeaderState, SavannaBootstrapState,
    verify_pq_qc_resolved, verify_qc, verify_savanna_action_proof,
};
use antelope_primitives::{
    BlockExtension, BlockHeader, BlockSlot, Checksum256, DynamicBitset, Extension, FcDecode, PqQc,
    ProducerAuthoritySchedule, Qc, SignedBlockHeader, TimingSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::parsers::{
    decode_signed_block_header_and_extensions, extract_v8_block_state_section, parse_rpc_block_json,
};

/// Maximum number of recently verified block records retained in memory for action-proof anchoring.
const MAX_VERIFIED_BLOCK_CACHE: usize = 1024;

/// Summary of an individual finalizer inside the active or pending policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinalizerMemberSummary {
    /// Zero-based index inside the policy's `finalizers` array (matches QC bitset indices).
    pub index: usize,
    /// Human-readable description from the on-chain finalizer authority.
    pub description: String,
    /// Voting weight.
    pub weight: u64,
    /// Spring `PUB_BLS_...` formatted public key (falls back to lowercase hex if non-standard).
    pub public_key: String,
}

/// Summary of a Savanna finalizer policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FinalizerPolicySummary {
    /// Policy generation number.
    pub generation: u32,
    /// Required quorum weight threshold.
    pub threshold: u64,
    /// Sum of weights across all members.
    pub total_weight: u64,
    /// Finalizer members in canonical policy order.
    pub finalizers: Vec<FinalizerMemberSummary>,
}

/// Detailed telemetry returned for every verified block applied to [`CoreSavannaLightClient`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedBlockSummary {
    /// Block height.
    pub block_num: u32,
    /// Canonical block ID (64-char lowercase hex).
    pub block_id: String,
    /// Producer account name.
    pub producer: String,
    /// Block timestamp slot (`BlockSlot::as_u32()`).
    pub timestamp_slot: u32,
    /// Strong Savanna finality digest (`compute_finality_digest()`).
    pub strong_digest: String,
    /// Weak Savanna finality digest (`strong_digest || "WEAK"` -> hex 72 chars).
    pub weak_digest_hex: String,
    /// `header.action_mroot` (in Savanna, this is the `finality_mroot_claim` for `qc_claim_block_num`).
    pub finality_mroot_claim: String,
    /// Block number claimed in `FinalityExtension.qc_claim`.
    pub qc_claim_block_num: u32,
    /// Whether `FinalityExtension.qc_claim` is strong (`true`) or weak (`false`).
    pub qc_claim_is_strong: bool,
    /// Whether a BLS12-381 QC extension was attached and cryptographically verified on this block.
    pub qc_verified: bool,
    /// Target block height certified by the verified QC, if any.
    pub qc_target_block_num: Option<u32>,
    /// Whether the verified QC was strong (`Some(true)`), weak (`Some(false)`), or absent (`None`).
    pub qc_is_strong: Option<bool>,
    /// Zero-based indices of active-policy finalizers who cast strong votes in this block's QC.
    pub qc_strong_signer_indices: Vec<usize>,
    /// Zero-based indices of active-policy finalizers who cast weak votes in this block's QC.
    pub qc_weak_signer_indices: Vec<usize>,
    /// Whether this QC also carried a verified pending-policy signature (dual-policy transition).
    pub qc_dual_policy: bool,
    /// Last irreversible block before applying this block.
    pub previous_lib: u32,
    /// Last irreversible block after applying this block.
    pub new_lib: u32,
    /// `true` iff `new_lib > previous_lib`.
    pub lib_advanced: bool,
    /// Active finalizer policy generation after applying this block.
    pub active_finalizer_policy_generation: u32,
    /// Active proposer schedule version after applying this block.
    pub active_proposer_policy_version: u32,
    /// Transaction count when decoded from full `signed_block` or JSON block, if available.
    pub transaction_count: Option<u32>,
}

/// Snapshot of the current verified state of [`CoreSavannaLightClient`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LightClientStatus {
    /// Current verified head block number.
    pub head_block_num: u32,
    /// Current verified head block ID (hex).
    pub head_block_id: String,
    /// Current verified head timestamp slot.
    pub head_timestamp_slot: u32,
    /// Current verified head producer account name.
    pub head_producer: String,
    /// Current verified last irreversible block number.
    pub last_irreversible_block_num: u32,
    /// Configured block interval in milliseconds.
    pub block_interval_ms: u64,
    /// Configured consecutive blocks per producer round.
    pub blocks_per_round: u32,
    /// Active finalizer policy summary.
    pub active_finalizer_policy: FinalizerPolicySummary,
    /// Pending finalizer policy generation, if a rotation is currently in flight.
    pub pending_finalizer_policy_generation: Option<u32>,
    /// Active proposer policy schedule version.
    pub active_proposer_policy_version: u32,
    /// Number of producers in the active proposer schedule.
    pub active_proposer_count: usize,
    /// Total blocks cryptographically verified since bootstrap.
    pub blocks_verified: u64,
    /// Total strong BLS12-381 QCs verified since bootstrap.
    pub strong_qcs_verified: u64,
    /// Total weak BLS12-381 QCs verified since bootstrap.
    pub weak_qcs_verified: u64,
    /// Total LIB advances since bootstrap.
    pub lib_advancements: u64,
    /// Number of verified block entries cached for action-proof anchoring.
    pub cached_verified_blocks: usize,
    /// Number of BLS-certified `finality_mroot_claim` anchors cached for action-proof verification.
    pub cached_certified_mroots: usize,
}

/// Result of end-to-end two-step [`SavannaActionProof`] verification against the light client's
/// own cryptographically verified Savanna headers and QCs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedActionProofSummary {
    /// Always `true` on `Ok` return.
    pub verified: bool,
    /// `true` iff `block_num <= last_irreversible_block_num` (irreversibly finalized by Savanna BFT).
    pub finalized: bool,
    /// Block height containing the proven action receipt.
    pub block_num: u32,
    /// Verified block ID of `block_num`.
    pub block_id: String,
    /// Subsequent block height whose BLS-verified header carried the `finality_mroot_claim`
    /// certifying `block_num`.
    pub certified_by_block_num: u32,
    /// Authenticated per-block `action_mroot` proven inside `finality_leaf`.
    pub action_mroot: String,
    /// BLS-certified `finality_mroot_claim` (`validation_tree.root()` after `block_num`).
    pub claimed_finality_mroot: String,
    /// Verified action receipt digest.
    pub receipt_digest: String,
    /// Zero-based index of the proven action inside the block's action-receipt tree.
    pub leaf_index: usize,
    /// Total action receipts in `block_num`.
    pub leaf_count: usize,
}

/// Internal record cached per verified block to anchor end-to-end [`SavannaActionProof`] checks.
#[derive(Debug, Clone)]
struct VerifiedBlockAnchor {
    block_id: Checksum256,
    timestamp: BlockSlot,
    parent_timestamp: Option<BlockSlot>,
    strong_digest: Checksum256,
}

/// Certified `finality_mroot_claim` anchor recorded when a subsequent verified block claims a QC
/// over `target_block_num`.
#[derive(Debug, Clone, Copy)]
struct CertifiedMrootAnchor {
    certified_by_block_num: u32,
    finality_mroot_claim: Checksum256,
}

/// Stateful Savanna BFT light client verifying block headers, producer signatures, dual-policy
/// BLS12-381 QCs, policy transitions, LIB advancement, and end-to-end action inclusion proofs.
pub struct CoreSavannaLightClient {
    state: SavannaBlockHeaderState,
    timing: TimingSpec,
    blocks_verified: u64,
    strong_qcs_verified: u64,
    weak_qcs_verified: u64,
    lib_advancements: u64,
    verified_blocks: BTreeMap<u32, VerifiedBlockAnchor>,
    verified_order: VecDeque<u32>,
    certified_finality_mroots: BTreeMap<u32, CertifiedMrootAnchor>,
    certified_order: VecDeque<u32>,
}

/// Input payload for bootstrapping a Savanna light client from a Savanna genesis block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavannaGenesisInput {
    /// Genesis block header (must contain `FinalityExtension` with initial `new_finalizer_policy_diff`).
    pub header: BlockHeader,
    /// Initial active proposer authority schedule.
    pub active_schedule: ProducerAuthoritySchedule,
    /// Optional initially activated protocol feature digests.
    #[serde(default)]
    pub activated_protocol_features: BTreeSet<Checksum256>,
}

impl CoreSavannaLightClient {
    fn from_state(state: SavannaBlockHeaderState, timing: TimingSpec) -> Result<Self, String> {
        let mut client = Self {
            state,
            timing,
            blocks_verified: 0,
            strong_qcs_verified: 0,
            weak_qcs_verified: 0,
            lib_advancements: 0,
            verified_blocks: BTreeMap::new(),
            verified_order: VecDeque::new(),
            certified_finality_mroots: BTreeMap::new(),
            certified_order: VecDeque::new(),
        };
        // Seed anchor for the bootstrap head block itself so proofs on the bootstrap block can
        // immediately anchor once the very next block certifies its QC claim!
        let head_bn = client.state.block_num();
        let head_digest = client
            .state
            .compute_finality_digest()
            .map_err(|e| format!("failed computing bootstrap head finality_digest: {e}"))?;
        client.record_verified_block(
            head_bn,
            VerifiedBlockAnchor {
                block_id: client.state.block_id(),
                timestamp: client.state.timestamp(),
                parent_timestamp: None,
                strong_digest: head_digest,
            },
        );
        Ok(client)
    }

    /// Bootstraps from raw Spring v8 `eosio::chain::block_state` section payload bytes.
    pub fn from_snapshot_v8_section(
        section_bytes: &[u8],
        timing: TimingSpec,
    ) -> Result<Self, String> {
        let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(section_bytes)
            .map_err(|e| format!("failed decoding Spring v8 block_state section: {e}"))?;
        let state = SavannaBlockHeaderState::from_bootstrap(bootstrap)
            .map_err(|e| format!("failed initializing SavannaBlockHeaderState: {e}"))?;
        Self::from_state(state, timing)
    }

    /// Bootstraps directly from a raw uncompressed Spring v8 portable snapshot prefix
    /// (validating magic + v8 header, rejecting v7 and older, extracting `block_state`).
    pub fn from_snapshot_v8_prefix(
        snapshot_prefix: &[u8],
        timing: TimingSpec,
    ) -> Result<Self, String> {
        let section = extract_v8_block_state_section(snapshot_prefix)?;
        Self::from_snapshot_v8_section(&section, timing)
    }

    /// Bootstraps from a JSON-serialized [`SavannaBootstrapState`] (or a `/v1/chain/get_light_bootstrap`
    /// envelope containing a `"bootstrap"` field).
    pub fn from_bootstrap_json(bootstrap_json: &str, timing: TimingSpec) -> Result<Self, String> {
        let val: Value = serde_json::from_str(bootstrap_json)
            .map_err(|e| format!("invalid bootstrap JSON: {e}"))?;
        let inner = val
            .get("bootstrap")
            .filter(|v| v.is_object())
            .unwrap_or(&val);
        let bootstrap: SavannaBootstrapState = serde_json::from_value(inner.clone())
            .map_err(|e| format!("failed deserializing SavannaBootstrapState: {e}"))?;
        let state = SavannaBlockHeaderState::from_bootstrap(bootstrap)
            .map_err(|e| format!("failed initializing SavannaBlockHeaderState: {e}"))?;
        Self::from_state(state, timing)
    }

    /// Bootstraps from a JSON-serialized [`SavannaGenesisInput`].
    pub fn from_genesis_json(genesis_json: &str, timing: TimingSpec) -> Result<Self, String> {
        let input: SavannaGenesisInput = serde_json::from_str(genesis_json)
            .map_err(|e| format!("invalid SavannaGenesisInput JSON: {e}"))?;
        let state = SavannaBlockHeaderState::from_savanna_genesis(
            input.header,
            input.activated_protocol_features,
            input.active_schedule,
        )
        .map_err(|e| format!("failed initializing Savanna genesis state: {e}"))?;
        Self::from_state(state, timing)
    }

    /// Verifies and applies a raw `fc::raw`-encoded Spring `signed_block`
    /// (exact wire format returned by `/v1/chain/get_raw_block` or P2P).
    pub fn apply_signed_block_bytes(
        &mut self,
        raw_block: &[u8],
    ) -> Result<AppliedBlockSummary, String> {
        let (sbh, block_exts, tx_count) = decode_signed_block_header_and_extensions(raw_block)?;
        self.apply_parsed_block(&sbh, &block_exts, Some(tx_count))
    }

    /// Verifies and applies raw `fc::raw`-encoded `SignedBlockHeader` and `Vec<Extension>` buffers.
    pub fn apply_header_and_extensions_bytes(
        &mut self,
        sbh_bytes: &[u8],
        bext_bytes: &[u8],
    ) -> Result<AppliedBlockSummary, String> {
        let sbh = SignedBlockHeader::from_fc_bytes_exact(sbh_bytes, "SignedBlockHeader")
            .map_err(|e| format!("failed decoding SignedBlockHeader: {e}"))?;
        let block_exts = Vec::<Extension>::from_fc_bytes_exact(bext_bytes, "Vec<Extension>")
            .map_err(|e| format!("failed decoding block_extensions: {e}"))?;
        self.apply_parsed_block(&sbh, &block_exts, None)
    }

    /// Verifies and applies a Spring JSON block object from `/v1/chain/get_block_header`
    /// (`include_extensions: true`), `/v1/chain/get_block`, or `/v1/chain/get_raw_block`.
    pub fn apply_rpc_block_json(
        &mut self,
        block_json: &str,
    ) -> Result<AppliedBlockSummary, String> {
        let val: Value =
            serde_json::from_str(block_json).map_err(|e| format!("invalid block JSON: {e}"))?;
        let (sbh, block_exts, tx_count) = parse_rpc_block_json(&val, &self.timing)?;
        self.apply_parsed_block(&sbh, &block_exts, tx_count)
    }

    fn apply_parsed_block(
        &mut self,
        sbh: &SignedBlockHeader,
        block_exts: &[Extension],
        tx_count: Option<u32>,
    ) -> Result<AppliedBlockSummary, String> {
        let parent_timestamp = self.state.timestamp();
        let applied: AppliedHeader = self
            .state
            .apply_block_header(sbh, block_exts, &self.timing)
            .map_err(|e| format!("Savanna block verification failed: {e}"))?;

        let (qc_target_block_num, qc_is_strong, strong_indices, weak_indices, qc_dual_policy) =
            extract_verified_qc_details(block_exts, applied.qc_verified);

        let finality_ext = sbh
            .header
            .extract_finality_extension()
            .map_err(|e| format!("failed extracting FinalityExtension: {e}"))?
            .ok_or_else(|| "verified Savanna block missing FinalityExtension".to_owned())?;

        // Record certified `finality_mroot_claim` whenever a block's QC claim certifies an
        // ancestor block (note: in Savanna, `header.action_mroot` is the `validation_tree.root()`
        // of `qc_claim.block_num` when `applied.qc_verified` is true, or whenever the claim
        // targets a known block with non-zero finality_mroot_claim).
        let finality_mroot_claim = sbh.header.action_mroot;
        if applied.qc_verified && finality_mroot_claim != Checksum256::ZERO {
            self.record_certified_mroot(
                finality_ext.qc_claim.block_num,
                CertifiedMrootAnchor {
                    certified_by_block_num: applied.block_num,
                    finality_mroot_claim,
                },
            );
        }

        self.record_verified_block(
            applied.block_num,
            VerifiedBlockAnchor {
                block_id: applied.block_id,
                timestamp: sbh.header.timestamp,
                parent_timestamp: Some(parent_timestamp),
                strong_digest: applied.strong_digest,
            },
        );

        self.blocks_verified += 1;
        if let Some(is_strong) = qc_is_strong {
            if is_strong {
                self.strong_qcs_verified += 1;
            } else {
                self.weak_qcs_verified += 1;
            }
        }
        if applied.lib_advanced {
            self.lib_advancements += 1;
        }

        let summary = AppliedBlockSummary {
            block_num: applied.block_num,
            block_id: applied.block_id.to_string(),
            producer: sbh.header.producer.to_string(),
            timestamp_slot: sbh.header.timestamp.as_u32(),
            strong_digest: applied.strong_digest.to_string(),
            weak_digest_hex: hex::encode(applied.weak_digest),
            finality_mroot_claim: finality_mroot_claim.to_string(),
            qc_claim_block_num: finality_ext.qc_claim.block_num,
            qc_claim_is_strong: finality_ext.qc_claim.is_strong_qc,
            qc_verified: applied.qc_verified,
            qc_target_block_num,
            qc_is_strong,
            qc_strong_signer_indices: strong_indices,
            qc_weak_signer_indices: weak_indices,
            qc_dual_policy,
            previous_lib: applied.previous_lib,
            new_lib: applied.new_lib,
            lib_advanced: applied.lib_advanced,
            active_finalizer_policy_generation: applied.state.active_finalizer_policy().generation,
            active_proposer_policy_version: applied
                .state
                .active_proposer_policy()
                .proposer_schedule
                .version,
            transaction_count: tx_count,
        };

        self.state = applied.state;
        Ok(summary)
    }

    /// Performs complete two-step zero-trust verification of a [`SavannaActionProof`] anchored
    /// against this light client's own BLS-verified block metadata and `finality_mroot_claim`.
    ///
    /// When `require_finalized` is `true`, rejects proofs for blocks still above
    /// `last_irreversible_block_num`.
    pub fn verify_finalized_action_proof(
        &self,
        proof: &SavannaActionProof,
        require_finalized: bool,
    ) -> Result<VerifiedActionProofSummary, String> {
        let target_bn = proof.finality_leaf.block_num;
        let finalized = target_bn <= self.state.last_final_block_num();
        if require_finalized && !finalized {
            return Err(format!(
                "block #{target_bn} is not yet finalized (current LIB=#{})",
                self.state.last_final_block_num()
            ));
        }

        let block_anchor = self.verified_blocks.get(&target_bn).ok_or_else(|| {
            format!(
                "block #{target_bn} is not in this light client's verified block cache (sync past #{target_bn} first)"
            )
        })?;
        let mroot_anchor = self.certified_finality_mroots.get(&target_bn).ok_or_else(|| {
            format!(
                "no BLS-verified finality_mroot_claim cached for block #{target_bn} yet (apply the subsequent block carrying a QC for #{target_bn})"
            )
        })?;

        let ctx = SavannaActionProofContext {
            expected_block_num: target_bn,
            expected_timestamp: block_anchor.timestamp,
            expected_parent_timestamp: block_anchor.parent_timestamp,
            expected_strong_digest: block_anchor.strong_digest,
            claimed_finality_mroot: mroot_anchor.finality_mroot_claim,
        };

        let verified_action_mroot = verify_savanna_action_proof(&ctx, proof)
            .map_err(|e| format!("Savanna action proof rejected: {e}"))?;

        Ok(VerifiedActionProofSummary {
            verified: true,
            finalized,
            block_num: target_bn,
            block_id: block_anchor.block_id.to_string(),
            certified_by_block_num: mroot_anchor.certified_by_block_num,
            action_mroot: verified_action_mroot.to_string(),
            claimed_finality_mroot: mroot_anchor.finality_mroot_claim.to_string(),
            receipt_digest: proof.receipt_digest.to_string(),
            leaf_index: proof.action_proof.leaf_index,
            leaf_count: proof.action_proof.leaf_count,
        })
    }

    /// Returns a complete JSON-serializable summary of current light-client state and counters.
    #[must_use]
    pub fn status(&self) -> LightClientStatus {
        LightClientStatus {
            head_block_num: self.state.block_num(),
            head_block_id: self.state.block_id().to_string(),
            head_timestamp_slot: self.state.timestamp().as_u32(),
            head_producer: self.state.header().producer.to_string(),
            last_irreversible_block_num: self.state.last_final_block_num(),
            block_interval_ms: self.timing.block_interval_ms,
            blocks_per_round: self.timing.blocks_per_round,
            active_finalizer_policy: summarize_finalizer_policy(
                self.state.active_finalizer_policy(),
            ),
            pending_finalizer_policy_generation: self
                .state
                .pending_finalizer_policy()
                .map(|(_, p)| p.generation),
            active_proposer_policy_version: self
                .state
                .active_proposer_policy()
                .proposer_schedule
                .version,
            active_proposer_count: self
                .state
                .active_proposer_policy()
                .proposer_schedule
                .producers
                .len(),
            blocks_verified: self.blocks_verified,
            strong_qcs_verified: self.strong_qcs_verified,
            weak_qcs_verified: self.weak_qcs_verified,
            lib_advancements: self.lib_advancements,
            cached_verified_blocks: self.verified_blocks.len(),
            cached_certified_mroots: self.certified_finality_mroots.len(),
        }
    }

    /// Exports the current verified head state as a compact portable [`SavannaBootstrapState`] JSON
    /// suitable for persisting in `localStorage` / IndexedDB and resuming instantly later.
    pub fn export_bootstrap_json(&self) -> Result<String, String> {
        let bs = self.state.to_bootstrap();
        serde_json::to_string(&bs).map_err(|e| format!("failed serializing bootstrap state: {e}"))
    }

    fn record_verified_block(&mut self, block_num: u32, anchor: VerifiedBlockAnchor) {
        if self.verified_blocks.insert(block_num, anchor).is_none() {
            self.verified_order.push_back(block_num);
            while self.verified_order.len() > MAX_VERIFIED_BLOCK_CACHE {
                if let Some(old_bn) = self.verified_order.pop_front() {
                    self.verified_blocks.remove(&old_bn);
                }
            }
        }
    }

    fn record_certified_mroot(&mut self, target_bn: u32, anchor: CertifiedMrootAnchor) {
        if self
            .certified_finality_mroots
            .insert(target_bn, anchor)
            .is_none()
        {
            self.certified_order.push_back(target_bn);
            while self.certified_order.len() > MAX_VERIFIED_BLOCK_CACHE {
                if let Some(old_bn) = self.certified_order.pop_front() {
                    self.certified_finality_mroots.remove(&old_bn);
                }
            }
        }
    }
}

/// Genesis input for Track P1 Post-Quantum Savanna light client (`PqFinalityState`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqGenesisInput {
    /// Genesis block ID (hex).
    pub block_id: Checksum256,
    /// Genesis block slot.
    pub timestamp_slot: u32,
    /// Genesis strong finality digest (hex).
    pub finality_digest: Checksum256,
    /// Initial active [`PqFinalizerPolicy`] (`BLS`, `ML-DSA-87`, `LMS`, or `HSS`).
    pub active_policy: PqFinalizerPolicy,
}

/// Incoming block input for [`CorePqSavannaLightClient::apply_pq_block_json`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqBlockInput {
    /// Block ID (hex, top 4 bytes = big-endian `block_num`).
    pub block_id: Checksum256,
    /// Block timestamp slot.
    pub timestamp_slot: u32,
    /// Optional caller-asserted strong finality digest (hex).
    ///
    /// When [`Self::l2_commitments_digest`] is supplied, [`CorePqSavannaLightClient::apply_pq_block`]
    /// recomputes the canonical `finality_digest_data_v1` digest from `(1, 0, active_gen,
    /// last_pending_gen, finality_mroot_claim, l2_commitments_digest)` and **rejects** the block
    /// if `finality_digest` is also supplied and differs.
    ///
    /// Supplying an opaque `finality_digest` without `l2_commitments_digest` is ONLY permitted
    /// when `finality_mroot_claim` is `None` (header-only LIB tracking); any block carrying
    /// `finality_mroot_claim: Some(_)` without `l2_commitments_digest` is unconditionally rejected.
    #[serde(default)]
    pub finality_digest: Option<Checksum256>,
    /// Optional `header.action_mroot` (`finality_mroot_claim`) certifying `qc.block_num`'s
    /// cumulative validation tree root for trustless two-step [`SavannaActionProof`] verification.
    ///
    /// Requires [`Self::l2_commitments_digest`] so the claim is cryptographically bound into this
    /// block's `finality_digest_data_v1`, and is only promoted into the certified anchor cache
    /// once a subsequent block carries a verified [`PqQc`] signing this block's derived digest.
    #[serde(default)]
    pub finality_mroot_claim: Option<Checksum256>,
    /// Level-2 Savanna commitments digest (`SavannaBlockHeaderState::compute_l2_commitments_digest`).
    /// Required whenever `finality_mroot_claim` is `Some(_)` or `finality_digest` is `None`.
    #[serde(default)]
    pub l2_commitments_digest: Option<Checksum256>,
    /// Optional Track P1 Post-Quantum Quorum Certificate (`PqQc`).
    #[serde(default)]
    pub qc: Option<PqQc>,
    /// Optional new PQ finalizer policy proposed at this block.
    #[serde(default)]
    pub new_policy_proposal: Option<PqFinalizerPolicy>,
}

/// Result returned when applying a block to [`CorePqSavannaLightClient`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqAppliedBlockSummary {
    /// Block number.
    pub block_num: u32,
    /// Block ID (hex).
    pub block_id: String,
    /// Last irreversible block before applying this block.
    pub previous_lib: u32,
    /// Last irreversible block after applying this block.
    pub new_lib: u32,
    /// `true` iff LIB advanced.
    pub lib_advanced: bool,
    /// Whether a `PqQc` was attached and verified.
    pub qc_verified: bool,
    /// Whether a dual-policy PQ QC verified both active and pending policies.
    pub dual_policy_qc_verified: bool,
    /// Whether the pending PQ policy promoted to active on this block.
    pub policy_promoted: bool,
    /// Active PQ policy generation after applying this block.
    pub active_policy_generation: u32,
    /// Pending PQ policy generation, if any.
    pub pending_policy_generation: Option<u32>,
}

/// Status summary for [`CorePqSavannaLightClient`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqLightClientStatus {
    /// Current verified head block number.
    pub head_block_num: u32,
    /// Current verified head block ID (hex).
    pub head_block_id: String,
    /// Current verified last irreversible block number.
    pub last_irreversible_block_num: u32,
    /// Active PQ finalizer policy generation.
    pub active_policy_generation: u32,
    /// Active PQ policy threshold.
    pub active_policy_threshold: u64,
    /// Active PQ policy finalizer count.
    pub active_policy_finalizer_count: usize,
    /// Pending PQ finalizer policy generation, if any.
    pub pending_policy_generation: Option<u32>,
    /// Total blocks verified.
    pub blocks_verified: u64,
    /// Total PQ QCs verified.
    pub pq_qcs_verified: u64,
    /// Total completed policy promotions (e.g., BLS -> ML-DSA-87 / ML-DSA-65 / FN-DSA / LMS).
    pub promotions_completed: u64,
    /// Number of verified block entries cached for action-proof anchoring.
    pub cached_verified_blocks: usize,
    /// Number of PQ-certified `finality_mroot_claim` anchors cached for action-proof verification.
    pub cached_certified_mroots: usize,
}

/// Uncertified `finality_mroot_claim` staged on the claiming block until a subsequent block
/// presents a verified [`PqQc`] signing `claiming_block_digest` (which was cryptographically
/// derived from `finality_mroot_claim` via `compute_finality_digest_v1`).
#[derive(Debug, Clone, Copy)]
struct PendingPqMrootClaim {
    target_block_num: u32,
    finality_mroot_claim: Checksum256,
    claiming_block_digest: Checksum256,
}

/// PQ-QC-certified `finality_mroot_claim` anchor guaranteed to have been:
/// 1. Bound into `certified_by_block_num`'s recomputed `finality_digest_data_v1`, AND
/// 2. Signed by a verified PQ finalizer quorum in `qc_signed_in_block_num`.
#[derive(Debug, Clone, Copy)]
struct PqCertifiedMrootAnchor {
    certified_by_block_num: u32,
    qc_signed_in_block_num: u32,
    bound_claiming_digest: Checksum256,
    finality_mroot_claim: Checksum256,
}

/// Stateful Track P1 Post-Quantum Savanna light client (`ML-DSA-87` / `ML-DSA-65` / `FN-DSA-512` /
/// `FN-DSA-1024` / `LMS` / `HSS` / dual-policy BLS hot-swap) with trustless two-step
/// [`SavannaActionProof`] verification, compiling cleanly to `wasm32-unknown-unknown`.
pub struct CorePqSavannaLightClient {
    state: PqFinalityState,
    blocks_verified: u64,
    pq_qcs_verified: u64,
    verified_blocks: BTreeMap<u32, VerifiedBlockAnchor>,
    verified_order: VecDeque<u32>,
    pending_mroot_claims: BTreeMap<u32, PendingPqMrootClaim>,
    pending_mroot_order: VecDeque<u32>,
    certified_finality_mroots: BTreeMap<u32, PqCertifiedMrootAnchor>,
    certified_order: VecDeque<u32>,
}

impl CorePqSavannaLightClient {
    /// Bootstraps directly from a typed [`PqGenesisInput`].
    pub fn from_genesis(input: PqGenesisInput) -> Result<Self, String> {
        let genesis_slot = BlockSlot::new(input.timestamp_slot);
        let state = PqFinalityState::from_genesis(
            input.block_id,
            genesis_slot,
            input.finality_digest,
            input.active_policy,
        )
        .map_err(|e| format!("failed initializing PqFinalityState: {e}"))?;
        let head_bn = state.head_block_num();
        let mut client = Self {
            state,
            blocks_verified: 0,
            pq_qcs_verified: 0,
            verified_blocks: BTreeMap::new(),
            verified_order: VecDeque::new(),
            pending_mroot_claims: BTreeMap::new(),
            pending_mroot_order: VecDeque::new(),
            certified_finality_mroots: BTreeMap::new(),
            certified_order: VecDeque::new(),
        };
        client.record_verified_block(
            head_bn,
            VerifiedBlockAnchor {
                block_id: input.block_id,
                timestamp: genesis_slot,
                parent_timestamp: None,
                strong_digest: input.finality_digest,
            },
        );
        Ok(client)
    }

    /// Bootstraps from a JSON-serialized [`PqGenesisInput`].
    pub fn from_genesis_json(genesis_json: &str) -> Result<Self, String> {
        let input: PqGenesisInput = serde_json::from_str(genesis_json)
            .map_err(|e| format!("invalid PqGenesisInput JSON: {e}"))?;
        Self::from_genesis(input)
    }

    /// Stages a pending [`PqFinalizerPolicy`] (for live dual-policy BLS -> PQ or PQ -> PQ hot-swap).
    pub fn stage_pending_policy(&mut self, policy: PqFinalizerPolicy) -> Result<(), String> {
        self.state
            .stage_pending_policy(policy)
            .map_err(|e| format!("failed staging pending PQ policy: {e}"))
    }

    /// Stages a pending [`PqFinalizerPolicy`] JSON (for testing/verifying live dual-policy
    /// BLS -> PQ hot-swaps in WASM).
    pub fn stage_pending_policy_json(&mut self, policy_json: &str) -> Result<(), String> {
        let policy: PqFinalizerPolicy = serde_json::from_str(policy_json)
            .map_err(|e| format!("invalid PqFinalizerPolicy JSON: {e}"))?;
        self.stage_pending_policy(policy)
    }

    /// Verifies and applies a typed [`PqBlockInput`] carrying an optional [`PqQc`] and optional
    /// preimage-bound `finality_mroot_claim`.
    ///
    /// Security invariants:
    /// - Any block providing `finality_mroot_claim: Some(_)` MUST provide `l2_commitments_digest`
    ///   so `finality_digest` is recomputed from `finality_digest_data_v1` (preventing an attacker
    ///   from replaying a genuine `PqQc` with a forged `finality_mroot_claim`).
    /// - A `finality_mroot_claim` staged on block `B` (targeting `qc.block_num`) is NEVER treated
    ///   as certified until a subsequent block carries a verified `PqQc` signing block `B`'s
    ///   recomputed `finality_digest`.
    pub fn apply_pq_block(&mut self, input: PqBlockInput) -> Result<PqAppliedBlockSummary, String> {
        if input.finality_mroot_claim.is_some() && input.l2_commitments_digest.is_none() {
            return Err(
                "PQ block carrying finality_mroot_claim must supply l2_commitments_digest to bind the claim into the QC-signed finality_digest_data_v1 preimage"
                    .to_owned(),
            );
        }

        let parent_timestamp = self.state.head_ref().timestamp;
        let slot = BlockSlot::new(input.timestamp_slot);
        let (outcome, verified_digest) = if let Some(l2_digest) = input.l2_commitments_digest {
            let preimage = PqFinalityDigestPreimage {
                finality_mroot_claim: input.finality_mroot_claim.unwrap_or(Checksum256::ZERO),
                l2_commitments_digest: l2_digest,
            };
            self.state
                .apply_block_with_preimage(
                    input.block_id,
                    slot,
                    preimage,
                    input.finality_digest,
                    input.qc.as_ref(),
                    None,
                    input.new_policy_proposal,
                )
                .map_err(|e| format!("PQ Savanna block verification failed: {e}"))?
        } else {
            let opaque_digest = input.finality_digest.ok_or_else(|| {
                "PQ block input must supply l2_commitments_digest (or finality_digest when finality_mroot_claim is absent)"
                    .to_owned()
            })?;
            let outcome = self
                .state
                .apply_block(
                    input.block_id,
                    slot,
                    opaque_digest,
                    input.qc.as_ref(),
                    input.new_policy_proposal,
                )
                .map_err(|e| format!("PQ Savanna block verification failed: {e}"))?;
            (outcome, opaque_digest)
        };

        self.blocks_verified += 1;
        if outcome.qc_verified {
            self.pq_qcs_verified += 1;
            if let Some(qc) = &input.qc {
                // 1. Promote any pending mroot claim staged on `qc.block_num`: `qc` just verified
                //    PQ finalizer quorum signatures over `qc.block_num`'s derived finality_digest!
                if let Some(pending) = self.pending_mroot_claims.remove(&qc.block_num) {
                    let digest_matches = self
                        .verified_blocks
                        .get(&qc.block_num)
                        .is_none_or(|b| b.strong_digest == pending.claiming_block_digest);
                    if digest_matches && pending.claiming_block_digest != Checksum256::ZERO {
                        self.record_certified_mroot(
                            pending.target_block_num,
                            PqCertifiedMrootAnchor {
                                certified_by_block_num: qc.block_num,
                                qc_signed_in_block_num: outcome.block_num,
                                bound_claiming_digest: pending.claiming_block_digest,
                                finality_mroot_claim: pending.finality_mroot_claim,
                            },
                        );
                    }
                }

                // 2. Stage THIS block's preimage-bound `finality_mroot_claim` as pending until a
                //    subsequent block delivers a verified `PqQc` signing `outcome.block_num`!
                if let Some(claim_mroot) = input.finality_mroot_claim
                    && input.l2_commitments_digest.is_some()
                    && claim_mroot != Checksum256::ZERO
                {
                    self.record_pending_mroot_claim(
                        outcome.block_num,
                        PendingPqMrootClaim {
                            target_block_num: qc.block_num,
                            finality_mroot_claim: claim_mroot,
                            claiming_block_digest: verified_digest,
                        },
                    );
                }
            }
        }
        self.record_verified_block(
            outcome.block_num,
            VerifiedBlockAnchor {
                block_id: input.block_id,
                timestamp: slot,
                parent_timestamp: Some(parent_timestamp),
                strong_digest: verified_digest,
            },
        );
        Ok(PqAppliedBlockSummary {
            block_num: outcome.block_num,
            block_id: input.block_id.to_string(),
            previous_lib: outcome.previous_lib,
            new_lib: outcome.new_lib,
            lib_advanced: outcome.lib_advanced,
            qc_verified: outcome.qc_verified,
            dual_policy_qc_verified: outcome.dual_policy_qc_verified,
            policy_promoted: outcome.policy_promoted,
            active_policy_generation: outcome.active_policy_generation,
            pending_policy_generation: (outcome.pending_policy_generation != 0)
                .then_some(outcome.pending_policy_generation),
        })
    }

    /// Verifies and applies a single block carrying an optional [`PqQc`].
    pub fn apply_pq_block_json(
        &mut self,
        block_json: &str,
    ) -> Result<PqAppliedBlockSummary, String> {
        let input: PqBlockInput = serde_json::from_str(block_json)
            .map_err(|e| format!("invalid PqBlockInput JSON: {e}"))?;
        self.apply_pq_block(input)
    }

    /// Verifies a two-step [`SavannaActionProof`] end-to-end against this PQ light client's own
    /// PQ-QC-verified block anchors and preimage-bound, PQ-QC-certified `finality_mroot_claim`.
    ///
    /// When `require_finalized == true`, rejects proofs for any block with `block_num > LIB`.
    pub fn verify_finalized_action_proof(
        &self,
        proof: &SavannaActionProof,
        require_finalized: bool,
    ) -> Result<VerifiedActionProofSummary, String> {
        let target_bn = proof.finality_leaf.block_num;
        let current_lib = self.state.last_final_block_num();
        let finalized = target_bn <= current_lib;
        if require_finalized && !finalized {
            return Err(format!(
                "block #{target_bn} is not yet finalized under PQ Savanna (current LIB is #{current_lib})"
            ));
        }

        let block_anchor = self.verified_blocks.get(&target_bn).ok_or_else(|| {
            format!(
                "block #{target_bn} not found in PQ light-client verified anchor cache (head is #{})",
                self.state.head_block_num()
            )
        })?;
        let mroot_anchor = self.certified_finality_mroots.get(&target_bn).ok_or_else(|| {
            format!(
                "no PQ-QC-certified finality_mroot_claim cached for block #{target_bn} yet (requires claiming block with preimage-bound finality_mroot_claim plus a subsequent verified PqQc signing that claiming block)"
            )
        })?;
        if mroot_anchor.bound_claiming_digest == Checksum256::ZERO
            || mroot_anchor.certified_by_block_num <= target_bn
            || mroot_anchor.qc_signed_in_block_num <= mroot_anchor.certified_by_block_num
        {
            return Err(format!(
                "PQ mroot anchor for block #{target_bn} is not cryptographically bound to a verified PqQc"
            ));
        }
        if let Some(claiming_anchor) = self
            .verified_blocks
            .get(&mroot_anchor.certified_by_block_num)
            && claiming_anchor.strong_digest != mroot_anchor.bound_claiming_digest
        {
            return Err(format!(
                "PQ mroot anchor for block #{target_bn} digest binding mismatch on claiming block #{}",
                mroot_anchor.certified_by_block_num
            ));
        }

        let ctx = SavannaActionProofContext {
            expected_block_num: target_bn,
            expected_timestamp: block_anchor.timestamp,
            expected_parent_timestamp: block_anchor.parent_timestamp,
            expected_strong_digest: block_anchor.strong_digest,
            claimed_finality_mroot: mroot_anchor.finality_mroot_claim,
        };

        let verified_action_mroot = verify_savanna_action_proof(&ctx, proof)
            .map_err(|e| format!("PQ Savanna action proof rejected: {e}"))?;

        Ok(VerifiedActionProofSummary {
            verified: true,
            finalized,
            block_num: target_bn,
            block_id: block_anchor.block_id.to_string(),
            certified_by_block_num: mroot_anchor.certified_by_block_num,
            action_mroot: verified_action_mroot.to_string(),
            claimed_finality_mroot: mroot_anchor.finality_mroot_claim.to_string(),
            receipt_digest: proof.receipt_digest.to_string(),
            leaf_index: proof.action_proof.leaf_index,
            leaf_count: proof.action_proof.leaf_count,
        })
    }

    /// Returns the current [`PqLightClientStatus`].
    #[must_use]
    pub fn status(&self) -> PqLightClientStatus {
        PqLightClientStatus {
            head_block_num: self.state.head_block_num(),
            head_block_id: self.state.head_ref().block_id.to_string(),
            last_irreversible_block_num: self.state.last_final_block_num(),
            active_policy_generation: self.state.active_policy().generation,
            active_policy_threshold: self.state.active_policy().threshold,
            active_policy_finalizer_count: self.state.active_policy().finalizers.len(),
            pending_policy_generation: self.state.pending_policy().map(|(_, p)| p.generation),
            blocks_verified: self.blocks_verified,
            pq_qcs_verified: self.pq_qcs_verified,
            promotions_completed: self.state.promotions_completed(),
            cached_verified_blocks: self.verified_blocks.len(),
            cached_certified_mroots: self.certified_finality_mroots.len(),
        }
    }

    fn record_verified_block(&mut self, block_num: u32, anchor: VerifiedBlockAnchor) {
        if self.verified_blocks.insert(block_num, anchor).is_none() {
            self.verified_order.push_back(block_num);
            while self.verified_order.len() > MAX_VERIFIED_BLOCK_CACHE {
                if let Some(old_bn) = self.verified_order.pop_front() {
                    self.verified_blocks.remove(&old_bn);
                }
            }
        }
    }

    fn record_pending_mroot_claim(&mut self, claiming_bn: u32, claim: PendingPqMrootClaim) {
        if self
            .pending_mroot_claims
            .insert(claiming_bn, claim)
            .is_none()
        {
            self.pending_mroot_order.push_back(claiming_bn);
            while self.pending_mroot_order.len() > MAX_VERIFIED_BLOCK_CACHE {
                if let Some(old_bn) = self.pending_mroot_order.pop_front() {
                    self.pending_mroot_claims.remove(&old_bn);
                }
            }
        }
    }

    fn record_certified_mroot(&mut self, target_bn: u32, anchor: PqCertifiedMrootAnchor) {
        if self
            .certified_finality_mroots
            .insert(target_bn, anchor)
            .is_none()
        {
            self.certified_order.push_back(target_bn);
            while self.certified_order.len() > MAX_VERIFIED_BLOCK_CACHE {
                if let Some(old_bn) = self.certified_order.pop_front() {
                    self.certified_finality_mroots.remove(&old_bn);
                }
            }
        }
    }
}

/// Request payload for standalone BLS12-381 QC verification (`verify_bls_qc_standalone`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneBlsQcRequest {
    /// Savanna BLS12-381 Quorum Certificate.
    pub qc: Qc,
    /// Active finalizer policy at the target block.
    pub active_policy: FinalizerPolicy,
    /// Optional pending finalizer policy at the target block.
    #[serde(default)]
    pub pending_policy: Option<FinalizerPolicy>,
    /// Strong finality digest of `qc.block_num` (64-char hex).
    pub target_strong_digest: Checksum256,
}

/// Result of standalone BLS12-381 QC verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StandaloneQcVerifyResult {
    /// Always `true` on `Ok`.
    pub valid: bool,
    /// Target block height certified by the QC.
    pub block_num: u32,
    /// `true` for strong QC, `false` for weak QC.
    pub is_strong: bool,
    /// Whether both active and pending policies were verified.
    pub dual_policy: bool,
}

/// Verifies a standalone BLS12-381 Savanna QC against the supplied policy(ies) and target digest.
pub fn verify_bls_qc_standalone(req_json: &str) -> Result<StandaloneQcVerifyResult, String> {
    let req: StandaloneBlsQcRequest = serde_json::from_str(req_json)
        .map_err(|e| format!("invalid StandaloneBlsQcRequest JSON: {e}"))?;
    let policies = ResolvedFinalizerPolicies {
        finality_digest: req.target_strong_digest,
        active_policy: Arc::new(req.active_policy),
        pending_policy: req.pending_policy.map(Arc::new),
    };
    verify_qc(&req.qc, &policies).map_err(|e| format!("BLS12-381 QC verification failed: {e}"))?;
    Ok(StandaloneQcVerifyResult {
        valid: true,
        block_num: req.qc.block_num,
        is_strong: req.qc.is_strong(),
        dual_policy: req.qc.pending_policy_sig.is_some(),
    })
}

/// Request payload for standalone Track P1 Post-Quantum QC verification (`verify_pq_qc_standalone`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandalonePqQcRequest {
    /// Track P1 Post-Quantum Quorum Certificate (`ML-DSA-87`, `LMS`, `HSS`, or `BLS`).
    pub qc: PqQc,
    /// Active PQ finalizer policy at the target block.
    pub active_policy: PqFinalizerPolicy,
    /// Optional pending PQ finalizer policy at the target block.
    #[serde(default)]
    pub pending_policy: Option<PqFinalizerPolicy>,
    /// Strong finality digest of `qc.block_num` (64-char hex).
    pub target_strong_digest: Checksum256,
}

/// Verifies a standalone Track P1 Post-Quantum QC (`ML-DSA-87` / `LMS` / `HSS` / `BLS`).
pub fn verify_pq_qc_standalone(req_json: &str) -> Result<StandaloneQcVerifyResult, String> {
    let req: StandalonePqQcRequest = serde_json::from_str(req_json)
        .map_err(|e| format!("invalid StandalonePqQcRequest JSON: {e}"))?;
    let policies = ResolvedPqFinalizerPolicies {
        finality_digest: req.target_strong_digest,
        active_policy: Arc::new(req.active_policy),
        pending_policy: req.pending_policy.map(Arc::new),
    };
    verify_pq_qc_resolved(&req.qc, &policies)
        .map_err(|e| format!("PQ QC verification failed: {e}"))?;
    Ok(StandaloneQcVerifyResult {
        valid: true,
        block_num: req.qc.block_num,
        is_strong: req.qc.is_strong(),
        dual_policy: req.qc.pending_policy_sig.is_some(),
    })
}

/// Verifies a direct Savanna `bit_floor` Merkle inclusion proof (`receipt_digest ∈ action_mroot`).
pub fn verify_action_inclusion(
    action_mroot_hex: &str,
    receipt_digest_hex: &str,
    proof_json: &str,
) -> Result<bool, String> {
    let root = Checksum256::from_str(action_mroot_hex.trim())
        .map_err(|e| format!("invalid action_mroot hex: {e}"))?;
    let leaf = Checksum256::from_str(receipt_digest_hex.trim())
        .map_err(|e| format!("invalid receipt_digest hex: {e}"))?;
    let proof: SavannaMerkleProof = serde_json::from_str(proof_json)
        .map_err(|e| format!("invalid SavannaMerkleProof JSON: {e}"))?;
    Ok(SavannaBlockHeaderState::verify_action_receipt_inclusion(
        &root, &leaf, &proof,
    ))
}

/// Computes the Savanna `bit_floor` Merkle root (`action_mroot`) from a JSON array of 64-char hex
/// receipt digests.
pub fn compute_action_mroot_hex(receipt_digests_json: &str) -> Result<String, String> {
    let leaves = parse_checksum_array(receipt_digests_json)?;
    Ok(SavannaMerkle.root(&leaves).to_string())
}

/// Generates a [`SavannaMerkleProof`] JSON for `leaves[leaf_index]`.
pub fn generate_action_inclusion_proof_json(
    receipt_digests_json: &str,
    leaf_index: usize,
) -> Result<String, String> {
    let leaves = parse_checksum_array(receipt_digests_json)?;
    let proof = SavannaMerkle::generate_inclusion_proof(&leaves, leaf_index).ok_or_else(|| {
        format!(
            "leaf_index {leaf_index} out of bounds for {} leaves",
            leaves.len()
        )
    })?;
    serde_json::to_string(&proof).map_err(|e| format!("failed serializing proof: {e}"))
}

/// Standalone two-step [`SavannaActionProof`] verification against an explicit
/// [`SavannaActionProofContext`] JSON.
pub fn verify_savanna_action_proof_standalone(
    ctx_json: &str,
    proof_json: &str,
) -> Result<String, String> {
    let ctx: SavannaActionProofContext = serde_json::from_str(ctx_json)
        .map_err(|e| format!("invalid SavannaActionProofContext JSON: {e}"))?;
    let proof: SavannaActionProof = serde_json::from_str(proof_json)
        .map_err(|e| format!("invalid SavannaActionProof JSON: {e}"))?;
    let action_mroot = verify_savanna_action_proof(&ctx, &proof)
        .map_err(|e| format!("Savanna action proof failed: {e}"))?;
    Ok(action_mroot.to_string())
}

fn parse_checksum_array(json_str: &str) -> Result<Vec<Checksum256>, String> {
    let hex_list: Vec<String> = serde_json::from_str(json_str)
        .map_err(|e| format!("expected JSON array of 64-char hex digests: {e}"))?;
    let mut leaves = Vec::with_capacity(hex_list.len());
    for (idx, h) in hex_list.iter().enumerate() {
        leaves.push(
            Checksum256::from_str(h.trim())
                .map_err(|e| format!("invalid hex digest at index {idx}: {e}"))?,
        );
    }
    Ok(leaves)
}

fn summarize_finalizer_policy(policy: &FinalizerPolicy) -> FinalizerPolicySummary {
    let mut total_weight = 0u64;
    let mut members = Vec::with_capacity(policy.finalizers.len());
    for (index, f) in policy.finalizers.iter().enumerate() {
        total_weight = total_weight.saturating_add(f.weight);
        let pubkey_str = bls_public_key_to_str(&BlsPublicKey(f.public_key.0));
        members.push(FinalizerMemberSummary {
            index,
            description: f.description.clone(),
            weight: f.weight,
            public_key: pubkey_str,
        });
    }
    FinalizerPolicySummary {
        generation: policy.generation,
        threshold: policy.threshold,
        total_weight,
        finalizers: members,
    }
}

fn bitset_indices(bits: Option<&DynamicBitset>) -> Vec<usize> {
    let Some(bs) = bits else {
        return Vec::new();
    };
    (0..bs.len())
        .filter(|&i| bs.get(i).unwrap_or(false))
        .collect()
}

fn extract_verified_qc_details(
    block_exts: &[Extension],
    qc_verified: bool,
) -> (Option<u32>, Option<bool>, Vec<usize>, Vec<usize>, bool) {
    if !qc_verified {
        return (None, None, Vec::new(), Vec::new(), false);
    }
    for ext in block_exts {
        if let Ok(BlockExtension::QuorumCertificate(qc_ext)) = BlockExtension::from_extension(ext) {
            let qc = &qc_ext.qc;
            let strong = bitset_indices(qc.active_policy_sig.strong_votes.as_ref());
            let weak = bitset_indices(qc.active_policy_sig.weak_votes.as_ref());
            return (
                Some(qc.block_num),
                Some(qc.is_strong()),
                strong,
                weak,
                qc.pending_policy_sig.is_some(),
            );
        }
    }
    (None, None, Vec::new(), Vec::new(), false)
}

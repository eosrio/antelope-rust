//! Deterministic Simulation Testing (DST) harness for Savanna 21-finalizer BFT consensus.
//!
//! Zero wall-clock dependence, zero external RNG dependencies, 100% reproducible from a 64-bit
//! `seed`. Exercises the exact production [`SavannaFinalityEngine`], [`FinalityCore`] (`O(N)`
//! structurally shared Myers skip-chain), [`QcSigAggregator`] (`SB-02`), [`verify_qc_basic`] /
//! [`verify_qc`] (`SB-01` + BLS12-381 pairings), and [`CrashableSafetyStore`] (`SB-04`
//! persist-before-vote crash durability) under:
//! - Competing block producers and forks (`fork_probability_pct`)
//! - Asymmetric network partitions & heals (`partition_window`, `partition_split_index`)
//! - Random message drops, delays, and reordering (`drop_probability_pct`, `max_delay_ticks`)
//! - Byzantine equivocating finalizers (`num_byzantine`: `0..=6` safe & live, `7` halt boundary,
//!   `9` equivocation boundary `2*T - W` for `W=21, T=15`)
//! - Mid-`safety.dat`-write crashes + cold engine restarts (`crash_probability_pct`)
//! - Dual-policy finalizer set rotation (`policy_rotation_tick`: propose -> pending -> active)
//! - Long finality stalls (`100..=1,000+` unfinalized blocks) with a global safety oracle
//!   asserting ZERO conflicting finalized blocks at any height across all honest nodes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use antelope_crypto::{
    BlsPublicKey, BlsSignature, FnDsa512SecretKey, FnDsa1024SecretKey, LmsParamSet, LmsSecretState,
    MlDsa65SecretKey, MlDsaSecretKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    savanna_weak_digest, sha256,
};
use antelope_primitives::{
    BlockSlot, Checksum256, PqQc, PqQcVoteSignature, Qc, WireFinalizerPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::core::FinalityCore;
use crate::engine::QcClaim;
use crate::header_state::PqFinalityState;
use crate::qc::{
    AggregatingPqQc, PqVoteMessage, QcAggregatorState, QcSigAggregator, ResolvedFinalizerPolicies,
    VoteIngestOutcome, pq_sign_vote_bls, pq_sign_vote_mldsa, pq_sign_vote_mldsa65, verify_pq_qc,
    verify_qc, verify_qc_basic,
};
use crate::quorum::{FinalizerAuthority, FinalizerPolicy, PqFinalizerAuthority, PqFinalizerPolicy};
use crate::safety::{
    BlockRef, FinalizerSafetyInfo, PqFinalizerKeyId, PqLeafState, PqSafetyRecord, PqSafetyStore,
    SafetyStore, SafetyStoreError, compute_crash_jump_leaf_state, validate_monotonicity,
    validate_pq_monotonicity,
};
use crate::voting::{BlsSecretKey, SavannaFinalityEngine, bls_sign_vote};

/// Deterministic 64-bit SplitMix64 PRNG (zero external dependencies, bit-identical across OS/arch).
#[derive(Debug, Clone)]
struct DstRng {
    state: u64,
}

impl DstRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        (self.next_u64() % (upper_exclusive as u64)) as usize
    }

    fn gen_range_u32(&mut self, upper_exclusive: u32) -> u32 {
        if upper_exclusive <= 1 {
            return 0;
        }
        (self.next_u64() % u64::from(upper_exclusive)) as u32
    }

    fn chance_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(pct)
    }
}

/// Fault-injecting in-memory [`SafetyStore`] for testing **`SB-04`** mid-write crash safety
/// and cold-restart recovery.
///
/// Whenever a crash is triggered (either via [`Self::inject_next_crash`] or probabilistic
/// [`Self::set_crash_rate_ppm`]), [`SafetyStore::persist_before_vote`] fails with
/// [`SafetyStoreError::Io`] **without** modifying durable committed records.
#[derive(Debug, Clone)]
pub struct CrashableSafetyStore {
    committed: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    crash_next: bool,
    crash_rate_ppm: u32,
    rng: DstRng,
    persist_calls: usize,
    injected_crashes: usize,
}

impl Default for CrashableSafetyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashableSafetyStore {
    /// Creates an empty fault-injecting safety store with deterministic default seed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            committed: BTreeMap::new(),
            crash_next: false,
            crash_rate_ppm: 0,
            rng: DstRng::new(0x5AFE_C4A5_0000_0001),
            persist_calls: 0,
            injected_crashes: 0,
        }
    }

    /// Creates an empty fault-injecting safety store seeded deterministically for probabilistic crashes.
    #[must_use]
    pub const fn with_seed(seed: u64) -> Self {
        Self {
            committed: BTreeMap::new(),
            crash_next: false,
            crash_rate_ppm: 0,
            rng: DstRng::new(seed),
            persist_calls: 0,
            injected_crashes: 0,
        }
    }

    /// Arms a one-shot simulated mid-write crash on the very next [`SafetyStore::persist_before_vote`].
    pub fn inject_next_crash(&mut self) {
        self.crash_next = true;
    }

    /// Configures a deterministic probabilistic mid-write crash rate in parts-per-million (`0..=1_000_000`).
    pub fn set_crash_rate_ppm(&mut self, ppm: u32) {
        self.crash_rate_ppm = ppm.min(1_000_000);
    }

    /// Returns the last durably committed [`FinalizerSafetyInfo`] for `pk`, if any.
    #[must_use]
    pub fn committed_info(&self, pk: &BlsPublicKey) -> Option<&FinalizerSafetyInfo> {
        self.committed.get(pk)
    }

    /// Returns the total number of [`SafetyStore::persist_before_vote`] calls observed.
    #[must_use]
    pub const fn persist_calls(&self) -> usize {
        self.persist_calls
    }

    /// Returns the total number of simulated mid-write crashes injected.
    #[must_use]
    pub const fn injected_crashes(&self) -> usize {
        self.injected_crashes
    }

    /// Clones ONLY the durably committed on-disk records, modeling a cold process restart
    /// after power loss or crash.
    fn durable_restart_clone(&self, next_seed: u64) -> Self {
        Self {
            committed: self.committed.clone(),
            crash_next: false,
            crash_rate_ppm: self.crash_rate_ppm,
            rng: DstRng::new(next_seed),
            persist_calls: self.persist_calls,
            injected_crashes: self.injected_crashes,
        }
    }
}

impl SafetyStore for CrashableSafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        Ok(self.committed.get(public_key).cloned())
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        self.persist_calls += 1;

        if let Some(prev) = self.committed.get(public_key) {
            validate_monotonicity(prev, info)?;
        }

        let trigger_prob = self.crash_rate_ppm > 0
            && (self.rng.next_u64() % 1_000_000) < u64::from(self.crash_rate_ppm);
        if self.crash_next || trigger_prob {
            self.crash_next = false;
            self.injected_crashes += 1;
            return Err(SafetyStoreError::Io(
                "injected simulated crash during safety.dat fsync".into(),
            ));
        }

        self.committed.insert(*public_key, info.clone());
        Ok(())
    }
}

/// Configuration for a single deterministic Savanna consensus simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DstConfig {
    /// Deterministic PRNG seed controlling block schedules, forks, drops, delays, and crashes.
    pub seed: u64,
    /// Number of finalizers in the active policy (default: `21`).
    pub num_finalizers: usize,
    /// Required quorum threshold weight (default: `15` for `W=21`).
    pub quorum_threshold: u64,
    /// Number of Byzantine finalizers (`indices 0..num_byzantine`) that equivocate across branches.
    pub num_byzantine: usize,
    /// Total logical simulation ticks to execute (zero wall-clock sleeps).
    pub ticks: usize,
    /// Percentage probability (`0..=100`) per unpartitioned tick of a competing fork block.
    pub fork_probability_pct: u8,
    /// Percentage probability (`0..=100`) of dropping a network message.
    pub drop_probability_pct: u8,
    /// Maximum random network delivery delay in logical ticks (`0` = same-tick delivery).
    pub max_delay_ticks: u32,
    /// Optional `[start_tick, end_tick)` network partition interval.
    pub partition_window: Option<(usize, usize)>,
    /// Optional partition boundary index separating Partition 0 (`< split`) from Partition 1 (`>= split`).
    pub partition_split_index: Option<usize>,
    /// Percentage probability (`0..=100`) of injecting a mid-`safety.dat`-write crash + cold restart.
    pub crash_probability_pct: u8,
    /// Optional tick at which a generation-2 finalizer policy rotation is proposed.
    pub policy_rotation_tick: Option<usize>,
    /// When `true`, signs every vote and verifies every QC with real pure-Rust BLS12-381 pairings.
    pub verify_real_bls_crypto: bool,
}

impl DstConfig {
    /// Standard 21-finalizer (`W=21, T=15`), `f=0`, mixed forks/drops/delays/crashes preset.
    #[must_use]
    pub const fn default_21(seed: u64) -> Self {
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            ticks: 80,
            fork_probability_pct: 12,
            drop_probability_pct: 5,
            max_delay_ticks: 2,
            partition_window: None,
            partition_split_index: None,
            crash_probability_pct: 2,
            policy_rotation_tick: None,
            verify_real_bls_crypto: false,
        }
    }

    /// 21-finalizer (`W=21, T=15`) symmetric 10-vs-11 partition + heal + weak-vote recovery preset.
    #[must_use]
    pub const fn partition_and_heal(seed: u64) -> Self {
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            ticks: 120,
            fork_probability_pct: 20,
            drop_probability_pct: 8,
            max_delay_ticks: 3,
            partition_window: Some((20, 65)),
            partition_split_index: Some(10),
            crash_probability_pct: 3,
            policy_rotation_tick: None,
            verify_real_bls_crypto: false,
        }
    }

    /// 21-finalizer (`W=21, T=15`) Byzantine equivocation + adversarial honest-split partition preset.
    ///
    /// Splits the `21 - f` honest nodes evenly across Partition 0 and Partition 1 while allowing all
    /// `f` Byzantine nodes (`0..f`) to equivocate across both partitions:
    /// - `f <= 8`: quorum intersection holds -> `0` safety violations (`f <= 6` live after heal;
    ///   `f = 7` is the liveness halt boundary).
    /// - `f >= 9` (`2*T - W = 9`): `6 + 9 = 15 >= T` on both sides -> conflicting finalized blocks
    ///   detected by the safety oracle.
    #[must_use]
    pub const fn byzantine(seed: u64, f: usize) -> Self {
        let clamped_f = if f > 21 { 21 } else { f };
        let honest = 21 - clamped_f;
        let split = clamped_f + honest / 2;
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: clamped_f,
            ticks: 110,
            fork_probability_pct: 25,
            drop_probability_pct: 3,
            max_delay_ticks: 1,
            partition_window: Some((15, 65)),
            partition_split_index: Some(split),
            crash_probability_pct: 2,
            policy_rotation_tick: None,
            verify_real_bls_crypto: false,
        }
    }

    /// 21-finalizer (`W=21, T=15`) aggressive mid-`safety.dat`-write crash + cold restart preset.
    #[must_use]
    pub const fn crash_recovery(seed: u64) -> Self {
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            ticks: 110,
            fork_probability_pct: 15,
            drop_probability_pct: 5,
            max_delay_ticks: 2,
            partition_window: Some((25, 50)),
            partition_split_index: Some(10),
            crash_probability_pct: 25,
            policy_rotation_tick: None,
            verify_real_bls_crypto: false,
        }
    }

    /// 21-finalizer (`W=21, T=15`) dual-policy finalizer rotation (`gen 1 -> gen 2`) preset.
    #[must_use]
    pub const fn policy_rotation(seed: u64) -> Self {
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            ticks: 120,
            fork_probability_pct: 12,
            drop_probability_pct: 5,
            max_delay_ticks: 2,
            partition_window: Some((55, 75)),
            partition_split_index: Some(10),
            crash_probability_pct: 3,
            policy_rotation_tick: Some(20),
            verify_real_bls_crypto: false,
        }
    }

    /// 21-finalizer (`W=21, T=15`) extended finality stall (`stall_ticks` unfinalized blocks) + recovery.
    #[must_use]
    pub const fn long_stall(seed: u64, stall_ticks: usize) -> Self {
        let start: usize = 10;
        let end = start.saturating_add(stall_ticks);
        Self {
            seed,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            ticks: end.saturating_add(60),
            fork_probability_pct: 10,
            drop_probability_pct: 5,
            max_delay_ticks: 2,
            partition_window: Some((start, end)),
            partition_split_index: Some(10),
            crash_probability_pct: 2,
            policy_rotation_tick: None,
            verify_real_bls_crypto: false,
        }
    }
}

/// Recorded consensus safety violation where two honest nodes finalized conflicting block IDs
/// at the exact same height.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyViolation {
    /// Conflicting finalized block height.
    pub block_num: u32,
    /// First finalized block ID observed at `block_num`.
    pub first_block_id: Checksum256,
    /// Conflicting finalized block ID observed at `block_num`.
    pub conflicting_block_id: Checksum256,
    /// Logical simulation tick when the conflict was detected.
    pub tick: usize,
}

/// Summary metrics and safety-oracle output from one [`run_dst_simulation`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DstOutcome {
    /// Seed executed for this run.
    pub seed: u64,
    /// Total non-genesis blocks produced across all branches.
    pub blocks_produced: usize,
    /// Total competing fork blocks produced (sibling/ancestor branches).
    pub forks_created: usize,
    /// Total votes emitted by finalizers (honest + Byzantine).
    pub votes_emitted: usize,
    /// Total verified Quorum Certificates formed (`strong + weak`).
    pub qcs_formed: usize,
    /// Total strong QCs formed.
    pub strong_qcs_formed: usize,
    /// Total weak QCs formed.
    pub weak_qcs_formed: usize,
    /// Highest last-irreversible (finalized) block height reached by any honest node.
    pub max_finalized_block_num: u32,
    /// Number of complete `proposed -> pending -> active` finalizer policy rotations observed.
    pub policy_transitions_completed: usize,
    /// Total simulated mid-`safety.dat`-write crashes injected.
    pub crashes_injected: usize,
    /// Total cold engine restarts completed from durable [`CrashableSafetyStore`] state.
    pub restarts_completed: usize,
    /// Conflicting finalized blocks detected by the global safety oracle (MUST be empty for `f < 2*T - W`).
    pub safety_violations: Vec<SafetyViolation>,
}

/// Aggregated statistics across a multi-seed [`run_dst_campaign`] sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DstCampaignSummary {
    /// Total simulation runs executed.
    pub total_runs: usize,
    /// Sum of blocks produced across all runs.
    pub total_blocks: usize,
    /// Sum of votes emitted across all runs.
    pub total_votes: usize,
    /// Sum of verified QCs formed across all runs.
    pub total_qcs: usize,
    /// Sum of mid-write crashes injected across all runs.
    pub total_crashes: usize,
    /// Sum of completed policy rotations across all runs.
    pub total_policy_transitions: usize,
    /// Number of runs where finality advanced beyond genesis (`max_finalized_block_num > 1`).
    pub runs_with_progress: usize,
    /// All `(seed, SafetyViolation)` pairs recorded across the campaign.
    pub safety_violations: Vec<(u64, SafetyViolation)>,
}

#[derive(Debug, Clone)]
struct ValidatedPolicyInfo {
    policy: Arc<FinalizerPolicy>,
    weights: Vec<u64>,
    quorum: u64,
    max_weak_sum: u64,
    node_to_fin_idx: Vec<Option<usize>>,
}

impl ValidatedPolicyInfo {
    fn from_policy(policy: Arc<FinalizerPolicy>, node_keys: &[BlsPublicKey]) -> Option<Self> {
        let thresholds = policy.validate().ok()?;
        let weights = policy.finalizers.iter().map(|f| f.weight).collect();
        let node_to_fin_idx = node_keys
            .iter()
            .map(|pk| policy.finalizers.iter().position(|f| f.public_key == *pk))
            .collect();
        Some(Self {
            policy,
            weights,
            quorum: thresholds.threshold,
            max_weak_sum: thresholds.max_weak_sum_before_weak_final,
            node_to_fin_idx,
        })
    }
}

#[derive(Debug, Clone)]
struct SimBlock {
    parent_idx: Option<usize>,
    block_ref: BlockRef,
    core: FinalityCore,
    active_policy_gen: u32,
    pending_policy_gen: Option<u32>,
    proposed_policy: Option<(u32, u32)>,
    pending_promoted_at: Option<(u32, u32)>,
    completed_policy_transitions: usize,
    attached_qc: Option<(usize, Arc<Qc>, bool)>,
    aggregators: [Option<DualPolicyAggregator>; 2],
    qc_emitted_level: [u8; 2], // 0 = none, 1 = weak, 2 = strong
}

#[derive(Debug, Clone)]
struct DualPolicyAggregator {
    active_agg: QcSigAggregator,
    pending_agg: Option<QcSigAggregator>,
}

impl DualPolicyAggregator {
    fn new(active: &ValidatedPolicyInfo, pending: Option<&ValidatedPolicyInfo>) -> Self {
        let active_agg = QcSigAggregator::from_validated_weights(
            active.weights.clone(),
            active.quorum,
            active.max_weak_sum,
        );
        let pending_agg = pending.map(|p| {
            QcSigAggregator::from_validated_weights(p.weights.clone(), p.quorum, p.max_weak_sum)
        });
        Self {
            active_agg,
            pending_agg,
        }
    }

    fn add_vote(
        &mut self,
        active: &ValidatedPolicyInfo,
        pending: Option<&ValidatedPolicyInfo>,
        voter_idx: usize,
        strong: bool,
        sig: Option<BlsSignature>,
    ) {
        if let Some(idx) = active.node_to_fin_idx.get(voter_idx).copied().flatten() {
            let _ = match sig {
                Some(s) => self.active_agg.add_vote(idx, strong, s),
                None => self.active_agg.add_vote_without_sig(idx, strong),
            };
        }
        if let (Some(p_info), Some(pending_agg)) = (pending, &mut self.pending_agg)
            && let Some(idx) = p_info.node_to_fin_idx.get(voter_idx).copied().flatten()
        {
            let _ = match sig {
                Some(s) => pending_agg.add_vote(idx, strong, s),
                None => pending_agg.add_vote_without_sig(idx, strong),
            };
        }
    }

    /// Returns `(Arc<Qc>, is_strong)` if quorum is met across active (and pending, if present)
    /// policies AND the extracted QC passes full [`verify_qc`] / [`verify_qc_basic`] (`SB-01`).
    fn try_extract_verified_qc(
        &self,
        active: &ValidatedPolicyInfo,
        pending: Option<&ValidatedPolicyInfo>,
        block_num: u32,
        finality_digest: Checksum256,
        verify_crypto: bool,
    ) -> Option<(Arc<Qc>, bool)> {
        if !self.active_agg.is_quorum_met() {
            return None;
        }
        if let Some(pending_agg) = &self.pending_agg
            && !pending_agg.is_quorum_met()
        {
            return None;
        }

        let active_sig = if verify_crypto {
            self.active_agg.extract_qc_sig().ok()??
        } else {
            self.active_agg.extract_qc_sig_unaggregated()?
        };

        let pending_sig = match &self.pending_agg {
            Some(p_agg) => {
                let sig = if verify_crypto {
                    p_agg.extract_qc_sig().ok()??
                } else {
                    p_agg.extract_qc_sig_unaggregated()?
                };
                Some(sig)
            }
            None => None,
        };

        let qc = Qc {
            block_num,
            active_policy_sig: active_sig,
            pending_policy_sig: pending_sig,
        };

        let policies = ResolvedFinalizerPolicies {
            finality_digest,
            active_policy: Arc::clone(&active.policy),
            pending_policy: pending.map(|p| Arc::clone(&p.policy)),
        };

        let verified = if verify_crypto {
            verify_qc(&qc, &policies).is_ok()
        } else {
            verify_qc_basic(&qc, &policies).is_ok()
        };
        if !verified {
            return None;
        }

        let is_strong = qc.is_strong();
        Some((Arc::new(qc), is_strong))
    }
}

struct SimNode {
    is_byzantine: bool,
    public_key: BlsPublicKey,
    secret_key: Option<BlsSecretKey>,
    engine: SavannaFinalityEngine<CrashableSafetyStore>,
    known_blocks: Vec<bool>,
    voted_blocks: Vec<bool>,
    known_qcs: Vec<Option<(Arc<Qc>, bool)>>,
    best_head_idx: usize,
    max_finalized_seen: u32,
    finalized_by_height: HashMap<u32, Checksum256>,
}

enum NetEvent {
    Block {
        to: usize,
        block_idx: usize,
    },
    Vote {
        agg_lane: usize,
        block_idx: usize,
        voter_idx: usize,
        strong: bool,
        sig: Option<BlsSignature>,
    },
    Qc {
        to: usize,
        block_idx: usize,
        qc: Arc<Qc>,
        is_strong: bool,
    },
}

fn make_sim_block_id(block_num: u32, seed: u64, nonce: u64) -> Checksum256 {
    let mut bytes = [0u8; 32];
    bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
    let mut rng = DstRng::new(
        seed ^ (u64::from(block_num).wrapping_mul(0xD6E8_FEB8_6659_FD93)) ^ nonce.rotate_left(17),
    );
    bytes[4..12].copy_from_slice(&rng.next_u64().to_le_bytes());
    bytes[12..20].copy_from_slice(&rng.next_u64().to_le_bytes());
    bytes[20..28].copy_from_slice(&rng.next_u64().to_le_bytes());
    let tail = rng.next_u64().to_le_bytes();
    bytes[28..32].copy_from_slice(&tail[0..4]);
    Checksum256::from_bytes(bytes)
}

fn make_sim_digest(block_id: &Checksum256, slot: u32, policy_gen: u32) -> Checksum256 {
    let mut bytes = [0u8; 32];
    let mut seed = u64::from(slot) ^ (u64::from(policy_gen) << 32);
    for chunk in block_id.as_bytes().as_chunks::<8>().0 {
        seed ^= u64::from_le_bytes(*chunk);
    }
    let mut rng = DstRng::new(seed ^ 0xA076_1D64_78BD_642F);
    for chunk in bytes.as_chunks_mut::<8>().0 {
        *chunk = rng.next_u64().to_le_bytes();
    }
    Checksum256::from_bytes(bytes)
}

fn make_sim_keypair(
    seed: u64,
    node_idx: usize,
    real_crypto: bool,
) -> (BlsPublicKey, Option<BlsSecretKey>) {
    if real_crypto {
        let mut key_seed = [0u8; 32];
        let mut rng =
            DstRng::new(seed ^ ((node_idx as u64 + 1).wrapping_mul(0x517C_C1B7_2722_0A95)));
        for chunk in key_seed.as_chunks_mut::<8>().0 {
            *chunk = rng.next_u64().to_le_bytes();
        }
        let sk =
            BlsSecretKey::from_seed(&key_seed).expect("valid BLS secret key from 32-byte seed");
        let pk = sk.public_key();
        (pk, Some(sk))
    } else {
        let mut pk_bytes = [0u8; 96];
        let mut rng =
            DstRng::new(seed ^ ((node_idx as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB)));
        pk_bytes[0..8].copy_from_slice(&(node_idx as u64).to_le_bytes());
        for chunk in pk_bytes[8..].as_chunks_mut::<8>().0 {
            *chunk = rng.next_u64().to_le_bytes();
        }
        (
            BlsPublicKey::from_slice(&pk_bytes).expect("96-byte simulated BLS public key"),
            None,
        )
    }
}

const fn is_partitioned(cfg: &DstConfig, tick: usize) -> bool {
    match cfg.partition_window {
        Some((start, end)) => tick >= start && tick < end,
        None => false,
    }
}

fn partition_of(cfg: &DstConfig, node_idx: usize) -> usize {
    let split = cfg.partition_split_index.unwrap_or(cfg.num_finalizers / 2);
    usize::from(node_idx >= split)
}

fn ensure_node_capacity(node: &mut SimNode, block_count: usize) {
    if node.known_blocks.len() < block_count {
        node.known_blocks.resize(block_count, false);
        node.voted_blocks.resize(block_count, false);
        node.known_qcs.resize(block_count, None);
    }
}

fn find_best_qc_on_branch(
    blocks: &[SimBlock],
    known_qcs: &[Option<(Arc<Qc>, bool)>],
    head_idx: usize,
) -> (QcClaim, Option<(usize, Arc<Qc>, bool)>) {
    let head = &blocks[head_idx];
    let base_claim = head.core.latest_qc_claim();
    let mut best_claim = base_claim;
    let mut best_attach: Option<(usize, Arc<Qc>, bool)> = None;

    let mut cur = Some(head_idx);
    while let Some(idx) = cur {
        let blk = &blocks[idx];
        let bn = blk.block_ref.block_num;
        if bn < base_claim.block_num {
            break;
        }
        if let Some((qc, is_strong)) = known_qcs.get(idx).and_then(|o| o.as_ref()) {
            let candidate_claim = QcClaim {
                block_num: bn,
                is_strong: *is_strong,
            };
            if candidate_claim > best_claim {
                best_claim = candidate_claim;
                best_attach = Some((idx, Arc::clone(qc), *is_strong));
            }
        }
        cur = blk.parent_idx;
    }

    (best_claim, best_attach)
}

fn branch_rank(
    blocks: &[SimBlock],
    known_qcs: &[Option<(Arc<Qc>, bool)>],
    idx: usize,
) -> (u32, u32, bool, u32, u32) {
    let blk = &blocks[idx];
    let (best_claim, _) = find_best_qc_on_branch(blocks, known_qcs, idx);
    (
        blk.core.last_final_block_num(),
        best_claim.block_num,
        best_claim.is_strong,
        blk.block_ref.block_num,
        u32::MAX.saturating_sub(blk.block_ref.timestamp.as_u32()),
    )
}

fn maybe_switch_best_head(blocks: &[SimBlock], node: &mut SimNode, candidate_idx: usize) {
    if candidate_idx == node.best_head_idx {
        return;
    }
    let cur = &blocks[node.best_head_idx];
    let cand = &blocks[candidate_idx];

    // SB-05 strong-QC branch lockout: a branch carrying a strong QC that locks out `cur`
    // beats `cur`, while a candidate locked out by `cur` cannot displace `cur`.
    let cand_locks_cur = cand
        .core
        .locks_out_branch_of_head(&cur.block_ref.block_id, &cur.core);
    let cur_locks_cand = cur
        .core
        .locks_out_branch_of_head(&cand.block_ref.block_id, &cand.core);

    let prefer_candidate = if cand_locks_cur && !cur_locks_cand {
        true
    } else if cur_locks_cand && !cand_locks_cur {
        false
    } else {
        branch_rank(blocks, &node.known_qcs, candidate_idx)
            > branch_rank(blocks, &node.known_qcs, node.best_head_idx)
    };

    if prefer_candidate {
        node.best_head_idx = candidate_idx;
        node.engine.set_core(cand.core.clone());
    }
}

fn check_and_record_finalized(
    blocks: &[SimBlock],
    node: &mut SimNode,
    block_idx: usize,
    tick: usize,
    global_finalized: &mut HashMap<u32, Checksum256>,
    outcome: &mut DstOutcome,
) {
    if node.is_byzantine {
        return;
    }
    let lib = blocks[block_idx].core.last_final_block_num();
    if lib <= node.max_finalized_seen {
        return;
    }

    // Walk back from `block_idx` to inspect every newly finalized ancestor height in
    // `(node.max_finalized_seen, lib]`.
    let mut cur = Some(block_idx);
    while let Some(idx) = cur {
        let blk = &blocks[idx];
        let bn = blk.block_ref.block_num;
        if bn <= node.max_finalized_seen {
            break;
        }
        if bn <= lib {
            let bid = blk.block_ref.block_id;
            if let Some(&prev_node_id) = node.finalized_by_height.get(&bn)
                && prev_node_id != bid
            {
                outcome.safety_violations.push(SafetyViolation {
                    block_num: bn,
                    first_block_id: prev_node_id,
                    conflicting_block_id: bid,
                    tick,
                });
            }
            node.finalized_by_height.insert(bn, bid);

            if let Some(&existing_global_id) = global_finalized.get(&bn) {
                if existing_global_id != bid {
                    outcome.safety_violations.push(SafetyViolation {
                        block_num: bn,
                        first_block_id: existing_global_id,
                        conflicting_block_id: bid,
                        tick,
                    });
                }
            } else {
                global_finalized.insert(bn, bid);
            }
        }
        cur = blk.parent_idx;
    }

    node.max_finalized_seen = lib;
    if lib > outcome.max_finalized_block_num {
        outcome.max_finalized_block_num = lib;
    }
}

fn enqueue_with_net(
    queue: &mut BTreeMap<usize, Vec<NetEvent>>,
    rng: &mut DstRng,
    cfg: &DstConfig,
    tick: usize,
    event: NetEvent,
) {
    if cfg.drop_probability_pct > 0 && rng.chance_pct(cfg.drop_probability_pct) {
        return;
    }
    let delay = if cfg.max_delay_ticks == 0 {
        0
    } else {
        rng.gen_range_u32(cfg.max_delay_ticks.saturating_add(1)) as usize
    };
    queue.entry(tick + delay).or_default().push(event);
}

#[allow(clippy::too_many_arguments)]
fn produce_block(
    blocks: &mut Vec<SimBlock>,
    policies: &HashMap<u32, ValidatedPolicyInfo>,
    parent_idx: usize,
    slot: u32,
    tick: usize,
    cfg: &DstConfig,
    known_qcs: &[Option<(Arc<Qc>, bool)>],
    nonce: u64,
    is_fork: bool,
    outcome: &mut DstOutcome,
) -> Option<usize> {
    let parent = &blocks[parent_idx];
    let effective_slot = slot.max(parent.block_ref.timestamp.as_u32().saturating_add(1));
    let (claim, attached_qc) = find_best_qc_on_branch(blocks, known_qcs, parent_idx);

    let next_core = parent.core.next(parent.block_ref.clone(), claim).ok()?;
    let next_bn = next_core.current_block_num();
    let new_lib = next_core.last_final_block_num();

    let mut active_policy_gen = parent.active_policy_gen;
    let mut pending_policy_gen = parent.pending_policy_gen;
    let mut proposed_policy = parent.proposed_policy;
    let mut pending_promoted_at = parent.pending_promoted_at;
    let mut completed_transitions = parent.completed_policy_transitions;

    // 1. Propose generation-2 finalizer policy once `policy_rotation_tick` is reached.
    if let Some(rot_tick) = cfg.policy_rotation_tick
        && tick >= rot_tick
        && active_policy_gen == 1
        && pending_policy_gen.is_none()
        && proposed_policy.is_none()
        && policies.contains_key(&2)
    {
        proposed_policy = Some((next_bn, 2));
    }

    // 2. Promote proposed -> pending once the proposing block becomes final (LIB >= prop_bn).
    if let Some((prop_bn, prop_gen)) = proposed_policy
        && new_lib >= prop_bn
        && pending_policy_gen.is_none()
    {
        pending_policy_gen = Some(prop_gen);
        pending_promoted_at = Some((next_bn, prop_gen));
        proposed_policy = None;
    }

    // 3. Promote pending -> active once the pending-promotion block becomes final (LIB >= pend_bn).
    if let Some((pend_bn, pend_gen)) = pending_promoted_at
        && new_lib >= pend_bn
        && pending_policy_gen == Some(pend_gen)
    {
        active_policy_gen = pend_gen;
        pending_policy_gen = None;
        pending_promoted_at = None;
        completed_transitions += 1;
        if completed_transitions > outcome.policy_transitions_completed {
            outcome.policy_transitions_completed = completed_transitions;
        }
    }

    let block_id = make_sim_block_id(next_bn, cfg.seed, nonce);
    let digest = make_sim_digest(&block_id, effective_slot, active_policy_gen);
    let block_ref = BlockRef::new(
        block_id,
        BlockSlot::new(effective_slot),
        digest,
        active_policy_gen,
        pending_policy_gen.unwrap_or(0),
    );

    let new_idx = blocks.len();
    blocks.push(SimBlock {
        parent_idx: Some(parent_idx),
        block_ref,
        core: next_core,
        active_policy_gen,
        pending_policy_gen,
        proposed_policy,
        pending_promoted_at,
        completed_policy_transitions: completed_transitions,
        attached_qc,
        aggregators: [None, None],
        qc_emitted_level: [0, 0],
    });

    outcome.blocks_produced += 1;
    if is_fork {
        outcome.forks_created += 1;
    }
    Some(new_idx)
}

#[allow(clippy::too_many_arguments)]
fn broadcast_block(
    queue: &mut BTreeMap<usize, Vec<NetEvent>>,
    rng: &mut DstRng,
    cfg: &DstConfig,
    tick: usize,
    block_idx: usize,
    producer_idx: usize,
    source_lane: usize,
    total_nodes: usize,
) {
    let partitioned = is_partitioned(cfg, tick);
    for node_idx in 0..total_nodes {
        if node_idx == producer_idx {
            // Producer always applies its own freshly produced block locally at delay 0.
            queue.entry(tick).or_default().push(NetEvent::Block {
                to: node_idx,
                block_idx,
            });
            continue;
        }
        let reachable = !partitioned
            || node_idx < cfg.num_byzantine
            || partition_of(cfg, node_idx) == source_lane;
        if reachable {
            enqueue_with_net(
                queue,
                rng,
                cfg,
                tick,
                NetEvent::Block {
                    to: node_idx,
                    block_idx,
                },
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_block_to_node(
    blocks: &[SimBlock],
    policies: &HashMap<u32, ValidatedPolicyInfo>,
    nodes: &mut [SimNode],
    node_idx: usize,
    block_idx: usize,
    tick: usize,
    cfg: &DstConfig,
    rng: &mut DstRng,
    queue: &mut BTreeMap<usize, Vec<NetEvent>>,
    global_finalized: &mut HashMap<u32, Checksum256>,
    genesis_ref: &BlockRef,
    outcome: &mut DstOutcome,
) {
    // Real Savanna nodes link and vote on blocks strictly in parent-before-child causal order
    // (fetching missing dropped/reordered ancestors via P2P sync before applying descendants).
    ensure_node_capacity(&mut nodes[node_idx], blocks.len());
    if nodes[node_idx].known_blocks[block_idx] {
        return;
    }

    let mut chain = Vec::new();
    let mut cur = Some(block_idx);
    while let Some(idx) = cur {
        if nodes[node_idx].known_blocks[idx] {
            break;
        }
        chain.push(idx);
        cur = blocks[idx].parent_idx;
    }
    chain.reverse();

    for idx in chain {
        deliver_single_linked_block(
            blocks,
            policies,
            nodes,
            node_idx,
            idx,
            tick,
            cfg,
            rng,
            queue,
            global_finalized,
            genesis_ref,
            outcome,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_single_linked_block(
    blocks: &[SimBlock],
    policies: &HashMap<u32, ValidatedPolicyInfo>,
    nodes: &mut [SimNode],
    node_idx: usize,
    block_idx: usize,
    tick: usize,
    cfg: &DstConfig,
    rng: &mut DstRng,
    queue: &mut BTreeMap<usize, Vec<NetEvent>>,
    global_finalized: &mut HashMap<u32, Checksum256>,
    genesis_ref: &BlockRef,
    outcome: &mut DstOutcome,
) {
    let node = &mut nodes[node_idx];
    ensure_node_capacity(node, blocks.len());
    if node.known_blocks[block_idx] {
        return;
    }
    node.known_blocks[block_idx] = true;

    // Learn any QC attached to this block so the node's fork choice immediately reflects it.
    if let Some((qc_blk_idx, ref qc, is_strong)) = blocks[block_idx].attached_qc {
        let should_update = match node.known_qcs[qc_blk_idx] {
            None => true,
            Some((_, prev_strong)) => is_strong && !prev_strong,
        };
        if should_update {
            node.known_qcs[qc_blk_idx] = Some((Arc::clone(qc), is_strong));
        }
        // Exercise `maybe_update_fsi_from_qc` on freshly restarted honest nodes.
        if !node.is_byzantine && is_strong {
            let qblk = &blocks[qc_blk_idx];
            let q_active = &policies[&qblk.active_policy_gen].policy;
            let q_pending = qblk
                .pending_policy_gen
                .map(|g| policies[&g].policy.as_ref());
            let _ = node.engine.maybe_update_fsi_from_qc(
                &qblk.block_ref,
                &qblk.core,
                qc,
                q_active,
                q_pending,
            );
        }
    }

    check_and_record_finalized(blocks, node, block_idx, tick, global_finalized, outcome);
    maybe_switch_best_head(blocks, node, block_idx);

    // Mirror Spring `controller.cpp`: honest finalizers ONLY vote on blocks that become the
    // node's active head branch (never on inferior side forks sitting in fork_db).
    if !node.is_byzantine && node.best_head_idx != block_idx {
        return;
    }

    if node.voted_blocks[block_idx] {
        return;
    }
    node.voted_blocks[block_idx] = true;

    let blk = &blocks[block_idx];
    let active_info = &policies[&blk.active_policy_gen];
    let pending_info = blk.pending_policy_gen.map(|g| &policies[&g]);
    let in_active = active_info
        .node_to_fin_idx
        .get(node_idx)
        .copied()
        .flatten()
        .is_some();
    let in_pending = pending_info
        .and_then(|p| p.node_to_fin_idx.get(node_idx).copied().flatten())
        .is_some();
    if !in_active && !in_pending {
        return;
    }

    let partitioned = is_partitioned(cfg, tick);

    if node.is_byzantine {
        if cfg.partition_window.is_some() && !partitioned && node.best_head_idx != block_idx {
            return;
        }
        let sig = if cfg.verify_real_bls_crypto {
            let sk = node
                .secret_key
                .as_ref()
                .expect("real BLS secret key when verify_real_bls_crypto=true");
            Some(
                bls_sign_vote(sk, &blk.block_ref.finality_digest, true)
                    .expect("byzantine bls sign"),
            )
        } else {
            None
        };
        outcome.votes_emitted += 1;
        // Adversarial Byzantine finalizer delivers equivocating vote to BOTH partition lanes
        // during partitions (or lane 0 when unpartitioned).
        let lane_limit = if partitioned { 2 } else { 1 };
        for lane in 0..lane_limit {
            enqueue_with_net(
                queue,
                rng,
                cfg,
                tick,
                NetEvent::Vote {
                    agg_lane: lane,
                    block_idx,
                    voter_idx: node_idx,
                    strong: true,
                    sig,
                },
            );
        }
        return;
    }

    // Honest node: optionally inject a mid-`safety.dat`-write crash (`SB-04`) right before voting.
    let will_crash = cfg.crash_probability_pct > 0 && rng.chance_pct(cfg.crash_probability_pct);
    if will_crash {
        node.engine.safety_store_mut().inject_next_crash();
    }

    match node.engine.maybe_vote_with_mode(
        &blk.block_ref,
        &blk.core,
        &active_info.policy,
        pending_info.map(|p| p.policy.as_ref()),
        cfg.verify_real_bls_crypto,
    ) {
        Ok(Some(vote)) => {
            outcome.votes_emitted += 1;
            let sig = cfg.verify_real_bls_crypto.then_some(vote.sig);
            let lane = if partitioned {
                partition_of(cfg, node_idx)
            } else {
                0
            };
            enqueue_with_net(
                queue,
                rng,
                cfg,
                tick,
                NetEvent::Vote {
                    agg_lane: lane,
                    block_idx,
                    voter_idx: node_idx,
                    strong: vote.strong,
                    sig,
                },
            );
        }
        Ok(None) => {
            if will_crash {
                let store = node.engine.safety_store_mut();
                store.crash_next = false;
            }
        }
        Err(_) => {
            // SB-04 crash triggered during `persist_before_vote`: NO vote was emitted, and in-memory
            // state was NOT advanced. Simulate a full cold process restart loading ONLY the durably
            // committed `CrashableSafetyStore` records!
            outcome.crashes_injected += 1;
            let restart_seed = rng.next_u64();
            let durable_store = node
                .engine
                .safety_store()
                .durable_restart_clone(restart_seed);
            let head_blk = &blocks[node.best_head_idx];
            let restart_active = (*policies[&head_blk.active_policy_gen].policy).clone();
            let restart_pending = head_blk
                .pending_policy_gen
                .map(|g| (*policies[&g].policy).clone());
            node.engine = SavannaFinalityEngine::new_with_public_key(
                head_blk.core.clone(),
                restart_active,
                restart_pending,
                durable_store,
                Some(node.public_key),
                node.secret_key.clone(),
                genesis_ref.clone(),
            )
            .expect("cold restart from durable CrashableSafetyStore must succeed");
            outcome.restarts_completed += 1;
        }
    }
}

/// Runs a single deterministic Savanna multi-finalizer consensus simulation under `cfg`.
#[must_use]
pub fn run_dst_simulation(cfg: &DstConfig) -> DstOutcome {
    let mut outcome = DstOutcome {
        seed: cfg.seed,
        blocks_produced: 0,
        forks_created: 0,
        votes_emitted: 0,
        qcs_formed: 0,
        strong_qcs_formed: 0,
        weak_qcs_formed: 0,
        max_finalized_block_num: 1,
        policy_transitions_completed: 0,
        crashes_injected: 0,
        restarts_completed: 0,
        safety_violations: Vec::new(),
    };

    if cfg.num_finalizers == 0
        || cfg.quorum_threshold == 0
        || cfg.quorum_threshold > cfg.num_finalizers as u64
    {
        return outcome;
    }

    let mut rng = DstRng::new(cfg.seed);
    let num_byzantine = cfg.num_byzantine.min(cfg.num_finalizers);
    let extra_rot_nodes = if cfg.policy_rotation_tick.is_some() {
        (cfg.num_finalizers / 4).clamp(1, 2)
    } else {
        0
    };
    let total_nodes = cfg.num_finalizers + extra_rot_nodes;

    // 1. Build finalizer keys & policies (gen 1 active, optional gen 2 rotated).
    let mut keypairs = Vec::with_capacity(total_nodes);
    for i in 0..total_nodes {
        keypairs.push(make_sim_keypair(cfg.seed, i, cfg.verify_real_bls_crypto));
    }

    let node_keys: Vec<BlsPublicKey> = keypairs.iter().map(|(pk, _)| *pk).collect();

    let gen1_finalizers: Vec<FinalizerAuthority> = (0..cfg.num_finalizers)
        .map(|i| FinalizerAuthority {
            description: format!("fin-{i}"),
            weight: 1,
            public_key: keypairs[i].0,
        })
        .collect();
    let policy_gen1 = Arc::new(FinalizerPolicy {
        generation: 1,
        threshold: cfg.quorum_threshold,
        finalizers: gen1_finalizers,
    });
    let Some(policy_info1) = ValidatedPolicyInfo::from_policy(Arc::clone(&policy_gen1), &node_keys)
    else {
        return outcome;
    };

    let mut policies: HashMap<u32, ValidatedPolicyInfo> = HashMap::new();
    policies.insert(1, policy_info1);

    if extra_rot_nodes > 0 {
        let mut gen2_finalizers = Vec::with_capacity(cfg.num_finalizers);
        // Rotate out the last `extra_rot_nodes` honest finalizers and rotate in fresh ones so
        // dual-policy overlap AND `SB-01` cross-policy consistency are strictly exercised.
        let keep_count = cfg.num_finalizers - extra_rot_nodes;
        for (i, (pk, _)) in keypairs.iter().enumerate().take(keep_count) {
            gen2_finalizers.push(FinalizerAuthority {
                description: format!("fin-{i}"),
                weight: 1,
                public_key: *pk,
            });
        }
        for (i, (pk, _)) in keypairs
            .iter()
            .enumerate()
            .take(total_nodes)
            .skip(cfg.num_finalizers)
        {
            gen2_finalizers.push(FinalizerAuthority {
                description: format!("fin-rot-{i}"),
                weight: 1,
                public_key: *pk,
            });
        }
        let policy_gen2 = Arc::new(FinalizerPolicy {
            generation: 2,
            threshold: cfg.quorum_threshold,
            finalizers: gen2_finalizers,
        });
        if let Some(policy_info2) = ValidatedPolicyInfo::from_policy(policy_gen2, &node_keys) {
            policies.insert(2, policy_info2);
        }
    }

    // 2. Initialize Savanna genesis block (block_num = 1, slot = 100).
    let genesis_id = make_sim_block_id(1, cfg.seed, 0);
    let genesis_slot = BlockSlot::new(100);
    let genesis_digest = make_sim_digest(&genesis_id, 100, 1);
    let genesis_ref = BlockRef::new(genesis_id, genesis_slot, genesis_digest, 1, 0);
    let genesis_core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);

    let mut blocks = Vec::with_capacity(cfg.ticks.saturating_mul(2).saturating_add(4));
    blocks.push(SimBlock {
        parent_idx: None,
        block_ref: genesis_ref.clone(),
        core: genesis_core.clone(),
        active_policy_gen: 1,
        pending_policy_gen: None,
        proposed_policy: None,
        pending_promoted_at: None,
        completed_policy_transitions: 0,
        attached_qc: None,
        aggregators: [None, None],
        qc_emitted_level: [0, 0],
    });

    // 3. Initialize all finalizer nodes with independent `SavannaFinalityEngine<CrashableSafetyStore>`.
    let mut nodes = Vec::with_capacity(total_nodes);
    for (i, (pk, sk)) in keypairs.into_iter().enumerate() {
        let store = CrashableSafetyStore::with_seed(cfg.seed ^ ((i as u64 + 1) << 40));
        let engine = SavannaFinalityEngine::new_with_public_key(
            genesis_core.clone(),
            (*policy_gen1).clone(),
            None,
            store,
            Some(pk),
            sk.clone(),
            genesis_ref.clone(),
        )
        .expect("initial SavannaFinalityEngine construction must succeed");
        nodes.push(SimNode {
            is_byzantine: i < num_byzantine,
            public_key: pk,
            secret_key: sk,
            engine,
            known_blocks: vec![true],
            voted_blocks: vec![true],
            known_qcs: vec![None],
            best_head_idx: 0,
            max_finalized_seen: 1,
            finalized_by_height: HashMap::from([(1, genesis_id)]),
        });
    }

    let mut global_finalized: HashMap<u32, Checksum256> = HashMap::from([(1, genesis_id)]);
    let mut queue: BTreeMap<usize, Vec<NetEvent>> = BTreeMap::new();
    let mut nonce_counter = 1u64;

    // Partition helper lists of honest node indices.
    let honest_p0: Vec<usize> = (num_byzantine..total_nodes)
        .filter(|&i| partition_of(cfg, i) == 0)
        .collect();
    let honest_p1: Vec<usize> = (num_byzantine..total_nodes)
        .filter(|&i| partition_of(cfg, i) == 1)
        .collect();

    // Antelope DPoS producer schedule holds each producer for a consecutive turn before handoff
    // (real Antelope uses 12 consecutive 500ms blocks; 8 ticks exceeds 2*max_delay_ticks while
    // still producing frequent handoff boundaries inside 80-120 tick runs).
    const PRODUCER_TURN_TICKS: usize = 8;
    let honest_count = total_nodes.saturating_sub(num_byzantine);
    let mut active_producer_global = if honest_count > 0 {
        num_byzantine + rng.gen_range_usize(honest_count)
    } else {
        0
    };
    let mut active_producer_p0 = honest_p0.first().copied();
    let mut active_producer_p1 = honest_p1.first().copied();

    // 4. Main deterministic simulation tick loop.
    for tick in 0..cfg.ticks {
        let base_slot = 101u32.saturating_add((tick as u32).saturating_mul(2));
        let partitioned = is_partitioned(cfg, tick);

        if tick > 0 && tick % PRODUCER_TURN_TICKS == 0 {
            if honest_count > 0 {
                active_producer_global = num_byzantine + rng.gen_range_usize(honest_count);
            }
            if !honest_p0.is_empty() {
                active_producer_p0 = Some(honest_p0[rng.gen_range_usize(honest_p0.len())]);
            }
            if !honest_p1.is_empty() {
                active_producer_p1 = Some(honest_p1[rng.gen_range_usize(honest_p1.len())]);
            }
        }

        // On partition heal tick, exchange frontier heads and known QCs across partitions.
        if let Some((_, end)) = cfg.partition_window
            && tick == end
        {
            let p0_head = honest_p0
                .iter()
                .map(|&i| nodes[i].best_head_idx)
                .max_by_key(|&h| blocks[h].block_ref.block_num);
            let p1_head = honest_p1
                .iter()
                .map(|&i| nodes[i].best_head_idx)
                .max_by_key(|&h| blocks[h].block_ref.block_num);
            if let Some(h0) = p0_head {
                for &dst in &honest_p1 {
                    enqueue_with_net(
                        &mut queue,
                        &mut rng,
                        cfg,
                        tick,
                        NetEvent::Block {
                            to: dst,
                            block_idx: h0,
                        },
                    );
                }
            }
            if let Some(h1) = p1_head {
                for &dst in &honest_p0 {
                    enqueue_with_net(
                        &mut queue,
                        &mut rng,
                        cfg,
                        tick,
                        NetEvent::Block {
                            to: dst,
                            block_idx: h1,
                        },
                    );
                }
            }
        }

        // Phase A: Block production (one per active partition, plus optional competing forks).
        if partitioned {
            for (lane, producer_opt) in [(0usize, active_producer_p0), (1usize, active_producer_p1)]
            {
                let Some(producer_idx) = producer_opt else {
                    continue;
                };
                ensure_node_capacity(&mut nodes[producer_idx], blocks.len());
                let parent_idx = nodes[producer_idx].best_head_idx;
                nonce_counter += 1;
                if let Some(new_idx) = produce_block(
                    &mut blocks,
                    &policies,
                    parent_idx,
                    base_slot,
                    tick,
                    cfg,
                    &nodes[producer_idx].known_qcs,
                    nonce_counter,
                    lane == 1,
                    &mut outcome,
                ) {
                    broadcast_block(
                        &mut queue,
                        &mut rng,
                        cfg,
                        tick,
                        new_idx,
                        producer_idx,
                        lane,
                        total_nodes,
                    );
                }
            }
        } else {
            let producer_idx = active_producer_global;
            ensure_node_capacity(&mut nodes[producer_idx], blocks.len());
            let parent_idx = nodes[producer_idx].best_head_idx;
            nonce_counter += 1;
            if let Some(new_idx) = produce_block(
                &mut blocks,
                &policies,
                parent_idx,
                base_slot,
                tick,
                cfg,
                &nodes[producer_idx].known_qcs,
                nonce_counter,
                false,
                &mut outcome,
            ) {
                broadcast_block(
                    &mut queue,
                    &mut rng,
                    cfg,
                    tick,
                    new_idx,
                    producer_idx,
                    0,
                    total_nodes,
                );
            }

            // Optional competing fork on parent or grandparent (stresses weak votes & SB-05 lockout).
            if cfg.fork_probability_pct > 0 && rng.chance_pct(cfg.fork_probability_pct) {
                let fork_parent = blocks[parent_idx].parent_idx.unwrap_or(parent_idx);
                let fork_slot = if rng.chance_pct(50) {
                    base_slot
                } else {
                    base_slot.saturating_add(1)
                };
                let fork_producer = if honest_count > 0 {
                    num_byzantine + rng.gen_range_usize(honest_count)
                } else {
                    0
                };
                nonce_counter += 1;
                if let Some(fork_idx) = produce_block(
                    &mut blocks,
                    &policies,
                    fork_parent,
                    fork_slot,
                    tick,
                    cfg,
                    &nodes[producer_idx].known_qcs,
                    nonce_counter,
                    true,
                    &mut outcome,
                ) {
                    broadcast_block(
                        &mut queue,
                        &mut rng,
                        cfg,
                        tick,
                        fork_idx,
                        fork_producer,
                        0,
                        total_nodes,
                    );
                }
            }
        }

        // Phase B: Drain all network events scheduled for `tick` (bounded cascade passes so
        // `max_delay_ticks == 0` delivers Block -> Vote -> QC cleanly within the same tick).
        for _pass in 0..4 {
            let Some(events) = queue.remove(&tick) else {
                break;
            };
            for ev in events {
                match ev {
                    NetEvent::Block { to, block_idx } => {
                        deliver_block_to_node(
                            &blocks,
                            &policies,
                            &mut nodes,
                            to,
                            block_idx,
                            tick,
                            cfg,
                            &mut rng,
                            &mut queue,
                            &mut global_finalized,
                            &genesis_ref,
                            &mut outcome,
                        );
                    }
                    NetEvent::Vote {
                        agg_lane,
                        block_idx,
                        voter_idx,
                        strong,
                        sig,
                    } => {
                        let blk = &mut blocks[block_idx];
                        let a_info = &policies[&blk.active_policy_gen];
                        let p_info = blk.pending_policy_gen.map(|g| &policies[&g]);
                        let agg = blk.aggregators[agg_lane]
                            .get_or_insert_with(|| DualPolicyAggregator::new(a_info, p_info));
                        agg.add_vote(a_info, p_info, voter_idx, strong, sig);
                        let prev_level = blk.qc_emitted_level[agg_lane];
                        let cur_state = agg.active_agg.state();
                        let desired_level = match cur_state {
                            QcAggregatorState::Strong => 2,
                            QcAggregatorState::WeakAchieved | QcAggregatorState::WeakFinal => 1,
                            QcAggregatorState::Unrestricted | QcAggregatorState::Restricted => 0,
                        };
                        if desired_level > prev_level
                            && let Some((qc, is_strong)) = agg.try_extract_verified_qc(
                                a_info,
                                p_info,
                                blk.block_ref.block_num,
                                blk.block_ref.finality_digest,
                                cfg.verify_real_bls_crypto,
                            )
                        {
                            let actual_level = if is_strong { 2 } else { 1 };
                            if actual_level > prev_level {
                                blk.qc_emitted_level[agg_lane] = actual_level;
                                outcome.qcs_formed += 1;
                                if is_strong {
                                    outcome.strong_qcs_formed += 1;
                                } else {
                                    outcome.weak_qcs_formed += 1;
                                }
                                // Gossip verified QC to all nodes reachable from `agg_lane`.
                                for node_idx in 0..total_nodes {
                                    let reachable = !partitioned
                                        || node_idx < num_byzantine
                                        || partition_of(cfg, node_idx) == agg_lane;
                                    if reachable {
                                        enqueue_with_net(
                                            &mut queue,
                                            &mut rng,
                                            cfg,
                                            tick,
                                            NetEvent::Qc {
                                                to: node_idx,
                                                block_idx,
                                                qc: Arc::clone(&qc),
                                                is_strong,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                    NetEvent::Qc {
                        to,
                        block_idx,
                        qc,
                        is_strong,
                    } => {
                        let node = &mut nodes[to];
                        ensure_node_capacity(node, blocks.len());
                        let should_update = match node.known_qcs[block_idx] {
                            None => true,
                            Some((_, prev_strong)) => is_strong && !prev_strong,
                        };
                        if should_update {
                            node.known_qcs[block_idx] = Some((Arc::clone(&qc), is_strong));
                        }
                        if !node.is_byzantine && is_strong {
                            let blk = &blocks[block_idx];
                            let a_pol = &policies[&blk.active_policy_gen].policy;
                            let p_pol =
                                blk.pending_policy_gen.map(|g| policies[&g].policy.as_ref());
                            let _ = node.engine.maybe_update_fsi_from_qc(
                                &blk.block_ref,
                                &blk.core,
                                &qc,
                                a_pol,
                                p_pol,
                            );
                        }
                        if node.known_blocks[block_idx] {
                            maybe_switch_best_head(&blocks, node, block_idx);
                        }
                    }
                }
            }
        }
    }

    outcome
}

/// Runs a deterministic multi-seed Savanna DST campaign (`num_runs` simulations starting at `base_seed`).
#[must_use]
pub fn run_dst_campaign(
    base_seed: u64,
    num_runs: usize,
    make_config: impl Fn(u64) -> DstConfig,
) -> DstCampaignSummary {
    let mut summary = DstCampaignSummary {
        total_runs: num_runs,
        total_blocks: 0,
        total_votes: 0,
        total_qcs: 0,
        total_crashes: 0,
        total_policy_transitions: 0,
        runs_with_progress: 0,
        safety_violations: Vec::new(),
    };

    for i in 0..num_runs {
        let seed = base_seed.wrapping_add(i as u64);
        let cfg = make_config(seed);
        let out = run_dst_simulation(&cfg);
        summary.total_blocks += out.blocks_produced;
        summary.total_votes += out.votes_emitted;
        summary.total_qcs += out.qcs_formed;
        summary.total_crashes += out.crashes_injected;
        summary.total_policy_transitions += out.policy_transitions_completed;
        if out.max_finalized_block_num > 1 {
            summary.runs_with_progress += 1;
        }
        for v in out.safety_violations {
            summary.safety_violations.push((seed, v));
        }
    }

    summary
}

// =============================================================================
// Post-Quantum Savanna DST (`safety.dat` v2 + BLS -> ML-DSA-87 / LMS Hot-Swap)
// =============================================================================

/// Fault-injecting in-memory [`SafetyStore`] + [`PqSafetyStore`] modeling `SB-04`
/// `safety.dat` v2 mid-`fsync` crashes, cold restarts, and monotonic LMS leaf crash-jump strides.
#[derive(Debug, Clone)]
pub struct CrashablePqSafetyStore {
    bls_committed: BTreeMap<BlsPublicKey, FinalizerSafetyInfo>,
    pq_committed: BTreeMap<PqFinalizerKeyId, PqSafetyRecord>,
    crash_next: bool,
    crash_rate_ppm: u32,
    rng: DstRng,
    persist_calls: usize,
    injected_crashes: usize,
}

impl Default for CrashablePqSafetyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashablePqSafetyStore {
    /// Creates an empty fault-injecting PQ safety store with deterministic default seed.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_seed(0x5AFE_C4A5_0000_0002)
    }

    /// Creates an empty fault-injecting PQ safety store with an explicit deterministic seed.
    #[must_use]
    pub const fn with_seed(seed: u64) -> Self {
        Self {
            bls_committed: BTreeMap::new(),
            pq_committed: BTreeMap::new(),
            crash_next: false,
            crash_rate_ppm: 0,
            rng: DstRng::new(seed),
            persist_calls: 0,
            injected_crashes: 0,
        }
    }

    /// Arms a one-shot simulated mid-write crash on the very next persist call.
    pub fn inject_next_crash(&mut self) {
        self.crash_next = true;
    }

    /// Configures a deterministic probabilistic crash rate in parts-per-million (`0..=1_000_000`).
    pub fn set_crash_rate_ppm(&mut self, ppm: u32) {
        self.crash_rate_ppm = ppm.min(1_000_000);
    }

    /// Returns total persist calls observed.
    #[must_use]
    pub const fn persist_calls(&self) -> usize {
        self.persist_calls
    }

    /// Returns total simulated mid-write crashes injected.
    #[must_use]
    pub const fn injected_crashes(&self) -> usize {
        self.injected_crashes
    }

    /// Clones ONLY durably committed records, modeling a cold restart after power loss.
    #[must_use]
    pub fn durable_restart_clone(&self, next_seed: u64) -> Self {
        Self {
            bls_committed: self.bls_committed.clone(),
            pq_committed: self.pq_committed.clone(),
            crash_next: false,
            crash_rate_ppm: self.crash_rate_ppm,
            rng: DstRng::new(next_seed),
            persist_calls: self.persist_calls,
            injected_crashes: self.injected_crashes,
        }
    }

    fn should_crash(&mut self) -> bool {
        let trigger_prob = self.crash_rate_ppm > 0
            && (self.rng.next_u64() % 1_000_000) < u64::from(self.crash_rate_ppm);
        if self.crash_next || trigger_prob {
            self.crash_next = false;
            self.injected_crashes += 1;
            true
        } else {
            false
        }
    }
}

impl SafetyStore for CrashablePqSafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        Ok(self.bls_committed.get(public_key).cloned())
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        self.persist_calls += 1;
        if let Some(prev) = self.bls_committed.get(public_key) {
            validate_monotonicity(prev, info)?;
        }
        if self.should_crash() {
            return Err(SafetyStoreError::Io(
                "injected simulated crash during safety.dat v2 fsync".into(),
            ));
        }
        self.bls_committed.insert(*public_key, info.clone());
        Ok(())
    }
}

impl PqSafetyStore for CrashablePqSafetyStore {
    fn load_pq(
        &self,
        key_id: &PqFinalizerKeyId,
    ) -> Result<Option<PqSafetyRecord>, SafetyStoreError> {
        Ok(self.pq_committed.get(key_id).cloned())
    }

    fn persist_pq_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        record: &PqSafetyRecord,
    ) -> Result<(), SafetyStoreError> {
        self.persist_calls += 1;
        validate_pq_monotonicity(self.pq_committed.get(key_id), record)?;
        if self.should_crash() {
            return Err(SafetyStoreError::Io(
                "injected simulated crash during safety.dat v2 PQ fsync".into(),
            ));
        }
        self.pq_committed.insert(*key_id, record.clone());
        Ok(())
    }

    fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError> {
        let prev = self.pq_committed.get(key_id).ok_or_else(|| {
            SafetyStoreError::Io("cannot apply crash-jump stride to unknown PQ key".into())
        })?;
        let next_leaf = compute_crash_jump_leaf_state(prev, stride)?;
        if next_leaf != prev.leaf_state {
            let mut updated = prev.clone();
            updated.leaf_state = next_leaf;
            self.pq_committed.insert(*key_id, updated);
            self.persist_calls += 1;
        }
        Ok(next_leaf)
    }

    fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)> {
        let rec = self.pq_committed.get(key_id)?;
        if !rec.leaf_state.is_stateful() {
            return None;
        }
        Some((rec.leaf_state.leaves_remaining(), rec.leaf_state.max_leaves))
    }
}

/// Target post-quantum finalizer scheme for [`run_pq_dst_simulation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqDstScheme {
    /// FIPS 204 ML-DSA-87 stateless post-quantum finalizer set.
    MlDsa87,
    /// RFC 8554 stateful LMS (`H5_W4`, 32 leaves) finalizer set with `SB-04` leaf guard.
    Lms,
    /// FIPS 204 ML-DSA-65 stateless post-quantum finalizer set (NIST Level 3).
    MlDsa65,
    /// Draft FIPS 206 FN-DSA-512 (Falcon-512, experimental devnet) stateless finalizer set.
    FnDsa512,
    /// Draft FIPS 206 FN-DSA-1024 (Falcon-1024, experimental devnet) stateless finalizer set.
    FnDsa1024,
}

/// Configuration for a deterministic 21-finalizer Savanna PQ DST simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqDstConfig {
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Target post-quantum scheme (`MlDsa87` or `Lms`).
    pub scheme: PqDstScheme,
    /// Number of finalizers in both BLS and PQ policies (default: `21`).
    pub num_finalizers: usize,
    /// Quorum threshold weight (default: `15` for `W = 21`).
    pub quorum_threshold: u64,
    /// Number of Byzantine finalizers attempting forged/equivocating votes.
    pub num_byzantine: usize,
    /// Total consecutive blocks simulated after genesis.
    pub blocks: usize,
    /// Block index at which the BLS -> PQ policy proposal is submitted.
    pub cutover_block: usize,
    /// Number of blocks during which pending PQ withholds `W - T + 1` voters to exercise
    /// aborted-cutover safety before superseding with a healthy replacement PQ policy.
    pub abort_cutover_blocks: usize,
    /// Probability (`0..=100`) per finalizer vote of injecting an `SB-04` mid-`fsync` crash + restart.
    pub crash_probability_pct: u8,
    /// Crash-jump leaf stride applied on cold restart for stateful LMS finalizers.
    pub crash_jump_stride: u64,
    /// When `true`, also probes `verify_pq_qc` with crafted `SB-01` / `SB-02` malformed PQ QCs.
    pub probe_malformed_qcs: bool,
}

impl PqDstConfig {
    /// 21-finalizer (`W=21, T=15`) BLS -> ML-DSA-87 hot-swap preset.
    #[must_use]
    pub const fn default_21_mldsa(seed: u64) -> Self {
        Self {
            seed,
            scheme: PqDstScheme::MlDsa87,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 3,
            blocks: 14,
            cutover_block: 3,
            abort_cutover_blocks: 0,
            crash_probability_pct: 5,
            crash_jump_stride: 0,
            probe_malformed_qcs: true,
        }
    }

    /// 21-finalizer (`W=21, T=15`) BLS -> LMS stateful hot-swap + crash-jump stride preset.
    #[must_use]
    pub const fn default_21_lms(seed: u64) -> Self {
        Self {
            seed,
            scheme: PqDstScheme::Lms,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 2,
            blocks: 14,
            cutover_block: 3,
            abort_cutover_blocks: 0,
            crash_probability_pct: 8,
            crash_jump_stride: 2,
            probe_malformed_qcs: true,
        }
    }

    /// 21-finalizer (`W=21, T=15`) BLS -> ML-DSA-65 hot-swap preset.
    #[must_use]
    pub const fn default_21_mldsa65(seed: u64) -> Self {
        Self {
            seed,
            scheme: PqDstScheme::MlDsa65,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 3,
            blocks: 14,
            cutover_block: 3,
            abort_cutover_blocks: 0,
            crash_probability_pct: 5,
            crash_jump_stride: 0,
            probe_malformed_qcs: true,
        }
    }

    /// 21-finalizer (`W=21, T=15`) BLS -> FN-DSA-512 (Falcon-512) hot-swap preset.
    #[must_use]
    pub const fn default_21_fndsa512(seed: u64) -> Self {
        Self {
            seed,
            scheme: PqDstScheme::FnDsa512,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 3,
            blocks: 14,
            cutover_block: 3,
            abort_cutover_blocks: 0,
            crash_probability_pct: 5,
            crash_jump_stride: 0,
            probe_malformed_qcs: true,
        }
    }

    /// 21-finalizer (`W=21, T=15`) BLS -> FN-DSA-1024 (Falcon-1024) hot-swap preset.
    #[must_use]
    pub const fn default_21_fndsa1024(seed: u64) -> Self {
        Self {
            seed,
            scheme: PqDstScheme::FnDsa1024,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 3,
            blocks: 14,
            cutover_block: 3,
            abort_cutover_blocks: 0,
            crash_probability_pct: 5,
            crash_jump_stride: 0,
            probe_malformed_qcs: true,
        }
    }

    /// 21-finalizer aborted-cutover drill: stalls pending PQ for 3 blocks while active BLS
    /// advances LIB uninterrupted, then supersedes with a healthy PQ policy and completes cutover.
    #[must_use]
    pub const fn aborted_cutover_21(seed: u64, scheme: PqDstScheme) -> Self {
        Self {
            seed,
            scheme,
            num_finalizers: 21,
            quorum_threshold: 15,
            num_byzantine: 0,
            blocks: 18,
            cutover_block: 3,
            abort_cutover_blocks: 3,
            crash_probability_pct: 4,
            crash_jump_stride: 1,
            probe_malformed_qcs: true,
        }
    }
}

/// Deterministic telemetry and safety audit returned by [`run_pq_dst_simulation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqDstOutcome {
    /// Total blocks produced and applied after genesis.
    pub blocks_produced: usize,
    /// Pure-BLS QCs verified before PQ pending staging.
    pub bls_qcs_verified: usize,
    /// Dual-policy (`BLS + PQ`) QCs verified during cutover.
    pub dual_policy_qcs_verified: usize,
    /// Pure-PQ QCs verified after atomic promotion.
    pub pure_pq_qcs_verified: usize,
    /// Active-only fallback QCs used during aborted-cutover stall without finality pause.
    pub active_only_fallbacks: usize,
    /// Atomic BLS -> PQ policy promotions completed.
    pub policy_promotions: u64,
    /// Stalled pending PQ cutovers aborted/superseded.
    pub aborted_cutovers: u64,
    /// Mid-`fsync` `safety.dat` v2 crashes injected.
    pub crashes_injected: usize,
    /// Cold restarts completed after simulated crashes.
    pub restarts_completed: usize,
    /// Forged / equivocating Byzantine votes rejected by `AggregatingPqQc`.
    pub equivocations_rejected: usize,
    /// Crafted `SB-01` / `SB-02` malformed PQ QCs rejected by `verify_pq_qc`.
    pub malformed_qcs_rejected: usize,
    /// Number of LMS leaf-index reuse violations detected (MUST be `0`!).
    pub leaf_reuse_violations: usize,
    /// Highest irreversible block number reached.
    pub max_finalized_block_num: u32,
    /// Final active policy generation at simulation end.
    pub final_active_policy_generation: u32,
    /// Any safety violations observed (MUST be empty!).
    pub safety_violations: Vec<SafetyViolation>,
}

enum PqDstSigner {
    MlDsa(MlDsaSecretKey),
    MlDsa65(MlDsa65SecretKey),
    FnDsa512 {
        sk: FnDsa512SecretKey,
        seed: [u8; 32],
    },
    FnDsa1024 {
        sk: FnDsa1024SecretKey,
        seed: [u8; 32],
    },
    Lms {
        state: LmsSecretState,
        seed: [u8; 32],
        id: [u8; 16],
        param: LmsParamSet,
    },
}

impl PqDstSigner {
    fn public_key(&self) -> WireFinalizerPublicKey {
        match self {
            Self::MlDsa(sk) => {
                WireFinalizerPublicKey::MlDsa87(Box::new(*sk.public_key().as_bytes()))
            }
            Self::MlDsa65(sk) => {
                WireFinalizerPublicKey::MlDsa65(Box::new(*sk.public_key().as_bytes()))
            }
            Self::FnDsa512 { sk, .. } => {
                WireFinalizerPublicKey::FnDsa512(Box::new(*sk.public_key().as_bytes()))
            }
            Self::FnDsa1024 { sk, .. } => {
                WireFinalizerPublicKey::FnDsa1024(Box::new(*sk.public_key().as_bytes()))
            }
            Self::Lms { state, .. } => {
                WireFinalizerPublicKey::LmsHss(state.public_key().to_bytes().to_vec())
            }
        }
    }

    fn key_hint(&self) -> [u8; 32] {
        self.public_key().key_hint()
    }

    fn max_leaves(&self) -> u64 {
        match self {
            Self::MlDsa(_) | Self::MlDsa65(_) | Self::FnDsa512 { .. } | Self::FnDsa1024 { .. } => 0,
            Self::Lms { state, .. } => state.max_leaves(),
        }
    }

    fn sign_for_vote(
        &mut self,
        strong_digest: &Checksum256,
        strong: bool,
        reserved_leaf: Option<u64>,
    ) -> Result<(PqQcVoteSignature, Option<u64>), String> {
        match self {
            Self::MlDsa(sk) => {
                let sig =
                    pq_sign_vote_mldsa(sk, strong_digest, strong).map_err(|e| e.to_string())?;
                Ok((sig, None))
            }
            Self::MlDsa65(sk) => {
                let sig =
                    pq_sign_vote_mldsa65(sk, strong_digest, strong).map_err(|e| e.to_string())?;
                Ok((sig, None))
            }
            Self::FnDsa512 { sk, seed } => {
                let weak = savanna_weak_digest(strong_digest);
                let msg: &[u8] = if strong {
                    strong_digest.as_bytes()
                } else {
                    &weak
                };
                let mut mat = [0u8; 65];
                mat[..32].copy_from_slice(seed);
                mat[32..64].copy_from_slice(strong_digest.as_bytes());
                mat[64] = u8::from(strong);
                let sign_seed = sha256(&mat).0;
                let sig = sk
                    .sign_deterministic(msg, &[], &sign_seed)
                    .map_err(|e| e.to_string())?;
                Ok((PqQcVoteSignature::FnDsa512(sig.into_boxed()), None))
            }
            Self::FnDsa1024 { sk, seed } => {
                let weak = savanna_weak_digest(strong_digest);
                let msg: &[u8] = if strong {
                    strong_digest.as_bytes()
                } else {
                    &weak
                };
                let mut mat = [0u8; 65];
                mat[..32].copy_from_slice(seed);
                mat[32..64].copy_from_slice(strong_digest.as_bytes());
                mat[64] = u8::from(strong);
                let sign_seed = sha256(&mat).0;
                let sig = sk
                    .sign_deterministic(msg, &[], &sign_seed)
                    .map_err(|e| e.to_string())?;
                Ok((PqQcVoteSignature::FnDsa1024(sig.into_boxed()), None))
            }
            Self::Lms { state, .. } => {
                let leaf = reserved_leaf.ok_or_else(|| "missing reserved LMS leaf".to_owned())?;
                let weak = savanna_weak_digest(strong_digest);
                let msg: &[u8] = if strong {
                    strong_digest.as_bytes()
                } else {
                    &weak
                };
                let sig = state.sign_at_leaf(leaf, msg).map_err(|e| e.to_string())?;
                Ok((PqQcVoteSignature::LmsHss(sig.to_bytes()), Some(leaf)))
            }
        }
    }

    fn reload_after_crash(&mut self, committed_next_leaf: u64) {
        if let Self::Lms {
            state,
            seed,
            id,
            param,
        } = self
            && let Ok(rebuilt) =
                LmsSecretState::from_seed_at(seed, *id, *param, committed_next_leaf)
        {
            *state = rebuilt;
        }
    }
}

fn build_pq_dst_policy(
    seed: u64,
    generation: u32,
    scheme: PqDstScheme,
    num_finalizers: usize,
    threshold: u64,
) -> (PqFinalizerPolicy, Vec<PqDstSigner>) {
    let mut finalizers = Vec::with_capacity(num_finalizers);
    let mut signers = Vec::with_capacity(num_finalizers);
    for idx in 0..num_finalizers {
        let mut material = [0u8; 32];
        material[0..8].copy_from_slice(&seed.to_le_bytes());
        material[8..12].copy_from_slice(&generation.to_le_bytes());
        material[12..16].copy_from_slice(&(idx as u32).to_le_bytes());
        let sk_seed = sha256(&material).0;
        let signer = match scheme {
            PqDstScheme::MlDsa87 => {
                PqDstSigner::MlDsa(MlDsaSecretKey::generate_from_seed(&sk_seed))
            }
            PqDstScheme::MlDsa65 => {
                PqDstSigner::MlDsa65(MlDsa65SecretKey::generate_from_seed(&sk_seed))
            }
            PqDstScheme::FnDsa512 => PqDstSigner::FnDsa512 {
                sk: FnDsa512SecretKey::generate_from_seed(&sk_seed),
                seed: sk_seed,
            },
            PqDstScheme::FnDsa1024 => PqDstSigner::FnDsa1024 {
                sk: FnDsa1024SecretKey::generate_from_seed(&sk_seed),
                seed: sk_seed,
            },
            PqDstScheme::Lms => {
                let mut id = [0u8; 16];
                id.copy_from_slice(&sha256(&[sk_seed.as_slice(), b"LMS_ID"].concat()).0[..16]);
                let param = LmsParamSet::H5_W4;
                let state =
                    LmsSecretState::from_seed(&sk_seed, id, param).expect("valid H5_W4 LMS tree");
                PqDstSigner::Lms {
                    state,
                    seed: sk_seed,
                    id,
                    param,
                }
            }
        };
        let pk = signer.public_key();
        finalizers.push(PqFinalizerAuthority {
            description: format!("pq-fin-{generation}-{idx}"),
            weight: 1,
            public_key: pk,
        });
        signers.push(signer);
    }
    (
        PqFinalizerPolicy {
            generation,
            threshold,
            finalizers,
        },
        signers,
    )
}

fn make_pq_block_id(block_num: u32, salt: u64) -> Checksum256 {
    let mut pre = [0u8; 16];
    pre[0..4].copy_from_slice(&block_num.to_be_bytes());
    pre[4..12].copy_from_slice(&salt.to_le_bytes());
    let mut id = sha256(&pre).0;
    id[0..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256(id)
}

/// Runs a deterministic, zero-wall-clock 21-finalizer Savanna Post-Quantum DST exercising
/// real BLS12-381, FIPS 204 ML-DSA-87, and stateful RFC 8554 LMS verification, dual-policy
/// hot-swap promotion, aborted-cutover safety, `SB-01`/`SB-02` malformed QC rejection, and
/// `SB-04` `safety.dat` v2 crash-restart zero-leaf-reuse invariants.
#[must_use]
pub fn run_pq_dst_simulation(cfg: &PqDstConfig) -> PqDstOutcome {
    let mut rng = DstRng::new(cfg.seed);
    let mut outcome = PqDstOutcome {
        blocks_produced: 0,
        bls_qcs_verified: 0,
        dual_policy_qcs_verified: 0,
        pure_pq_qcs_verified: 0,
        active_only_fallbacks: 0,
        policy_promotions: 0,
        aborted_cutovers: 0,
        crashes_injected: 0,
        restarts_completed: 0,
        equivocations_rejected: 0,
        malformed_qcs_rejected: 0,
        leaf_reuse_violations: 0,
        max_finalized_block_num: 1,
        final_active_policy_generation: 1,
        safety_violations: Vec::new(),
    };

    // 1. Build genesis BLS12-381 policy (generation 1).
    let mut bls_keys: Vec<[u8; 32]> = Vec::with_capacity(cfg.num_finalizers);
    let mut bls_authorities = Vec::with_capacity(cfg.num_finalizers);
    for idx in 0..cfg.num_finalizers {
        let mut seed = [0u8; 32];
        seed[0..8].copy_from_slice(&cfg.seed.to_le_bytes());
        seed[8..12].copy_from_slice(&(idx as u32).to_le_bytes());
        seed[31] = 0xB1;
        let sk = bls_secret_key_from_seed(&sha256(&seed).0).expect("valid BLS seed");
        let pk = bls_public_key_from_secret(&sk).expect("valid BLS pk");
        bls_keys.push(sk);
        bls_authorities.push(FinalizerAuthority {
            description: format!("bls-fin-{idx}"),
            weight: 1,
            public_key: pk,
        });
    }
    let bls_policy = FinalizerPolicy {
        generation: 1,
        threshold: cfg.quorum_threshold,
        finalizers: bls_authorities,
    };

    // 2. Build primary PQ policy (gen 2) and optional replacement PQ policy (gen 3) for aborted cutover.
    let (pq_policy_gen2, pq_signers_gen2) = build_pq_dst_policy(
        cfg.seed ^ 0xA11C_E002,
        2,
        cfg.scheme,
        cfg.num_finalizers,
        cfg.quorum_threshold,
    );
    let (pq_policy_gen3, pq_signers_gen3) = build_pq_dst_policy(
        cfg.seed ^ 0xA11C_E003,
        3,
        cfg.scheme,
        cfg.num_finalizers,
        cfg.quorum_threshold,
    );

    let mut signers_by_gen: BTreeMap<u32, Vec<PqDstSigner>> = BTreeMap::new();
    signers_by_gen.insert(2, pq_signers_gen2);
    signers_by_gen.insert(3, pq_signers_gen3);

    let mut safety_stores: BTreeMap<PqFinalizerKeyId, CrashablePqSafetyStore> = BTreeMap::new();
    let mut used_leaves: BTreeMap<PqFinalizerKeyId, BTreeSet<u64>> = BTreeMap::new();

    let genesis_id = make_pq_block_id(1, cfg.seed);
    let genesis_digest = sha256(genesis_id.as_bytes());
    let mut state = PqFinalityState::from_bls_genesis(
        genesis_id,
        BlockSlot::new(100),
        genesis_digest,
        &bls_policy,
    )
    .expect("valid PQ finality genesis");

    let mut pending_qc: Option<PqQc> = None;
    let mut stall_remaining = cfg.abort_cutover_blocks;
    let mut cutover_proposed = false;
    let mut replacement_staged = false;
    let mut global_finalized: BTreeMap<u32, Checksum256> = BTreeMap::new();
    global_finalized.insert(1, genesis_id);

    for step in 1..=cfg.blocks {
        let next_bn = (step as u32) + 1;
        let next_slot = BlockSlot::new(100 + (step as u32) * 2);
        let next_id = make_pq_block_id(next_bn, cfg.seed ^ (step as u64));
        let mut fd_pre = Vec::with_capacity(37);
        fd_pre.extend_from_slice(next_id.as_bytes());
        fd_pre.extend_from_slice(b"PQ_FD");
        let next_digest = sha256(&fd_pre);

        let proposal = if !cutover_proposed && step == cfg.cutover_block {
            cutover_proposed = true;
            Some(pq_policy_gen2.clone())
        } else {
            None
        };

        let applied = state
            .apply_block(
                next_id,
                next_slot,
                next_digest,
                pending_qc.as_ref(),
                proposal,
            )
            .expect("honest PQ DST block must apply cleanly");

        outcome.blocks_produced += 1;
        if applied.qc_verified {
            if applied.dual_policy_qc_verified {
                outcome.dual_policy_qcs_verified += 1;
            } else if applied.active_only_fallback_used {
                outcome.active_only_fallbacks += 1;
            } else if state.active_policy().is_pure_bls() {
                outcome.bls_qcs_verified += 1;
            } else {
                outcome.pure_pq_qcs_verified += 1;
            }
        }
        if applied.new_lib > outcome.max_finalized_block_num {
            outcome.max_finalized_block_num = applied.new_lib;
        }
        if let Ok(lib_ref) = state.core().get_block_reference(applied.new_lib) {
            if let Some(&prev_id) = global_finalized.get(&applied.new_lib)
                && prev_id != lib_ref.block_id
            {
                outcome.safety_violations.push(SafetyViolation {
                    tick: step,
                    block_num: applied.new_lib,
                    first_block_id: prev_id,
                    conflicting_block_id: lib_ref.block_id,
                });
            } else {
                global_finalized.insert(applied.new_lib, lib_ref.block_id);
            }
        }

        // If aborted-cutover stall just finished, supersede stalled gen 2 with healthy gen 3.
        if cfg.abort_cutover_blocks > 0
            && !replacement_staged
            && stall_remaining == 0
            && state
                .pending_policy()
                .is_some_and(|(_, p)| p.generation == 2)
        {
            state
                .supersede_pending_policy(pq_policy_gen3.clone())
                .expect("supersede stalled pending PQ policy");
            replacement_staged = true;
        }

        // Now collect votes on the new head block `next_bn`!
        let head_ref = state.head_ref().clone();
        let active_pol = Arc::clone(state.active_policy());
        let pending_pol = state.pending_policy().map(|(_, p)| Arc::clone(p));
        let mut agg = AggregatingPqQc::new(
            head_ref.finality_digest,
            Arc::clone(&active_pol),
            pending_pol.clone(),
        )
        .expect("valid aggregating PQ QC");

        let is_stalling_pending =
            pending_pol.as_ref().is_some_and(|p| p.generation == 2) && stall_remaining > 0;
        if is_stalling_pending {
            stall_remaining -= 1;
        }

        // Helper closure to vote for a given policy leg.
        let mut cast_policy_votes =
            |pol: &PqFinalizerPolicy, withhold_quorum: bool, agg: &mut AggregatingPqQc| {
                let max_voters = if withhold_quorum {
                    // Withhold `W - T + 1` voters so quorum is strictly unreachable.
                    (cfg.quorum_threshold as usize).saturating_sub(1)
                } else {
                    pol.finalizers.len()
                };

                if pol.is_pure_bls() {
                    for idx in 0..max_voters {
                        let hint = pol.finalizers[idx].key_hint();
                        if idx < cfg.num_byzantine {
                            // Byzantine finalizer submits a forged vote over a conflicting digest!
                            let wrong_digest = Checksum256([0xEEu8; 32]);
                            let forged = pq_sign_vote_bls(&bls_keys[idx], &wrong_digest, true)
                                .expect("forged BLS");
                            let res = agg
                                .ingest_vote(&PqVoteMessage {
                                    block_id: head_ref.block_id,
                                    strong: true,
                                    key_hint: hint,
                                    signature: forged,
                                })
                                .expect("ingest forged");
                            if res == VoteIngestOutcome::InvalidSignature {
                                outcome.equivocations_rejected += 1;
                            }
                            continue;
                        }
                        let sig = pq_sign_vote_bls(&bls_keys[idx], &head_ref.finality_digest, true)
                            .expect("honest BLS vote");
                        let _ = agg
                            .ingest_vote(&PqVoteMessage {
                                block_id: head_ref.block_id,
                                strong: true,
                                key_hint: hint,
                                signature: sig,
                            })
                            .expect("ingest BLS vote");
                    }
                    return;
                }

                let Some(signers) = signers_by_gen.get_mut(&pol.generation) else {
                    return;
                };
                for (idx, signer) in signers.iter_mut().enumerate().take(max_voters) {
                    let hint = signer.key_hint();
                    let key_id = PqFinalizerKeyId::from_bytes(hint);

                    if idx < cfg.num_byzantine {
                        // Byzantine equivocation attempt: sign a wrong branch digest.
                        let wrong_digest = Checksum256([0xDDu8; 32]);
                        let forged = match signer {
                            PqDstSigner::MlDsa(sk) => {
                                pq_sign_vote_mldsa(sk, &wrong_digest, true).ok()
                            }
                            PqDstSigner::MlDsa65(sk) => {
                                pq_sign_vote_mldsa65(sk, &wrong_digest, true).ok()
                            }
                            PqDstSigner::FnDsa512 { sk, seed } => sk
                                .sign_deterministic(wrong_digest.as_bytes(), &[], seed)
                                .ok()
                                .map(|s| PqQcVoteSignature::FnDsa512(s.into_boxed())),
                            PqDstSigner::FnDsa1024 { sk, seed } => sk
                                .sign_deterministic(wrong_digest.as_bytes(), &[], seed)
                                .ok()
                                .map(|s| PqQcVoteSignature::FnDsa1024(s.into_boxed())),
                            PqDstSigner::Lms { .. } => {
                                // Use invalid signature bytes so honest leaf budget isn't wasted.
                                Some(PqQcVoteSignature::LmsHss(vec![0xAAu8; 64]))
                            }
                        };
                        if let Some(sig) = forged {
                            let res = agg
                                .ingest_vote(&PqVoteMessage {
                                    block_id: head_ref.block_id,
                                    strong: true,
                                    key_hint: hint,
                                    signature: sig,
                                })
                                .expect("ingest forged PQ vote");
                            if res == VoteIngestOutcome::InvalidSignature {
                                outcome.equivocations_rejected += 1;
                            }
                        }
                        continue;
                    }

                    let store = safety_stores.entry(key_id).or_insert_with(|| {
                        CrashablePqSafetyStore::with_seed(cfg.seed ^ (idx as u64))
                    });

                    // Inject deterministic SB-04 mid-fsync crashes & cold restarts!
                    if cfg.crash_probability_pct > 0 && rng.chance_pct(cfg.crash_probability_pct) {
                        store.inject_next_crash();
                    }

                    let mut next_info = store
                        .load_pq(&key_id)
                        .ok()
                        .flatten()
                        .map(|r| r.safety)
                        .unwrap_or_default();
                    next_info.last_vote = Some(head_ref.clone());
                    next_info.lock = Some(head_ref.clone());

                    let reserve_res: Result<Option<u64>, SafetyStoreError> = if signer.max_leaves()
                        > 0
                    {
                        store
                            .reserve_pq_leaf_before_vote(&key_id, &next_info, signer.max_leaves())
                            .map(Some)
                    } else {
                        store
                            .persist_pq_before_vote(
                                &key_id,
                                &PqSafetyRecord {
                                    safety: next_info,
                                    leaf_state: PqLeafState::stateless(),
                                },
                            )
                            .map(|()| None)
                    };
                    let reserved_leaf = match reserve_res {
                        Ok(leaf_opt) => leaf_opt,
                        Err(SafetyStoreError::Io(_)) => {
                            outcome.crashes_injected += 1;
                            let restarted = store.durable_restart_clone(rng.next_u64());
                            *store = restarted;
                            if signer.max_leaves() > 0 && cfg.crash_jump_stride > 0 {
                                let _ =
                                    store.apply_crash_jump_stride(&key_id, cfg.crash_jump_stride);
                            }
                            let durable_next = store
                                .load_pq(&key_id)
                                .ok()
                                .flatten()
                                .map_or(0, |r| r.leaf_state.next_leaf_index);
                            signer.reload_after_crash(durable_next);
                            outcome.restarts_completed += 1;
                            continue;
                        }
                        Err(_) => continue,
                    };

                    if let Ok((sig, used_leaf)) =
                        signer.sign_for_vote(&head_ref.finality_digest, true, reserved_leaf)
                    {
                        if let Some(leaf) = used_leaf {
                            let set = used_leaves.entry(key_id).or_default();
                            if !set.insert(leaf) {
                                outcome.leaf_reuse_violations += 1;
                            }
                        }
                        let _ = agg
                            .ingest_vote(&PqVoteMessage {
                                block_id: head_ref.block_id,
                                strong: true,
                                key_hint: hint,
                                signature: sig,
                            })
                            .expect("ingest honest PQ vote");
                    }
                }
            };

        cast_policy_votes(&active_pol, false, &mut agg);
        if let Some(ref p_pol) = pending_pol {
            cast_policy_votes(p_pol, is_stalling_pending, &mut agg);
        }

        // Extract dual QC if ready; otherwise during aborted-cutover stall extract active-only fallback!
        let next_qc =
            if let Some(full_qc) = agg.extract_best_pq_qc(head_ref.block_num).expect("extract") {
                if cfg.probe_malformed_qcs && pending_pol.is_some() {
                    // Probe SB-01 undersized pending bitset -> MUST be rejected!
                    let mut malformed = full_qc.clone();
                    if let Some(ref mut ps) = malformed.pending_policy_sig {
                        ps.strong_votes = Some(antelope_primitives::DynamicBitset::new(1));
                    }
                    if verify_pq_qc(
                        &malformed,
                        &active_pol,
                        pending_pol.as_deref(),
                        &head_ref.finality_digest,
                    )
                    .is_err()
                    {
                        outcome.malformed_qcs_rejected += 1;
                    }
                }
                Some(full_qc)
            } else if is_stalling_pending {
                agg.extract_active_only_pq_qc(head_ref.block_num)
                    .expect("extract active-only fallback")
            } else {
                None
            };

        pending_qc = next_qc;
    }

    outcome.policy_promotions = state.promotions_completed();
    outcome.aborted_cutovers = state.aborted_cutovers();
    outcome.final_active_policy_generation = state.active_policy().generation;
    outcome
}

/// Runs a multi-seed deterministic PQ DST campaign.
#[must_use]
pub fn run_pq_dst_campaign(
    base_seed: u64,
    num_runs: usize,
    make_config: impl Fn(u64) -> PqDstConfig,
) -> Vec<(u64, PqDstOutcome)> {
    let mut results = Vec::with_capacity(num_runs);
    for i in 0..num_runs {
        let seed = base_seed.wrapping_add(i as u64);
        let cfg = make_config(seed);
        results.push((seed, run_pq_dst_simulation(&cfg)));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_21_finalizer_dst_is_deterministic_and_advances_safely() {
        let cfg = DstConfig::default_21(42);
        let run1 = run_dst_simulation(&cfg);
        let run2 = run_dst_simulation(&cfg);
        assert_eq!(run1, run2, "identical DST seed must be bit-identical");
        assert!(run1.safety_violations.is_empty());
        assert!(
            run1.max_finalized_block_num > 10,
            "expected finality progress, got LIB={}",
            run1.max_finalized_block_num
        );
        assert!(run1.strong_qcs_formed > 10);
    }

    #[test]
    fn partition_heal_crash_recovery_and_policy_rotation_maintain_zero_violations() {
        let part = run_dst_simulation(&DstConfig::partition_and_heal(101));
        assert!(part.safety_violations.is_empty());
        assert!(
            part.max_finalized_block_num > 20,
            "partition_and_heal(101) outcome: {part:?}"
        );
        assert!(part.forks_created > 0);

        let crash = run_dst_simulation(&DstConfig::crash_recovery(202));
        assert!(crash.safety_violations.is_empty());
        assert!(crash.crashes_injected > 0);
        assert_eq!(crash.crashes_injected, crash.restarts_completed);
        assert!(crash.max_finalized_block_num > 10);

        let rot = run_dst_simulation(&DstConfig::policy_rotation(303));
        assert!(rot.safety_violations.is_empty());
        assert!(
            rot.policy_transitions_completed >= 1,
            "expected generation 1 -> 2 rotation to complete, got {}",
            rot.policy_transitions_completed
        );
        assert!(rot.max_finalized_block_num > 20);

        let stall = run_dst_simulation(&DstConfig::long_stall(404, 150));
        assert!(stall.safety_violations.is_empty());
        assert!(
            stall.max_finalized_block_num > 100,
            "expected recovery after 150-tick stall, got LIB={}",
            stall.max_finalized_block_num
        );
    }

    #[test]
    fn byzantine_bft_boundaries_safe_up_to_8_and_oracle_catches_9() {
        for f in [0usize, 3, 6, 7, 8] {
            let out = run_dst_simulation(&DstConfig::byzantine(500 + f as u64, f));
            assert!(
                out.safety_violations.is_empty(),
                "unexpected safety violation at f={f}: {:?}",
                out.safety_violations
            );
        }

        // At f = 9 (`2*T - W = 9` for W=21, T=15), 9 Byzantine equivocators + 6-vs-6 honest split
        // MUST break safety and our oracle MUST catch the conflicting finalized blocks!
        let mut cfg9 = DstConfig::byzantine(999, 9);
        cfg9.drop_probability_pct = 0;
        cfg9.crash_probability_pct = 0;
        let out9 = run_dst_simulation(&cfg9);
        assert!(
            !out9.safety_violations.is_empty(),
            "oracle must detect conflicting finalizations at f=9 (W=21, T=15), got: {out9:?}"
        );
    }

    #[test]
    fn real_bls12_381_crypto_dst_run_verifies_every_qc_end_to_end() {
        let mut cfg = DstConfig::policy_rotation(777);
        cfg.num_finalizers = 7;
        cfg.quorum_threshold = 5;
        cfg.ticks = 35;
        cfg.partition_window = Some((12, 18));
        cfg.partition_split_index = Some(3);
        cfg.policy_rotation_tick = Some(8);
        cfg.verify_real_bls_crypto = true;
        let out = run_dst_simulation(&cfg);
        assert!(out.safety_violations.is_empty());
        assert!(out.strong_qcs_formed > 0);
        assert!(out.max_finalized_block_num > 5);
    }

    #[test]
    #[ignore = "run in --release for full 10,000-seed Savanna BFT DST safety campaign"]
    fn dst_campaign_10000_runs_zero_safety_violations() {
        let summary = run_dst_campaign(1, 10_000, |seed| match seed % 6 {
            0 => DstConfig::default_21(seed),
            1 => DstConfig::partition_and_heal(seed),
            2 => DstConfig::byzantine(seed, 6),
            3 => DstConfig::byzantine(seed, 7),
            4 => DstConfig::crash_recovery(seed),
            _ => DstConfig::policy_rotation(seed),
        });
        assert_eq!(summary.total_runs, 10_000);
        assert!(
            summary.safety_violations.is_empty(),
            "detected {} safety violations across 10,000 runs: {:?}",
            summary.safety_violations.len(),
            &summary.safety_violations[..summary.safety_violations.len().min(5)]
        );
        assert!(summary.runs_with_progress > 9_000);
        assert!(summary.total_crashes > 0);
        assert!(summary.total_policy_transitions > 0);
    }
}

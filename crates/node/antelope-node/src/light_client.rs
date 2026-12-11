//! Phase 1 Savanna P2P (and auxiliary HTTP RPC) fork-aware light-client verification driver.
//!
//! Bootstraps [`SavannaBlockHeaderState`] from a Spring v8 portable snapshot, verifies
//! `chain_id` against [`ChainSpec`] (and snapshot `global_property_object` when reachable),
//! tracks all competing reversible branches above LIB via [`ForkAwareLightClient`] using
//! Spring's Savanna `by_best_branch` fork-choice rule (`fork_database.cpp:68-75`), and
//! cryptographically verifies every block header, `transaction_mroot`, producer ECDSA
//! signature, `finality_extension`, dual-policy BLS12-381 quorum certificate, policy
//! transition, and two-chain LIB advancement via `antelope-finality`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use antelope_finality::{SavannaBlockHeaderState, decode_safety_file};
use antelope_primitives::{BlockHeader, ChainSpec, Checksum256};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::bootstrap::{
    LoadedBootstrap, SnapshotBootstrapOptions, load_snapshot_bootstrap_from_url_with_options,
    load_snapshot_bootstrap_with_options,
};
use crate::p2p::{DEFAULT_SYNC_BATCH_SIZE, NetMessage, P2pClient, P2pError, SignedBlock};
use crate::rpc::{DEFAULT_MAX_RPC_RESPONSE_BYTES, RpcBlockClient};

/// Hard default ceiling on reversible branch states retained in memory across competing forks.
pub const MAX_REVERSIBLE_BRANCH_STATES: usize = 4_096;

/// Typed safety errors returned by [`ForkAwareLightClient`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LightClientError {
    /// Retained reversible branch states reached `max` under a stalled LIB and no
    /// non-ancestor branch could be evicted without violating head ancestry.
    #[error(
        "reversible branch limit exceeded: {current} retained states (max {max}) with stalled LIB #{lib_block_num} and no evictable non-ancestor branches"
    )]
    ReversibleBranchLimitExceeded {
        /// Current retained reversible branch state count before rejecting the block.
        current: usize,
        /// Configured hard reversible branch ceiling.
        max: usize,
        /// Current stalled Last Irreversible Block height.
        lib_block_num: u32,
    },
}

/// Maximum consecutive invalid blocks tolerated from a P2P peer before aborting the session.
const MAX_CONSECUTIVE_PEER_ERRORS: u64 = 64;

/// Runtime configuration for a Phase 1 Savanna light-client verification run.
#[derive(Debug, Clone)]
pub struct LightClientConfig {
    /// Loaded chain specification (timing + network identity).
    pub spec: ChainSpec,
    /// Target `chain_id` (must match `spec.network.chain_id` unless `allow_chain_id_override` is set).
    pub chain_id: Checksum256,
    /// Optional local Spring v8 snapshot path.
    pub snapshot_path: Option<PathBuf>,
    /// Optional public HTTPS Spring v8 snapshot URL (streams only leading 512 KiB unless pinned).
    pub snapshot_url: Option<String>,
    /// Primary P2P peer endpoint (`HOST:PORT`).
    pub peer: Option<String>,
    /// Auxiliary public HTTP/HTTPS RPC endpoint (`https://...`).
    pub rpc_url: Option<String>,
    /// Maximum number of verified blocks to process before stopping (`None` = follow forever).
    pub max_blocks: Option<u64>,
    /// Optional `SB-04` durable atomic-`fsync` `safety.dat` path (must exist and be readable).
    pub safety_file: Option<PathBuf>,
    /// Optional path to emit a JSON verification summary report.
    pub json_report: Option<PathBuf>,
    /// Per-request / per-frame socket timeout.
    pub timeout: Duration,
    /// Strict `SB-06` upper bound on incoming P2P frame bytes.
    pub max_frame_bytes: usize,
    /// Maximum blocks requested per `sync_request_message` batch.
    pub sync_batch_size: u32,
}

/// Hardening & transport options for [`run_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LightClientRunOptions {
    /// Allow plain `http://` in `--snapshot-url` (default: `false`; `https://` required).
    pub allow_insecure_http: bool,
    /// Optional expected SHA-256 digest pinning the bootstrap snapshot bytes.
    pub snapshot_sha256: Option<Checksum256>,
    /// Allow `cfg.chain_id` to differ from `cfg.spec.network.chain_id` (default: `false`).
    pub allow_chain_id_override: bool,
    /// Optional explicit byte cap for HTTP RPC responses (default: `16 MiB`).
    pub max_rpc_response_bytes: Option<usize>,
}

/// Machine-readable verification metrics emitted at the end of a light-client run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightClientReport {
    /// Chain name from `--chain-spec`.
    pub network: String,
    /// Hex-encoded 32-byte chain ID.
    pub chain_id: String,
    /// Transport used (`"p2p"` or `"rpc"`).
    pub transport: String,
    /// Public endpoint connected to (`host:port` or `https://...`).
    pub endpoint: String,
    /// Peer agent / server version string reported on handshake or `get_info`.
    pub peer_agent: String,
    /// Peer P2P protocol version (`0` for HTTP RPC).
    pub peer_protocol_version: u16,
    /// Peer reported head block number at connect time.
    pub peer_head_block_num: u32,
    /// Peer reported LIB at connect time.
    pub peer_lib_num: u32,
    /// Snapshot bootstrap block height.
    pub snapshot_block_num: u32,
    /// Snapshot bootstrap block ID (hex).
    pub snapshot_block_id: String,
    /// Initial LIB at snapshot height.
    pub start_lib: u32,
    /// First block verified after snapshot height.
    pub first_verified_block: u32,
    /// Current best-head block number at end of run.
    pub last_verified_block: u32,
    /// Block ID of `last_verified_block` (hex).
    pub last_verified_block_id: String,
    /// Final LIB reached on the best head at the end of the run.
    pub end_lib: u32,
    /// Total valid blocks cryptographically verified (across main and competing branches).
    pub blocks_verified: u64,
    /// Total BLS12-381 Quorum Certificates verified.
    pub qcs_verified: u64,
    /// Total strong BLS12-381 QCs verified.
    pub strong_qcs: u64,
    /// Total weak BLS12-381 QCs verified.
    pub weak_qcs: u64,
    /// Total times the best head's LIB strictly advanced.
    pub lib_advances: u64,
    /// Number of active finalizer policy generation transitions observed.
    pub finalizer_policy_transitions: u64,
    /// Number of active proposer schedule version transitions observed.
    pub proposer_policy_transitions: u64,
    /// Total transaction receipts counted across verified blocks (retained field name for schema compatibility).
    pub transactions_skipped: u64,
    /// Total transaction receipts whose `transaction_mroot` commitment was cryptographically verified.
    #[serde(default)]
    pub transactions_verified: u64,
    /// Number of competing-fork head reorganizations cleanly performed above LIB.
    #[serde(default)]
    pub fork_switches: u64,
    /// Elapsed wall-clock time for block sync + verification (seconds).
    pub elapsed_secs: f64,
    /// Sustained verified blocks per second (`blocks_verified / elapsed_secs`).
    pub blocks_per_sec: f64,
    /// Whether an existing, readable `SB-04` `FileSafetyStore` was opened and validated cleanly.
    pub safety_file_verified: bool,
    /// Total invalid/rejected blocks or peer verification errors encountered.
    pub errors: u64,
}

/// Outcome of applying one [`SignedBlock`] to [`ForkAwareLightClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockApplyOutcome {
    /// Block with identical `block_id` was already verified or finalized.
    Duplicate {
        /// Block height.
        block_num: u32,
        /// Canonical block ID.
        block_id: Checksum256,
    },
    /// Block extended the current best head directly.
    ExtendedHead {
        /// New head block height.
        block_num: u32,
        /// New head block ID.
        block_id: Checksum256,
        /// Updated last irreversible block number.
        new_lib: u32,
        /// Whether this block carried a verified BLS12-381 QC.
        qc_verified: bool,
    },
    /// Block on a competing reversible fork overtook the previous best head.
    SwitchedFork {
        /// Former best head block height.
        previous_head_num: u32,
        /// Former best head block ID.
        previous_head_id: Checksum256,
        /// New best head block height.
        new_head_num: u32,
        /// New best head block ID.
        new_head_id: Checksum256,
        /// Updated last irreversible block number on the winning branch.
        new_lib: u32,
        /// Whether this block carried a verified BLS12-381 QC.
        qc_verified: bool,
    },
    /// Block was cryptographically verified and retained on a competing reversible branch
    /// without overtaking the current best head yet.
    AddedForkBranch {
        /// Newly added fork block height.
        block_num: u32,
        /// Newly added fork block ID.
        block_id: Checksum256,
        /// Current best head height (unchanged).
        best_head_num: u32,
        /// Current best head block ID (unchanged).
        best_head_id: Checksum256,
        /// Whether this block carried a verified BLS12-381 QC.
        qc_verified: bool,
    },
}

/// Exact Spring Savanna `by_best_branch` fork-choice ordering key
/// (`libraries/chain/fork_database.cpp:68-75`):
/// `(latest_qc_block_timestamp, block_timestamp, block_id)`.
type ForkChoiceKey = (u32, u32, [u8; 32]);

fn fork_choice_key(state: &SavannaBlockHeaderState) -> ForkChoiceKey {
    (
        state.core().latest_qc_block_timestamp().as_u32(),
        state.header().timestamp.as_u32(),
        *state.block_id().as_bytes(),
    )
}

/// Fork-aware Savanna light-client verification state machine.
///
/// Retains all cryptographically verified reversible branch states above LIB keyed by
/// canonical `block_id`, switches head cleanly whenever a competing branch advances per
/// Spring's `by_best_branch` rule, prunes locked-out/pre-LIB branches when LIB advances,
/// verifies `SignedBlock::compute_transaction_mroot()` and `chain_id`, and counts every
/// rejected/invalid block honestly in [`Self::errors`].
#[derive(Debug, Clone)]
pub struct ForkAwareLightClient {
    spec: ChainSpec,
    chain_id: Checksum256,
    branches: BTreeMap<Checksum256, SavannaBlockHeaderState>,
    max_reversible_branches: usize,
    head_id: Checksum256,
    best_lib: u32,
    first_verified_block: u32,
    blocks_verified: u64,
    qcs_verified: u64,
    strong_qcs: u64,
    weak_qcs: u64,
    lib_advances: u64,
    finalizer_policy_transitions: u64,
    proposer_policy_transitions: u64,
    transactions_skipped: u64,
    transactions_verified: u64,
    fork_switches: u64,
    errors: u64,
}

impl ForkAwareLightClient {
    /// Creates a new [`ForkAwareLightClient`] verifying that `chain_id == spec.network.chain_id`.
    pub fn new(
        initial_state: SavannaBlockHeaderState,
        chain_id: Checksum256,
        spec: ChainSpec,
    ) -> Result<Self> {
        if chain_id != spec.network.chain_id {
            bail!(
                "chain_id mismatch against ChainSpec '{}': expected {}, got {}",
                spec.network.name,
                spec.network.chain_id,
                chain_id
            );
        }
        Ok(Self::new_unchecked_chain_id(initial_state, chain_id, spec))
    }

    /// Creates a new [`ForkAwareLightClient`] with an explicit `--chain-id` override
    /// (for reusing a timing-compatible `ChainSpec` on a testnet).
    #[must_use]
    pub fn new_with_chain_id_override(
        initial_state: SavannaBlockHeaderState,
        chain_id: Checksum256,
        spec: ChainSpec,
    ) -> Self {
        Self::new_unchecked_chain_id(initial_state, chain_id, spec)
    }

    fn new_unchecked_chain_id(
        initial_state: SavannaBlockHeaderState,
        chain_id: Checksum256,
        spec: ChainSpec,
    ) -> Self {
        let head_id = initial_state.block_id();
        let best_lib = initial_state.last_final_block_num();
        let mut branches = BTreeMap::new();
        branches.insert(head_id, initial_state);
        Self {
            spec,
            chain_id,
            branches,
            max_reversible_branches: MAX_REVERSIBLE_BRANCH_STATES,
            head_id,
            best_lib,
            first_verified_block: 0,
            blocks_verified: 0,
            qcs_verified: 0,
            strong_qcs: 0,
            weak_qcs: 0,
            lib_advances: 0,
            finalizer_policy_transitions: 0,
            proposer_policy_transitions: 0,
            transactions_skipped: 0,
            transactions_verified: 0,
            fork_switches: 0,
            errors: 0,
        }
    }

    /// Returns the configured [`ChainSpec`].
    #[must_use]
    pub const fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    /// Returns the configured `chain_id`.
    #[must_use]
    pub const fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    /// Returns the current best-head [`SavannaBlockHeaderState`].
    #[must_use]
    pub fn head_state(&self) -> &SavannaBlockHeaderState {
        self.branches
            .get(&self.head_id)
            .expect("best head always present in branch map")
    }

    /// Returns the current best-head block number.
    #[must_use]
    pub fn head_block_num(&self) -> u32 {
        self.head_state().block_num()
    }

    /// Returns the current best-head block ID.
    #[must_use]
    pub const fn head_block_id(&self) -> Checksum256 {
        self.head_id
    }

    /// Returns the current last irreversible block number on the best head.
    #[must_use]
    pub fn last_final_block_num(&self) -> u32 {
        self.head_state().last_final_block_num()
    }

    /// Returns `true` if `block_id` is currently stored in the reversible branch tree.
    #[must_use]
    pub fn contains_block(&self, block_id: &Checksum256) -> bool {
        self.branches.contains_key(block_id)
    }

    /// Looks up a retained verified branch state by canonical `block_id`.
    #[must_use]
    pub fn get_branch_state(&self, block_id: &Checksum256) -> Option<&SavannaBlockHeaderState> {
        self.branches.get(block_id)
    }

    /// Returns the hard maximum number of reversible branch states retained in memory.
    #[must_use]
    pub const fn max_reversible_branches(&self) -> usize {
        self.max_reversible_branches
    }

    /// Overrides the hard reversible branch state cap (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_reversible_branches(mut self, max: usize) -> Self {
        self.max_reversible_branches = max.max(1);
        self
    }

    /// Returns the number of reversible block states currently tracked across all branches.
    #[must_use]
    pub fn branch_count(&self) -> usize {
        self.branches.len()
    }

    /// Returns the total count of rejected/invalid blocks and verification errors.
    #[must_use]
    pub const fn errors(&self) -> u64 {
        self.errors
    }

    /// Returns the total count of valid blocks cryptographically verified.
    #[must_use]
    pub const fn blocks_verified(&self) -> u64 {
        self.blocks_verified
    }

    /// Returns the number of competing-fork head switches performed.
    #[must_use]
    pub const fn fork_switches(&self) -> u64 {
        self.fork_switches
    }

    /// Records a peer-level or transport-level verification error.
    pub fn record_peer_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
    }

    /// Convenience wrapper accepting a canonical [`antelope_primitives::SignedBlock`].
    pub fn apply_primitives_block(
        &mut self,
        block: &antelope_primitives::SignedBlock,
    ) -> Result<BlockApplyOutcome> {
        let p2p_block = SignedBlock::from_primitives(block.clone());
        self.apply_block(&p2p_block)
    }

    /// Verifies and applies one [`SignedBlock`] against its parent in the reversible branch
    /// tree (handling main-chain extensions, competing forks at any height above LIB, and
    /// clean fork switches).
    ///
    /// Any invalid block (bad `transaction_mroot`, bad producer signature, invalid QC,
    /// unlinkable parent, or pre-LIB conflict) increments [`Self::errors`] and returns `Err`
    /// without mutating verified chain state.
    pub fn apply_block(&mut self, block: &SignedBlock) -> Result<BlockApplyOutcome> {
        let block_id = match block.block_id() {
            Ok(id) => id,
            Err(e) => {
                self.errors = self.errors.saturating_add(1);
                return Err(e).context("failed to compute signed_block block_id");
            }
        };
        let bnum = block.block_num();
        let prev_id = block.header.header.previous;

        // 1. Exact duplicate `block_id` (NEVER conflates competing blocks at the same height!).
        if self.branches.contains_key(&block_id) {
            return Ok(BlockApplyOutcome::Duplicate {
                block_num: bnum,
                block_id,
            });
        }

        // 2. Reject any competing block at or below finalized LIB.
        let current_lib = self.last_final_block_num();
        if bnum <= current_lib {
            if self
                .head_state()
                .core()
                .get_block_reference(bnum)
                .is_ok_and(|r| r.block_id == block_id)
            {
                return Ok(BlockApplyOutcome::Duplicate {
                    block_num: bnum,
                    block_id,
                });
            }
            self.errors = self.errors.saturating_add(1);
            bail!("block #{bnum} ({block_id}) conflicts with finalized LIB #{current_lib}");
        }

        // 3. Verify `transaction_mroot` against decoded transaction receipts whenever present.
        match block.compute_transaction_mroot() {
            Ok(Some(computed_mroot)) => {
                if computed_mroot != block.header.header.transaction_mroot {
                    self.errors = self.errors.saturating_add(1);
                    bail!(
                        "transaction_mroot mismatch at block #{bnum} ({block_id}): header={} computed={computed_mroot}",
                        block.header.header.transaction_mroot
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.errors = self.errors.saturating_add(1);
                return Err(e).with_context(|| {
                    format!("failed to compute transaction_mroot at block #{bnum} ({block_id})")
                });
            }
        }

        // 4. Resolve parent state from ANY retained branch above LIB.
        let Some(parent_state) = self.branches.get(&prev_id).cloned() else {
            self.errors = self.errors.saturating_add(1);
            bail!(
                "unlinkable block #{bnum} ({block_id}): unknown parent {prev_id} (best_head=#{} lib=#{current_lib})",
                self.head_block_num()
            );
        };

        let prev_fin_gen = parent_state.active_finalizer_policy().generation;
        let prev_prop_ver = parent_state
            .active_proposer_policy()
            .proposer_schedule
            .version;

        // 5. Full Savanna cryptographic & consensus verification via antelope-finality.
        let applied = match parent_state.apply_block_header(
            &block.header,
            &block.block_extensions,
            &self.spec.timing,
        ) {
            Ok(a) => a,
            Err(e) => {
                self.errors = self.errors.saturating_add(1);
                return Err(e).with_context(|| {
                    format!(
                        "Savanna verification failed at block #{bnum} (producer={})",
                        block.header.header.producer
                    )
                });
            }
        };

        // 6. Verify hard reversible memory bound BEFORE committing branch state or metrics
        //    so a prolonged LIB stall cannot cause unbounded map growth.
        let new_state = applied.state;
        let new_id = applied.block_id;
        let new_num = applied.block_num;
        let new_lib = new_state.last_final_block_num();

        let old_head_id = self.head_id;
        let old_head_num = self.head_block_num();
        let old_key = fork_choice_key(self.head_state());
        let new_key = fork_choice_key(&new_state);
        let will_switch_head = new_key > old_key;

        if !self.can_fit_incoming_branch(new_id, prev_id, &new_state, will_switch_head, new_lib) {
            self.errors = self.errors.saturating_add(1);
            return Err(anyhow::Error::new(
                LightClientError::ReversibleBranchLimitExceeded {
                    current: self.branches.len(),
                    max: self.max_reversible_branches,
                    lib_block_num: current_lib,
                },
            ));
        }

        // 7. Commit verified branch state and update metrics.
        if self.blocks_verified == 0 {
            self.first_verified_block = new_num;
        }
        self.blocks_verified = self.blocks_verified.saturating_add(1);
        self.transactions_skipped = self
            .transactions_skipped
            .saturating_add(u64::from(block.transaction_count));
        if block.transactions.is_some() {
            self.transactions_verified = self
                .transactions_verified
                .saturating_add(u64::from(block.transaction_count));
        }

        if applied.qc_verified {
            self.qcs_verified = self.qcs_verified.saturating_add(1);
            if let Some(claim) = applied.verified_qc_claim {
                if claim.is_strong {
                    self.strong_qcs = self.strong_qcs.saturating_add(1);
                } else {
                    self.weak_qcs = self.weak_qcs.saturating_add(1);
                }
            }
        }
        if new_state.active_finalizer_policy().generation != prev_fin_gen {
            self.finalizer_policy_transitions = self.finalizer_policy_transitions.saturating_add(1);
        }
        if new_state.active_proposer_policy().proposer_schedule.version != prev_prop_ver {
            self.proposer_policy_transitions = self.proposer_policy_transitions.saturating_add(1);
        }

        self.branches.insert(new_id, new_state);

        let outcome = if will_switch_head {
            self.head_id = new_id;
            if new_lib > self.best_lib {
                self.best_lib = new_lib;
                self.lib_advances = self.lib_advances.saturating_add(1);
            }
            self.prune_below_lib();
            self.enforce_branch_capacity();

            if prev_id == old_head_id {
                BlockApplyOutcome::ExtendedHead {
                    block_num: new_num,
                    block_id: new_id,
                    new_lib,
                    qc_verified: applied.qc_verified,
                }
            } else {
                self.fork_switches = self.fork_switches.saturating_add(1);
                BlockApplyOutcome::SwitchedFork {
                    previous_head_num: old_head_num,
                    previous_head_id: old_head_id,
                    new_head_num: new_num,
                    new_head_id: new_id,
                    new_lib,
                    qc_verified: applied.qc_verified,
                }
            }
        } else {
            self.enforce_branch_capacity();
            BlockApplyOutcome::AddedForkBranch {
                block_num: new_num,
                block_id: new_id,
                best_head_num: old_head_num,
                best_head_id: old_head_id,
                qc_verified: applied.qc_verified,
            }
        };

        Ok(outcome)
    }

    fn can_fit_incoming_branch(
        &self,
        new_id: Checksum256,
        prev_id: Checksum256,
        new_state: &SavannaBlockHeaderState,
        will_switch_head: bool,
        new_lib: u32,
    ) -> bool {
        let max_cap = self.max_reversible_branches;
        if self.branches.len() < max_cap {
            return true;
        }

        // Compute which existing branches would survive LIB pruning if the new block advances LIB.
        let lib_prune = will_switch_head && new_lib > self.best_lib;
        let lib_id = if lib_prune {
            new_state
                .core()
                .get_block_reference(new_lib)
                .ok()
                .map(|r| r.block_id)
        } else {
            None
        };
        let survives_lib = |id: &Checksum256, st: &SavannaBlockHeaderState| -> bool {
            if !lib_prune {
                return true;
            }
            let bn = st.block_num();
            if bn < new_lib {
                return false;
            }
            if bn == new_lib {
                return lib_id.is_none_or(|expected| *id == expected);
            }
            match lib_id {
                Some(expected) => st
                    .core()
                    .get_block_reference(new_lib)
                    .map(|r| r.block_id == expected)
                    .unwrap_or(true),
                None => true,
            }
        };

        let surviving_existing = self
            .branches
            .iter()
            .filter(|(id, st)| survives_lib(id, st))
            .count();
        let projected_len = surviving_existing.saturating_add(1);
        if projected_len <= max_cap {
            return true;
        }

        // Count protected ancestors of the winning head among surviving entries.
        let mut protected = HashSet::new();
        let mut cur = if will_switch_head {
            protected.insert(new_id);
            prev_id
        } else {
            self.head_id
        };
        while let Some(st) = self.branches.get(&cur) {
            if !survives_lib(&cur, st) || !protected.insert(cur) {
                break;
            }
            cur = st.header().previous;
        }

        // Every surviving existing entry outside `protected` can be evicted.
        // Note: if `!will_switch_head`, `new_id` itself is non-ancestor and would immediately
        // be evicted if all existing slots are already occupied by protected head ancestors,
        // so we require evicting at least `excess` existing entries to store `new_id` cleanly.
        let evictable_existing = self
            .branches
            .iter()
            .filter(|(id, st)| survives_lib(id, st) && !protected.contains(*id))
            .count();
        let excess = projected_len - max_cap;
        evictable_existing >= excess
    }

    fn prune_below_lib(&mut self) {
        let lib = self.last_final_block_num();
        let lib_id = self
            .head_state()
            .core()
            .get_block_reference(lib)
            .ok()
            .map(|r| r.block_id);
        let head_id = self.head_id;

        self.branches.retain(|id, st| {
            if *id == head_id {
                return true;
            }
            let bn = st.block_num();
            if bn < lib {
                return false;
            }
            if bn == lib {
                return lib_id.is_none_or(|expected| *id == expected);
            }
            match lib_id {
                Some(expected) => st
                    .core()
                    .get_block_reference(lib)
                    .map(|r| r.block_id == expected)
                    .unwrap_or(true),
                None => true,
            }
        });
    }

    fn enforce_branch_capacity(&mut self) {
        if self.branches.len() <= self.max_reversible_branches {
            return;
        }
        // Always protect the active best head and its retained ancestor chain.
        let mut protected = HashSet::new();
        let mut cur = self.head_id;
        while let Some(st) = self.branches.get(&cur) {
            if !protected.insert(cur) {
                break;
            }
            cur = st.header().previous;
        }

        let excess = self.branches.len() - self.max_reversible_branches;
        let mut candidates: Vec<(ForkChoiceKey, Checksum256)> = self
            .branches
            .iter()
            .filter(|(id, _)| !protected.contains(*id))
            .map(|(id, st)| (fork_choice_key(st), *id))
            .collect();
        candidates.sort_by_key(|(key, _)| *key);

        for (_, id) in candidates.into_iter().take(excess) {
            self.branches.remove(&id);
        }
    }
}

/// Verifies that an `SB-04` `safety.dat` file **exists**, is a regular readable file, and
/// passes full magic/version/IEEE CRC-32 validation via [`decode_safety_file`].
///
/// Fails honestly when the file is missing, is a directory, cannot be read, or fails CRC/format checks.
pub fn verify_existing_safety_file(path: &Path) -> Result<usize> {
    let meta = fs::metadata(path).with_context(|| {
        format!(
            "SB-04 safety store file does not exist or cannot be stat'd at {}",
            path.display()
        )
    })?;
    if !meta.is_file() {
        bail!(
            "SB-04 safety store path {} is not a regular file",
            path.display()
        );
    }
    let bytes = fs::read(path).with_context(|| {
        format!(
            "SB-04 safety store file is not readable at {}",
            path.display()
        )
    })?;
    let records = decode_safety_file(&bytes).with_context(|| {
        format!(
            "failed to validate SB-04 safety store at {}",
            path.display()
        )
    })?;
    Ok(records.len())
}

/// Returns the block ID of `state.last_final_block_num()` for P2P handshake advertisements.
fn current_lib_block_id(state: &SavannaBlockHeaderState) -> Checksum256 {
    let lib = state.last_final_block_num();
    state
        .core()
        .get_block_reference(lib)
        .map_or_else(|_| state.block_id(), |r| r.block_id)
}

/// Runs the Phase 1 Savanna light client end-to-end with hardened defaults
/// (HTTPS-only snapshot URLs, strict `chain_id == spec.network.chain_id`, `16 MiB` RPC cap,
/// honest `safety_file_verified`, fork-aware branch tracking, and real `errors` count).
pub async fn run(cfg: LightClientConfig) -> Result<LightClientReport> {
    run_with_options(cfg, LightClientRunOptions::default()).await
}

/// Runs the Phase 1 Savanna light client end-to-end with explicit [`LightClientRunOptions`].
pub async fn run_with_options(
    cfg: LightClientConfig,
    opts: LightClientRunOptions,
) -> Result<LightClientReport> {
    if cfg.peer.is_none() && cfg.rpc_url.is_none() {
        bail!("must supply --peer <HOST:PORT> or --rpc-url <URL>");
    }

    if !opts.allow_chain_id_override && cfg.chain_id != cfg.spec.network.chain_id {
        bail!(
            "chain_id mismatch against ChainSpec '{}': spec has {}, config has {}",
            cfg.spec.network.name,
            cfg.spec.network.chain_id,
            cfg.chain_id
        );
    }

    // 1. Validate optional SB-04 atomic-fsync safety store before network sync.
    // Never report `safety_file_verified = true` for a missing or unreadable file!
    let safety_file_verified = if let Some(safety_path) = &cfg.safety_file {
        let records = verify_existing_safety_file(safety_path)?;
        tracing::info!(
            path = %safety_path.display(),
            records,
            "validated SB-04 FileSafetyStore"
        );
        true
    } else {
        false
    };

    // 2. Bootstrap SavannaBlockHeaderState from local snapshot or remote URL with
    //    HTTPS enforcement, optional SHA-256 pinning, and chain_id verification.
    let bootstrap_opts = SnapshotBootstrapOptions {
        allow_insecure_http: opts.allow_insecure_http,
        expected_sha256: opts.snapshot_sha256,
        expected_chain_id: Some(cfg.chain_id),
    };
    let loaded: LoadedBootstrap = match (&cfg.snapshot_path, &cfg.snapshot_url) {
        (Some(path), _) => load_snapshot_bootstrap_with_options(path, &bootstrap_opts)
            .with_context(|| format!("failed to bootstrap from {}", path.display()))?,
        (None, Some(url)) => {
            load_snapshot_bootstrap_from_url_with_options(url, cfg.timeout, &bootstrap_opts)
                .await
                .with_context(|| format!("failed to bootstrap from URL {url}"))?
        }
        (None, None) => bail!("must supply --snapshot <PATH> or --snapshot-url <URL>"),
    };

    let snapshot_block_num = loaded.state.block_num();
    let snapshot_block_id = loaded.state.block_id();
    let start_lib = loaded.state.last_final_block_num();

    let mut tracker = if opts.allow_chain_id_override {
        ForkAwareLightClient::new_with_chain_id_override(
            loaded.state,
            cfg.chain_id,
            cfg.spec.clone(),
        )
    } else {
        ForkAwareLightClient::new(loaded.state, cfg.chain_id, cfg.spec.clone())?
    };

    println!(
        "antelope-node light-client: network={} chain_id={} snapshot_v{} block={} lib={} finalizers={} (gen={}, threshold={}) proposers={} (ver={})",
        cfg.spec.network.name,
        cfg.chain_id,
        loaded.snapshot_version.as_u32(),
        snapshot_block_num,
        start_lib,
        tracker
            .head_state()
            .active_finalizer_policy()
            .finalizers
            .len(),
        tracker.head_state().active_finalizer_policy().generation,
        tracker.head_state().active_finalizer_policy().threshold,
        tracker
            .head_state()
            .active_proposer_policy()
            .proposer_schedule
            .producers
            .len(),
        tracker
            .head_state()
            .active_proposer_policy()
            .proposer_schedule
            .version,
    );

    let started = Instant::now();

    let (transport, endpoint, peer_agent, peer_protocol_version, peer_head, peer_lib) =
        if let Some(peer_addr) = &cfg.peer {
            run_p2p_loop(&cfg, peer_addr, &mut tracker).await?
        } else if let Some(rpc_url) = &cfg.rpc_url {
            let max_rpc_bytes = opts
                .max_rpc_response_bytes
                .unwrap_or(DEFAULT_MAX_RPC_RESPONSE_BYTES);
            run_rpc_loop(&cfg, rpc_url, max_rpc_bytes, &mut tracker).await?
        } else {
            unreachable!()
        };

    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
    let blocks_per_sec = (tracker.blocks_verified as f64) / elapsed_secs;

    let report = LightClientReport {
        network: cfg.spec.network.name.clone(),
        chain_id: cfg.chain_id.to_string(),
        transport,
        endpoint,
        peer_agent,
        peer_protocol_version,
        peer_head_block_num: peer_head,
        peer_lib_num: peer_lib,
        snapshot_block_num,
        snapshot_block_id: snapshot_block_id.to_string(),
        start_lib,
        first_verified_block: tracker.first_verified_block,
        last_verified_block: tracker.head_block_num(),
        last_verified_block_id: tracker.head_block_id().to_string(),
        end_lib: tracker.last_final_block_num(),
        blocks_verified: tracker.blocks_verified,
        qcs_verified: tracker.qcs_verified,
        strong_qcs: tracker.strong_qcs,
        weak_qcs: tracker.weak_qcs,
        lib_advances: tracker.lib_advances,
        finalizer_policy_transitions: tracker.finalizer_policy_transitions,
        proposer_policy_transitions: tracker.proposer_policy_transitions,
        transactions_skipped: tracker.transactions_skipped,
        transactions_verified: tracker.transactions_verified,
        fork_switches: tracker.fork_switches,
        elapsed_secs,
        blocks_per_sec,
        safety_file_verified,
        errors: tracker.errors,
    };

    println!(
        "antelope-node light-client SUMMARY: network={} transport={} blocks={} ({}..={}) qcs={} (strong={}, weak={}) lib={}->{} (+{} advances) forks={} tx_verified={} errors={} rate={:.1} blk/s ({:.2}s)",
        report.network,
        report.transport,
        report.blocks_verified,
        report.first_verified_block,
        report.last_verified_block,
        report.qcs_verified,
        report.strong_qcs,
        report.weak_qcs,
        report.start_lib,
        report.end_lib,
        report.lib_advances,
        report.fork_switches,
        report.transactions_verified,
        report.errors,
        report.blocks_per_sec,
        report.elapsed_secs,
    );

    if let Some(report_path) = &cfg.json_report {
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(report_path, json)
            .with_context(|| format!("failed to write JSON report to {}", report_path.display()))?;
    }

    Ok(report)
}

async fn run_p2p_loop(
    cfg: &LightClientConfig,
    peer_addr: &str,
    tracker: &mut ForkAwareLightClient,
) -> Result<(String, String, String, u16, u32, u32)> {
    let mut client = P2pClient::connect(peer_addr, cfg.chain_id, cfg.timeout, cfg.max_frame_bytes)
        .await
        .with_context(|| format!("failed to connect P2P peer {peer_addr}"))?;

    let peer_hs = client
        .handshake(
            cfg.chain_id,
            tracker.last_final_block_num(),
            current_lib_block_id(tracker.head_state()),
            tracker.head_block_num(),
            tracker.head_block_id(),
            cfg.timeout,
        )
        .await
        .with_context(|| format!("P2P handshake failed with {peer_addr}"))?;

    let peer_agent = peer_hs.agent.clone();
    let peer_proto = peer_hs.protocol_version();
    let mut peer_head = peer_hs.fork_db_head_num;
    let peer_lib = peer_hs.fork_db_root_num;

    println!(
        "antelope-node light-client: P2P handshake OK peer={} agent='{}' proto_v={} peer_head={} peer_lib={}",
        peer_addr, peer_agent, peer_proto, peer_head, peer_lib,
    );

    if cfg.max_blocks == Some(0) {
        return Ok((
            "p2p".to_owned(),
            peer_addr.to_owned(),
            peer_agent,
            peer_proto,
            peer_head,
            peer_lib,
        ));
    }

    let batch_size = cfg.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
    let mut inflight_end: u32 = 0;
    let mut consecutive_errors: u64 = 0;

    let request_next_batch =
        |head_num: u32, current_peer_head: u32, verified: u64| -> Option<(u32, u32)> {
            let remaining = match cfg.max_blocks {
                Some(max) => {
                    let rem = max.saturating_sub(verified);
                    if rem == 0 {
                        return None;
                    }
                    u32::try_from(rem.min(u64::from(batch_size))).unwrap_or(batch_size)
                }
                None => batch_size,
            };
            let start = head_num.saturating_add(1);
            if start > current_peer_head {
                return None;
            }
            let end = start.saturating_add(remaining - 1).min(current_peer_head);
            Some((start, end))
        };

    if let Some((start, end)) =
        request_next_batch(tracker.head_block_num(), peer_head, tracker.blocks_verified)
    {
        client.request_sync_blocks(start, end, cfg.timeout).await?;
        inflight_end = end;
    }

    loop {
        if let Some(max) = cfg.max_blocks
            && tracker.blocks_verified >= max
        {
            break;
        }

        let msg = match client.recv_message(cfg.timeout).await {
            Ok(m) => m,
            Err(P2pError::GoAway { reason, detail }) => {
                bail!("peer {peer_addr} sent go_away: {reason:?} ({detail})");
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "P2P recv error from {peer_addr} after {} verified blocks (head={}, errors={})",
                        tracker.blocks_verified,
                        tracker.head_block_num(),
                        tracker.errors,
                    )
                });
            }
        };

        match msg {
            NetMessage::SignedBlock(block) => {
                let bnum = block.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }

                // If a live-pushed block is strictly ahead of our current head AND its parent
                // is not yet in our branch tree, request the missing gap cleanly.
                let prev_known = tracker.contains_block(&block.header.header.previous);
                if bnum > tracker.head_block_num() + 1 && !prev_known {
                    let missing_start = tracker.head_block_num() + 1;
                    let missing_end = bnum.min(missing_start.saturating_add(batch_size - 1));
                    client
                        .request_sync_blocks(missing_start, missing_end, cfg.timeout)
                        .await?;
                    inflight_end = missing_end;
                    continue;
                }

                match tracker.apply_block(&block) {
                    Ok(BlockApplyOutcome::Duplicate { .. }) => {
                        continue;
                    }
                    Ok(outcome) => {
                        consecutive_errors = 0;
                        if let BlockApplyOutcome::SwitchedFork {
                            previous_head_num,
                            new_head_num,
                            new_head_id,
                            ..
                        } = &outcome
                        {
                            tracing::info!(
                                previous_head_num,
                                new_head_num,
                                new_head_id = %new_head_id,
                                fork_switches = tracker.fork_switches,
                                "switched light-client best head onto competing Savanna branch"
                            );
                        }
                    }
                    Err(err) => {
                        if matches!(
                            err.downcast_ref::<LightClientError>(),
                            Some(LightClientError::ReversibleBranchLimitExceeded { .. })
                        ) {
                            return Err(err);
                        }
                        consecutive_errors += 1;
                        tracing::warn!(
                            peer = peer_addr,
                            block_num = bnum,
                            errors = tracker.errors,
                            "rejected invalid P2P block: {err:#}"
                        );
                        if consecutive_errors >= MAX_CONSECUTIVE_PEER_ERRORS {
                            bail!(
                                "aborting P2P sync with {peer_addr} after {consecutive_errors} consecutive invalid blocks (last error: {err:#})"
                            );
                        }
                        continue;
                    }
                }

                if tracker.blocks_verified == 1
                    || tracker.blocks_verified.is_multiple_of(50)
                    || cfg.max_blocks == Some(tracker.blocks_verified)
                {
                    println!(
                        "  [P2P] verified #{} producer={} qcs={} lib={} forks={} errors={} (total={})",
                        tracker.head_block_num(),
                        block.header.header.producer,
                        tracker.qcs_verified,
                        tracker.last_final_block_num(),
                        tracker.fork_switches,
                        tracker.errors,
                        tracker.blocks_verified,
                    );
                }

                if let Some(max) = cfg.max_blocks
                    && tracker.blocks_verified >= max
                {
                    break;
                }

                if tracker.head_block_num() >= inflight_end {
                    if let Some((start, end)) = request_next_batch(
                        tracker.head_block_num(),
                        peer_head,
                        tracker.blocks_verified,
                    ) {
                        client.request_sync_blocks(start, end, cfg.timeout).await?;
                        inflight_end = end;
                    } else {
                        // Caught up to peer_head: advertise updated head so peer enters live push.
                        client
                            .send_handshake(
                                cfg.chain_id,
                                tracker.last_final_block_num(),
                                current_lib_block_id(tracker.head_state()),
                                tracker.head_block_num(),
                                tracker.head_block_id(),
                                cfg.timeout,
                            )
                            .await?;
                    }
                }
            }
            NetMessage::Handshake(hs) => {
                if hs.chain_id != cfg.chain_id {
                    tracker.record_peer_error();
                    bail!(
                        "P2P re-handshake chain_id mismatch from {peer_addr}: expected {}, got {}",
                        cfg.chain_id,
                        hs.chain_id
                    );
                }
                if hs.fork_db_head_num > peer_head {
                    peer_head = hs.fork_db_head_num;
                }
                if tracker.head_block_num() >= inflight_end
                    && let Some((start, end)) = request_next_batch(
                        tracker.head_block_num(),
                        peer_head,
                        tracker.blocks_verified,
                    )
                {
                    client.request_sync_blocks(start, end, cfg.timeout).await?;
                    inflight_end = end;
                }
            }
            NetMessage::BlockNotice { id, .. } => {
                let announced = BlockHeader::num_from_id(&id);
                if announced > peer_head {
                    peer_head = announced;
                }
                if tracker.head_block_num() >= inflight_end
                    && let Some((start, end)) = request_next_batch(
                        tracker.head_block_num(),
                        peer_head,
                        tracker.blocks_verified,
                    )
                {
                    client.request_sync_blocks(start, end, cfg.timeout).await?;
                    inflight_end = end;
                }
            }
            NetMessage::Time(tm) => {
                let _ = client.send_time_reply(&tm, cfg.timeout).await;
            }
            NetMessage::GoAway(ga) => {
                bail!(
                    "peer {peer_addr} sent go_away: {:?} ({})",
                    ga.reason,
                    ga.reason.as_str()
                );
            }
            NetMessage::ChainSize(_)
            | NetMessage::Notice(_)
            | NetMessage::Request(_)
            | NetMessage::SyncRequest(_)
            | NetMessage::PackedTransaction { .. }
            | NetMessage::Vote(_)
            | NetMessage::PqVote(_)
            | NetMessage::BlockNack { .. }
            | NetMessage::TopologyReport(_)
            | NetMessage::GossipBpPeers { .. }
            | NetMessage::TransactionNotice { .. } => {}
        }
    }

    Ok((
        "p2p".to_owned(),
        peer_addr.to_owned(),
        peer_agent,
        peer_proto,
        peer_head,
        peer_lib,
    ))
}

async fn run_rpc_loop(
    cfg: &LightClientConfig,
    rpc_url: &str,
    max_rpc_response_bytes: usize,
    tracker: &mut ForkAwareLightClient,
) -> Result<(String, String, String, u16, u32, u32)> {
    let rpc =
        RpcBlockClient::with_max_response_bytes(rpc_url, cfg.timeout, max_rpc_response_bytes)?;
    let info = rpc.get_info().await?;
    let peer_chain_id: Checksum256 = info
        .chain_id
        .parse()
        .with_context(|| format!("invalid chain_id '{}' from RPC get_info", info.chain_id))?;
    if peer_chain_id != cfg.chain_id {
        tracker.record_peer_error();
        bail!(
            "RPC chain_id mismatch: expected {}, server reported {}",
            cfg.chain_id,
            peer_chain_id
        );
    }

    println!(
        "antelope-node light-client: RPC connected url={} server='{}' head={} lib={}",
        rpc.base_url(),
        info.server_version_string,
        info.head_block_num,
        info.last_irreversible_block_num,
    );

    let target_blocks = cfg.max_blocks.unwrap_or(u64::MAX);
    while tracker.blocks_verified < target_blocks {
        let next_num = tracker.head_block_num().saturating_add(1);
        let block = match rpc.fetch_signed_block(next_num, &cfg.spec.timing).await {
            Ok(b) => b,
            Err(e) => {
                // If caught up to live head, briefly pause before retrying once.
                let latest = rpc.get_info().await.ok().map_or(0, |i| i.head_block_num);
                if next_num > latest {
                    tokio::time::sleep(Duration::from_millis(cfg.spec.timing.block_interval_ms))
                        .await;
                    continue;
                }
                return Err(e);
            }
        };
        tracker.apply_block(&block)?;

        if tracker.blocks_verified == 1
            || tracker.blocks_verified.is_multiple_of(25)
            || tracker.blocks_verified == target_blocks
        {
            println!(
                "  [RPC] verified #{} producer={} qcs={} lib={} (total={})",
                tracker.head_block_num(),
                block.header.header.producer,
                tracker.qcs_verified,
                tracker.last_final_block_num(),
                tracker.blocks_verified,
            );
        }
    }

    Ok((
        "rpc".to_owned(),
        rpc.base_url().to_owned(),
        info.server_version_string,
        0,
        info.head_block_num,
        info.last_irreversible_block_num,
    ))
}
